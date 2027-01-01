// @author kongweiguang
// WebCodecs 硬件视频解码（三级自愈）与 48kHz Opus WebAudio 播放引擎（Annex-B 解析见 `media_codec.js`）。

import { VideoStats } from "./video_stats.js";
import {
  buildAvcConfig,
  buildHevcConfig,
  bytesEqual,
  packLengthPrefixedNalus,
  splitAnnexBNalus,
} from "./media_codec.js";

export { buildAvcConfig, buildHevcConfig, packLengthPrefixedNalus, splitAnnexBNalus };

const WIRE_CODEC_H264 = 1;
const WIRE_CODEC_HEVC = 2;
const FRAME_FLAG_KEYFRAME = 0x01;

// WebAudio 排程安全带：目标缓冲仅在真正欠流时使用，最大提前量防止积压导致高延迟。
const AUDIO_SCHEDULE_TARGET_LEAD_SEC = 0.02;
const AUDIO_SCHEDULE_MAX_LEAD_SEC = 0.15;

/**
 * 探测浏览器是否支持硬件加速 HEVC WebCodecs 解码。
 */
export async function probeHevcSupport() {
  if (typeof VideoDecoder === "undefined") return false;
  for (const codec of ["hvc1.1.6.L120.90", "hev1.1.6.L120.90"]) {
    try {
      const res = await VideoDecoder.isConfigSupported({
        codec,
        hardwareAcceleration: "prefer-hardware",
        optimizeForLatency: true,
      });
      if (res && res.supported) return true;
    } catch {}
  }
  return false;
}

/** 在发起握手时冻结本次会话的能力，迟到的浏览器探测结果只用于下次建连。 */
export function sessionCodecOptions(browserSupportsHevc, textMode) {
  const hevcCapable = browserSupportsHevc && !textMode;
  return { hevcCapable, preferredCodec: hevcCapable ? "Hevc" : "H264" };
}

/**
 * 单显示器 WebCodecs 低延迟视频解码管线（含三级自愈与真实 `decodeMs` 采样）。
 */
export class DisplayVideoDecoder {
  constructor(displayId, { onFrame, onNeedIdr, onHevcUnsupported }) {
    this.displayId = displayId;
    this.onFrame = onFrame;
    this.onNeedIdr = onNeedIdr;
    this.onHevcUnsupported = onHevcUnsupported;

    this.decoder = null;
    this.configuredCodec = 0;
    this.lastVps = null;
    this.lastSps = null;
    this.lastPps = null;
    this.waitingForKey = true;
    this.hevcFailCount = 0;
    this.avcAcceleration = "prefer-hardware";
    this.awaitingFirstOutput = false;
    // 仅在帧真正提交给 dec.decode() 成功后推进水位，防止 WebRTC 乱序 P 帧先到反杀关键帧。
    this.lastAcceptedSeq = null;
    // 健康同配置流遇到低序号完整 IDR 时暂存单槽候选，仅连续下一帧确认对端流重启后才无缝重锚。
    this.rewindCandidateSeq = null;
    this.rewindCandidatePacket = null;
    this.closed = false;

    this.lastIdrReqAt = null;
    this.stalledChunks = 0;
    this.stalledSinceAt = 0;
    // 按时间戳关联实际解码帧的编码和提交时刻。线缆帧号原样交还，避免 u64 经 Number 丢精度。
    this.pendingFrames = new Map();

    this.stats = new VideoStats();
    this.decodeMs = 0;
    this.width = 0;
    this.height = 0;
    this.codecName = "H.264";
  }

  /**
   * 懒创建或复用活跃的 `VideoDecoder` 实例。
   */
  ensureDecoder() {
    if (this.closed || typeof VideoDecoder === "undefined") return null;
    if (this.decoder && this.decoder.state !== "closed") return this.decoder;
    const decoder = new VideoDecoder({
      output: (frame) => {
        if (this.closed || this.decoder !== decoder) {
          frame.close();
          return;
        }
        this.awaitingFirstOutput = false;
        const now = performance.now();
        const pending = this.pendingFrames.get(frame.timestamp);
        if (pending) {
          this.pendingFrames.delete(frame.timestamp);
          this.codecName = pending.codec === WIRE_CODEC_HEVC ? "HEVC" : "H.264";
          const d = Math.max(0, now - pending.submittedAt);
          this.decodeMs = this.decodeMs === 0 ? d : this.decodeMs * 0.7 + d * 0.3;
        }
        this.width = frame.displayWidth || frame.codedWidth || this.width;
        this.height = frame.displayHeight || frame.codedHeight || this.height;
        this.stats.decode(now);
        this.stalledChunks = 0;
        this.stalledSinceAt = 0;
        this.onFrame?.(this.displayId, frame, this.snapshotStats(), pending?.frameSeq ?? undefined);
      },
      error: (err) => {
        if (this.closed || this.decoder !== decoder) return;
        console.warn(`[nnDesk WebCodecs] display ${this.displayId} 解码报错：`, err);
        if (this.configuredCodec === WIRE_CODEC_HEVC) {
          this.hevcFailCount += 1;
          if (this.hevcFailCount >= 2) this.onHevcUnsupported?.(this.displayId);
        } else if (this.configuredCodec === WIRE_CODEC_H264 && this.awaitingFirstOutput) {
          // 部分浏览器支持 AVC，但异步拒绝硬解配置。只在首帧前放宽偏好，坏帧仍按原策略恢复。
          this.avcAcceleration = "no-preference";
        }
        this.resetAndRequestIdr();
      },
    });
    this.decoder = decoder;
    return decoder;
  }

  /**
   * 节流请求 IDR 关键帧，防止丢包突发期高频重复索要。
   */
  requestIdrThrottled(minIntervalMs = 500) {
    const now = performance.now();
    if (this.lastIdrReqAt !== null && now - this.lastIdrReqAt < minIntervalMs) return;
    this.lastIdrReqAt = now;
    this.onNeedIdr?.(this.displayId);
  }

  /**
   * 重建假死或报错的解码器并立即索要新 IDR（第 3 级自愈）。
   */
  resetAndRequestIdr() {
    if (this.decoder && this.decoder.state !== "closed") {
      try {
        this.decoder.close();
      } catch {}
    }
    this.decoder = null;
    this.configuredCodec = 0;
    this.waitingForKey = true;
    this.rewindCandidateSeq = null;
    this.rewindCandidatePacket = null;
    this.stalledChunks = 0;
    this.stalledSinceAt = 0;
    this.pendingFrames.clear();
    this.lastIdrReqAt = performance.now();
    this.onNeedIdr?.(this.displayId);
  }

  /**
   * 页面从后台切回前台时调用：若解码队列存在积压或长时间未出帧则主动重置恢复流畅。
   */
  onVisibilityRestored() {
    if (this.closed) return;
    if (this.decoder && (this.decoder.decodeQueueSize > 2 || this.stalledChunks > 4)) {
      this.resetAndRequestIdr();
    } else {
      this.requestIdrThrottled(300);
    }
  }

  /**
   * 喂入单帧 Annex-B 载荷（来自 QUIC Plane 2 或 WebRTC `nndesk-media`）。
   */
  decodePacket(packet, replayingCandidate = false) {
    if (!packet) return;
    const { frameSeq, codec, flags, timestampUs, payload } = packet;
    if (this.closed || !payload || payload.length === 0) return;

    const now = performance.now();
    // 保留没有序号的旧调用，已有的 u64 序号始终用 BigInt 比较，避免越过 2^53 后发生碰撞。
    let seq = null;
    if (frameSeq != null && frameSeq !== "") {
      try { seq = BigInt(frameSeq); } catch { return; }
    }

    const nalus = splitAnnexBNalus(payload);
    if (nalus.length === 0) return;

    const isHevc = codec === WIRE_CODEC_HEVC;

    let vps = null;
    let sps = null;
    let pps = null;
    let hasIdr = (flags & FRAME_FLAG_KEYFRAME) !== 0;
    let hasIdrNal = false;
    const slices = [];

    for (const nalu of nalus) {
      if (isHevc) {
        const nt = (nalu[0] >> 1) & 0x3f;
        if (nt === 32) vps = nalu;
        else if (nt === 33) sps = nalu;
        else if (nt === 34) pps = nalu;
        else if (nt <= 9 || (nt >= 16 && nt <= 21)) {
          if (nt >= 16 && nt <= 21) {
            hasIdr = true;
            hasIdrNal = true;
          }
          slices.push(nalu);
        }
      } else {
        const nt = nalu[0] & 0x1f;
        if (nt === 7) sps = nalu;
        else if (nt === 8) pps = nalu;
        else if (nt === 1 || nt === 5) {
          if (nt === 5) {
            hasIdr = true;
            hasIdrNal = true;
          }
          slices.push(nalu);
        }
      }
    }

    let needConfig = false;
    if (isHevc && vps && sps && pps) {
      needConfig =
        this.configuredCodec !== WIRE_CODEC_HEVC ||
        !bytesEqual(vps, this.lastVps) ||
        !bytesEqual(sps, this.lastSps) ||
        !bytesEqual(pps, this.lastPps);
    } else if (!isHevc && sps && pps) {
      needConfig =
        this.configuredCodec !== WIRE_CODEC_H264 ||
        !bytesEqual(sps, this.lastSps) ||
        !bytesEqual(pps, this.lastPps);
    }

    const packetHasParams = isHevc ? Boolean(vps && sps && pps) : Boolean(sps && pps);
    const sameCodecConfigured =
      this.decoder?.state === "configured" && this.configuredCodec === codec;
    const isCompleteKey =
      hasIdrNal && slices.length > 0 && (packetHasParams || (sameCodecConfigured && !needConfig));

    // 基于“已接纳水位”校验序号，绝不让未解的乱序 P 帧污染水位或挡住对端重启后的真 IDR。
    if (!replayingCandidate && seq !== null && this.lastAcceptedSeq !== null) {
      if (!isCompleteKey) {
        if (this.rewindCandidateSeq !== null && seq === this.rewindCandidateSeq + 1n) {
          const candidate = this.rewindCandidatePacket;
          this.rewindCandidateSeq = null;
          this.rewindCandidatePacket = null;
          if (candidate) {
            this.decodePacket(candidate, true);
            if (this.waitingForKey || this.lastAcceptedSeq === null || seq !== this.lastAcceptedSeq + 1n) {
              return;
            }
          } else {
            this.waitingForKey = true;
            this.requestIdrThrottled();
            return;
          }
        } else if (seq <= this.lastAcceptedSeq) {
          return;
        } else if (seq > this.lastAcceptedSeq + 1n) {
          this.waitingForKey = true;
          this.rewindCandidateSeq = null;
          this.rewindCandidatePacket = null;
          this.requestIdrThrottled();
          return;
        } else {
          this.rewindCandidateSeq = null;
          this.rewindCandidatePacket = null;
        }
      } else if (seq === this.lastAcceptedSeq) {
        return;
      } else if (seq < this.lastAcceptedSeq) {
        if (
          this.waitingForKey ||
          needConfig ||
          (this.rewindCandidateSeq !== null && seq === this.rewindCandidateSeq + 1n)
        ) {
          this.rewindCandidateSeq = null;
          this.rewindCandidatePacket = null;
        } else {
          this.rewindCandidateSeq = seq;
          this.rewindCandidatePacket = packet;
          return;
        }
      } else {
        this.rewindCandidateSeq = null;
        this.rewindCandidatePacket = null;
      }
    }

    const dec = this.ensureDecoder();
    if (!dec) return;

    if (needConfig) {
      if (isHevc) {
        this.lastVps = new Uint8Array(vps);
        this.lastSps = new Uint8Array(sps);
        this.lastPps = new Uint8Array(pps);
      } else {
        this.lastVps = null;
        this.lastSps = new Uint8Array(sps);
        this.lastPps = new Uint8Array(pps);
      }
      try {
        const cfg = isHevc
          ? buildHevcConfig(this.lastVps, this.lastSps, this.lastPps)
          : buildAvcConfig(this.lastSps, this.lastPps);
        dec.configure({
          codec: cfg.codec,
          description: cfg.description,
          hardwareAcceleration: isHevc ? "prefer-hardware" : this.avcAcceleration,
          optimizeForLatency: true,
        });
        this.configuredCodec = codec;
        this.awaitingFirstOutput = true;
        this.waitingForKey = true;
      } catch (err) {
        console.warn("[nnDesk WebCodecs] configure 失败：", err);
        if (isHevc) {
          this.hevcFailCount += 1;
          this.onHevcUnsupported?.(this.displayId);
        } else if (err?.name === "NotSupportedError") {
          this.avcAcceleration = "no-preference";
        }
        this.resetAndRequestIdr();
        return;
      }
    }

    if (dec.state !== "configured" || this.configuredCodec !== codec || slices.length === 0) {
      if (dec.state !== "configured" || this.configuredCodec !== codec) this.requestIdrThrottled(650);
      return;
    }

    if (this.waitingForKey && !hasIdr) {
      this.requestIdrThrottled(600);
      return;
    }

    if (!hasIdr && dec.decodeQueueSize > 6) {
      this.waitingForKey = true;
      this.requestIdrThrottled(500);
      return;
    }

    if (this.stalledChunks >= 12 && this.stalledSinceAt > 0 && now - this.stalledSinceAt > 1500) {
      console.warn(`[nnDesk WebCodecs] display ${this.displayId} 解码假死看门狗触发重置`);
      this.resetAndRequestIdr();
      return;
    }

    const ts = Math.max(0, Math.round(timestampUs || now * 1000));
    if (this.pendingFrames.size > 32) this.pendingFrames.clear();
    this.pendingFrames.set(ts, { submittedAt: now, frameSeq, codec });

    try {
      dec.decode(
        new EncodedVideoChunk({
          type: hasIdr ? "key" : "delta",
          timestamp: ts,
          data: packLengthPrefixedNalus(slices),
        })
      );
      // 仅在真正提交解码后推进水位和接收统计，不把迟到或被丢弃的帧算作当前流。
      if (seq !== null) this.lastAcceptedSeq = seq;
      this.stats.receive(now, payload.length, hasIdr);
      if (this.stalledChunks === 0) this.stalledSinceAt = now;
      this.stalledChunks += 1;
      if (hasIdr) this.waitingForKey = false;
    } catch (err) {
      console.warn("[nnDesk WebCodecs] decode 异常：", err);
      this.resetAndRequestIdr();
    }
  }

  /** 只在活跃呈现面成功绘制后调用，解码输出不能代替绘制成功。 */
  markPresented() {
    if (!this.closed) this.stats.present(performance.now());
  }

  /**
   * 导出当前屏幕解码遥测快照。
   */
  snapshotStats() {
    return {
      width: this.width,
      height: this.height,
      codecName: this.codecName,
      ...this.stats.snapshot(performance.now()),
      decodeMs: this.decodeMs,
    };
  }

  /**
   * 销毁底层 `VideoDecoder` 释放 GPU 资源。
   */
  close() {
    this.closed = true;
    try {
      if (this.decoder && this.decoder.state !== "closed") this.decoder.close();
    } catch {}
    this.decoder = null;
    this.rewindCandidateSeq = null;
    this.rewindCandidatePacket = null;
    this.pendingFrames.clear();
  }
}

/**
 * 48kHz 真 Opus WebCodecs `AudioDecoder` + WebAudio 低延迟播放引擎（支持本地静音与音量）。
 */
export class OpusAudioPlayer {
  constructor() {
    this.ctx = null;
    this.gainNode = null;
    this.decoder = null;
    this.enabled = true;
    this.volume = 1.0;
    this.channels = 2;
    this.nextPlayAt = 0;
    // 解码器代次：stop/reset 时递增，迟到的异步 output 回调因此无法重新排入旧音频。
    this.epoch = 0;
    // 追踪已排程但尚未播完的源节点，确保静音/重置时可立即止损，杜绝残留队列继续出声。
    this.activeSources = new Set();
  }

  /**
   * 以语义化名称暴露单调排程指针，兼容内部 `nextPlayAt` 字段与外部诊断读取。
   */
  get nextAudioPlayTime() {
    return this.nextPlayAt;
  }

  set nextAudioPlayTime(value) {
    this.nextPlayAt = Number(value) || 0;
  }

  /**
   * 立即停止并断开所有已排程源节点，清空活跃集合且把排程指针归零，
   * 防止静音/断连后未来时间点仍被旧缓冲“补播”。
   */
  stopScheduledSources() {
    for (const src of this.activeSources) {
      try {
        src.onended = null;
      } catch {}
      try {
        src.stop();
      } catch {}
      try {
        src.disconnect();
      } catch {}
    }
    this.activeSources.clear();
    this.nextPlayAt = 0;
  }

  /**
   * 关闭底层 Opus 解码器并清空实例引用，避免静音后迟到的解码回调把旧音频排入队列。
   */
  closeDecoder() {
    try {
      if (this.decoder && this.decoder.state !== "closed") this.decoder.close();
    } catch {}
    this.decoder = null;
  }

  /**
   * 暴露显式停止入口：递增解码代次、关闭解码器并停掉已排程音频，不关闭上下文。
   * 代次守卫是关键——仅清空 Set 无法阻止已经排队的异步 decoder output 在 stop 后补播。
   */
  stop() {
    this.epoch += 1;
    this.stopScheduledSources();
    this.closeDecoder();
  }

  /**
   * 切换本地音频开关，并在用户手势后恢复挂起的 `AudioContext`。
   * 静音时必须立即停掉已排程的源节点并清空解码队列，不能只把指针归零。
   */
  setEnabled(enabled) {
    this.enabled = Boolean(enabled);
    if (this.enabled) {
      this.ensureContext();
      if (this.ctx?.state === "suspended") this.ctx.resume().catch(() => {});
    } else {
      this.stop();
    }
  }

  /**
   * 调整本地播放音量（0.0 ~ 1.0）。
   */
  setVolume(val) {
    this.volume = Math.max(0, Math.min(1, Number(val) || 0));
    if (this.gainNode) this.gainNode.gain.value = this.volume;
  }

  /**
   * 懒创建 48kHz 交互式 `AudioContext` 与音量节点。
   */
  ensureContext() {
    if (!this.ctx) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return null;
      this.ctx = new AudioCtx({ sampleRate: 48000, latencyHint: "interactive" });
      this.gainNode = this.ctx.createGain();
      this.gainNode.gain.value = this.volume;
      this.gainNode.connect(this.ctx.destination);
    }
    return this.ctx;
  }

  /**
   * 按声道数配置 WebCodecs `opus` 48kHz 解码器。
   */
  ensureDecoder(channels) {
    if (typeof AudioDecoder === "undefined") return null;
    const ch = Math.max(1, Math.min(2, channels || 2));
    if (this.decoder && this.decoder.state === "configured" && this.channels === ch) {
      return this.decoder;
    }
    // 替换解码器同样递增代次，避免旧实例的迟到 output/error 污染新实例状态。
    const epoch = ++this.epoch;
    this.closeDecoder();
    this.channels = ch;
    const decoder = new AudioDecoder({
      output: (audioData) => {
        try {
          if (this.enabled && epoch === this.epoch) this.scheduleAudioData(audioData);
        } finally {
          audioData.close();
        }
      },
      error: (err) => {
        if (epoch !== this.epoch) return;
        console.warn("[nnDesk Audio] Opus 解码异常：", err);
        this.decoder = null;
      },
    });
    this.decoder = decoder;
    try {
      decoder.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: ch });
    } catch (err) {
      console.warn("[nnDesk Audio] Opus configure 失败：", err);
      if (epoch === this.epoch) this.decoder = null;
      try {
        decoder.close();
      } catch {}
    }
    return this.decoder;
  }

  /**
   * 喂入来自 Plane 1 Datagram 的单个 Opus 音频包。
   */
  enqueueOpus({ channels, timestamp_us, payload }) {
    if (!this.enabled || !payload || payload.length === 0) return;
    const dec = this.ensureDecoder(channels || 2);
    if (!dec || dec.state !== "configured" || dec.decodeQueueSize > 8) return;
    try {
      dec.decode(
        new EncodedAudioChunk({
          type: "key",
          timestamp: Math.max(0, Math.round(timestamp_us || performance.now() * 1000)),
          data: payload,
        })
      );
    } catch {}
  }

  /**
   * 将解码后的 `AudioData` 拷贝到 `AudioBuffer` 并按 150ms 抖动上限精确排程播放。
   * 排程指针严格单调递增：只要 cursor 尚未到点（>= now）就原样续接，避免在剩余 4ms 时
   * 错误跳到 +20ms 制造可闻静音；只有真正欠流（cursor===0 或 < now）才重新缓冲。
   * 积压超过上限时直接丢弃当前帧，避免密集解码突发造成重叠爆音或延迟累积。
   */
  scheduleAudioData(audioData) {
    const ctx = this.ensureContext();
    if (!ctx) return;
    if (ctx.state === "suspended") ctx.resume().catch(() => {});

    const ch = audioData.numberOfChannels;
    const frames = audioData.numberOfFrames;
    const sampleRate = audioData.sampleRate || 48000;
    const buffer = ctx.createBuffer(ch, frames, sampleRate);
    for (let c = 0; c < ch; c++) {
      const plane = new Float32Array(frames);
      audioData.copyTo(plane, { planeIndex: c, format: "f32-planar" });
      buffer.copyToChannel(plane, c);
    }

    const now = ctx.currentTime;
    if (this.nextPlayAt === 0 || this.nextPlayAt < now) {
      this.nextPlayAt = now + AUDIO_SCHEDULE_TARGET_LEAD_SEC;
    }
    if (this.nextPlayAt - now > AUDIO_SCHEDULE_MAX_LEAD_SEC) {
      return;
    }

    if (!this.gainNode && typeof ctx.createGain === "function") {
      this.gainNode = ctx.createGain();
      this.gainNode.gain.value = this.volume;
      this.gainNode.connect(ctx.destination);
    }
    const src = ctx.createBufferSource();
    src.buffer = buffer;
    src.connect(this.gainNode || ctx.destination);
    this.activeSources.add(src);
    src.onended = () => {
      this.activeSources.delete(src);
      try {
        src.disconnect();
      } catch {}
    };

    // start() 前再次读取时钟：若创建/连接节点期间 currentTime 已推进，实际起点必须向前钳制。
    const startNow = ctx.currentTime;
    const startAt = Math.max(this.nextPlayAt, startNow);
    const endAt = startAt + buffer.duration;
    try {
      src.start(startAt);
      // 即使 start() 内部跨过 render quantum 而晚起播，stop(endAt) 也会把旧源硬截断在下一源起点前。
      src.stop(endAt);
    } catch {
      this.activeSources.delete(src);
      try {
        src.onended = null;
        src.disconnect();
      } catch {}
      return;
    }
    this.nextPlayAt = endAt;
  }

  /**
   * 会话关闭时静默重置 Opus 解码器与播放排程指针，不主动唤醒空闲 `AudioContext`。
   * 必须同步停掉已排程源节点，保证重置后没有任何旧会话音频残留播放。
   */
  reset() {
    this.enabled = true;
    this.stop();
  }

  /**
   * 关闭解码器与音频上下文。
   */
  close() {
    this.enabled = false;
    this.stop();
    try {
      this.ctx?.close().catch(() => {});
    } catch {}
    this.ctx = null;
    this.gainNode = null;
  }
}
