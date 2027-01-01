// @author kongweiguang
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { DisplayVideoDecoder } from "../web/media.js";

/** 重放关键帧与配置回调的顺序，不依赖测试机是否有 H.264 硬解。 */
function decoderFixture(t, rejectSync = false) {
  const preferences = [];
  const decoders = [];
  const idrs = [];
  const frames = [];
  const restore = { VideoDecoder: globalThis.VideoDecoder, EncodedVideoChunk: globalThis.EncodedVideoChunk };
  t.after(() => {
    for (const [name, value] of Object.entries(restore)) {
      if (value === undefined) delete globalThis[name];
      else globalThis[name] = value;
    }
  });
  t.mock.method(console, "warn", () => {});
  globalThis.EncodedVideoChunk = class { constructor(init) { Object.assign(this, init); } };
  globalThis.VideoDecoder = class {
    constructor(callbacks) {
      this.callbacks = callbacks;
      this.state = "unconfigured";
      decoders.push(this);
    }
    configure(config) {
      preferences.push(config.hardwareAcceleration);
      if (rejectSync && config.hardwareAcceleration === "prefer-hardware") {
        throw new DOMException("unsupported config", "NotSupportedError");
      }
      this.state = "configured";
    }
    decode(chunk) { this.chunk = chunk; }
    close() { this.state = "closed"; }
  };
  const decoder = new DisplayVideoDecoder(3, {
    onFrame: (_id, _frame, _stats, seq) => frames.push(seq),
    onNeedIdr: (id) => idrs.push(id),
  });
  const payload = Uint8Array.of(
    0, 0, 1, 0x67, 0x64, 0, 0x32, 0xac, 0xd9, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80,
    0, 0, 1, 0x65, 0x88, 0x84, 0x21, 0xaa,
  );
  const push = (seq) => decoder.decodePacket({ frameSeq: seq, timestampUs: seq * 1000, codec: 1, flags: 1, payload });
  const fail = (i) => decoders[i].callbacks.error(new DOMException("decoder unavailable", "OperationError"));
  const output = (i) => decoders[i].callbacks.output({
    timestamp: decoders[i].chunk.timestamp, displayWidth: 2560, displayHeight: 1440, close() {},
  });
  return { decoder, preferences, idrs, frames, push, fail, output };
}

test("新解码器在首个节流窗口内也能索要一次关键帧", (t) => {
  const f = decoderFixture(t);
  t.mock.method(performance, "now", () => 40);
  f.decoder.onVisibilityRestored();
  f.decoder.onVisibilityRestored();
  assert.deepEqual(f.idrs, [3]);
  f.decoder.close();
});

test("只收到未能解码的 HEVC 包时，实际画面仍显示最后解码成功的 H.264", (t) => {
  const f = decoderFixture(t);
  f.push(1);
  f.output(0);
  assert.equal(f.decoder.snapshotStats().codecName, "H.264");
  // 没有 VPS / SPS / PPS，不能据此切换正在显示的编码。
  f.decoder.decodePacket({
    frameSeq: 2, timestampUs: 2000, codec: 2, flags: 0,
    payload: Uint8Array.of(0, 0, 1, 2, 1, 2, 3),
  });
  assert.deepEqual(f.frames, [1]);
  assert.equal(f.decoder.snapshotStats().codecName, "H.264");
  f.decoder.close();
});

for (const sync of [false, true]) {
  test(`H.264 初始化被${sync ? "同步" : "异步"}拒绝时，下个关键帧允许浏览器自己选择解码器`, (t) => {
    const f = decoderFixture(t, sync);
    f.push(1);
    if (!sync) f.fail(0);
    assert.deepEqual(f.idrs, [3]);
    f.push(2);
    assert.deepEqual(f.preferences, ["prefer-hardware", "no-preference"]);
    f.output(1);
    assert.deepEqual(f.frames, [2]);
    f.decoder.close();
  });
}

test("已经成功出画后的坏帧不撤销硬解偏好，旧实例迟到的回调不影响新画面", (t) => {
  const f = decoderFixture(t);
  f.push(1);
  f.output(0);
  f.fail(0);
  f.push(2);
  assert.deepEqual(f.preferences, ["prefer-hardware", "prefer-hardware"]);
  f.fail(0);
  f.output(0);
  f.output(1);
  f.decoder.close();
  f.fail(1);
  assert.deepEqual(f.idrs, [3]);
  assert.deepEqual(f.frames, [1, 2]);
});
