// @author kongweiguang
// Wave 4A 可靠性回归测试：非修饰键防卡键、控制面背压反馈、硬解假死看门狗、
// 并发文件传输信号量/目录超时、HUD 默认隐藏与弹窗遮罩防误关。

import { strict as assert } from "node:assert";
import { test } from "node:test";
import { loadServerSettings } from "../web/api.js";
import { AsyncSemaphore, StreamingFileManager } from "../web/files.js";
import { RemoteInputController } from "../web/input.js";
import { DisplayVideoDecoder } from "../web/media.js";
import { createTakeoverConfirmController } from "../web/takeover_modal.js";
import { NnDeskHybridTransport } from "../web/transport.js";
import { WebRtcP2pUpgrade } from "../web/webrtc_p2p.js";

function makeTarget() {
  const listeners = new Map();
  return {
    hidden: false,
    style: {},
    isConnected: true,
    tagName: "DIV",
    addEventListener(type, fn, opts) {
      const list = listeners.get(type) || [];
      const entry = { fn, once: Boolean(opts?.once) };
      list.push(entry);
      listeners.set(type, list);
      opts?.signal?.addEventListener("abort", () => {
        const cur = listeners.get(type) || [];
        listeners.set(type, cur.filter((x) => x !== entry));
      });
    },
    removeEventListener(type, fn) {
      const cur = listeners.get(type) || [];
      listeners.set(type, cur.filter((x) => x.fn !== fn));
    },
    dispatch(type, ev = {}) {
      const cur = [...(listeners.get(type) || [])];
      for (const entry of cur) {
        if (entry.once) this.removeEventListener(type, entry.fn);
        entry.fn({ target: this, preventDefault() {}, ...ev });
      }
    },
    focus() {},
    getBoundingClientRect() {
      return { left: 0, top: 0, width: 100, height: 100 };
    },
  };
}

test("Finding 3.1: pressedKeys 在失焦/本地输入框聚焦/仅观看切换时补发 KeyUp 防卡键", (t) => {
  const win = makeTarget();
  const ime = makeTarget();
  ime.tagName = "TEXTAREA";
  const canvas = makeTarget();
  const localInput = { tagName: "INPUT" };
  const restore = { window: globalThis.window, document: globalThis.document };
  globalThis.window = win;
  globalThis.document = { activeElement: ime };
  t.after(() => {
    globalThis.window = restore.window;
    globalThis.document = restore.document;
  });

  const sent = [];
  let viewOnly = false;
  const transport = {
    closed: false,
    wasm: {
      wasm_encode_key_frame: (code, pressed) => ({ kind: "key", code, pressed }),
      wasm_encode_release_modifiers: () => ({ kind: "release_all" }),
      wasm_encode_mouse_button: (btn, pressed) => ({ kind: "btn", btn, pressed }),
    },
    sendControlBytes: (frame) => {
      sent.push(frame);
      return true;
    },
  };

  const ctrl = new RemoteInputController({
    canvas,
    imeInput: ime,
    getTransport: () => transport,
    getActiveDisplayId: () => 0,
    getRemoteOs: () => "windows",
    getLocalOs: () => "windows",
    getMacWheelPercent: () => 75,
    isSessionActive: () => true,
    isViewOnly: () => viewOnly,
    shouldSwapCtrlCmd: () => false,
  });

  // 按下 KeyA 后焦点切入本地输入框且开启 composing，松开仍必须补发 KeyUp。
  win.dispatch("keydown", { code: "KeyA", ctrlKey: false, shiftKey: false, altKey: false, metaKey: false });
  globalThis.document.activeElement = localInput;
  win.dispatch("keyup", { code: "KeyA", isComposing: true, keyCode: 229 });
  assert.deepEqual(sent.slice(0, 2), [
    { kind: "key", code: "KeyA", pressed: true },
    { kind: "key", code: "KeyA", pressed: false },
  ]);

  // 按住 KeyW 后切到仅观看模式，setCanControl(false) 必须补发 KeyUp 并释放全部修饰键。
  sent.length = 0;
  globalThis.document.activeElement = ime;
  win.dispatch("keydown", { code: "KeyW", ctrlKey: false, shiftKey: false, altKey: false, metaKey: false });
  viewOnly = true;
  ctrl.setCanControl(false);
  assert.deepEqual(sent, [
    { kind: "key", code: "KeyW", pressed: true },
    { kind: "key", code: "KeyW", pressed: false },
    { kind: "release_all" },
  ]);
  ctrl.destroy();
});

test("Finding 3.2: transport.sendControlBytes 上报失败且 WebRTC 高水位回退中继", (t) => {
  t.mock.method(console, "warn", () => {});
  let reported = null;
  const tx = new NnDeskHybridTransport({
    onControlSendError: (err) => {
      reported = err;
    },
  });
  tx.iroh = {
    send_control_bytes() {
      throw new Error("queue full");
    },
  };
  assert.equal(tx.sendControlBytes(new Uint8Array([1, 2, 3])), false);
  assert.equal(reported?.message, "queue full");

  const p2p = new WebRtcP2pUpgrade({
    wasm: { wasm_split_dc_chunks: () => { throw new Error("should not split"); } },
  });
  p2p.active = true;
  p2p.dcCtrl = { readyState: "open", bufferedAmount: 2 * 1024 * 1024 };
  assert.equal(p2p.trySendControl(new Uint8Array([1, 2, 3])), false);
});

test("Finding 3.3: waitingForKey 状态下硬解停滞超过 1500ms 仍能触发看门狗重置", (t) => {
  let nowMs = 100;
  t.mock.method(performance, "now", () => nowMs);
  t.mock.method(console, "warn", () => {});
  const restore = { VideoDecoder: globalThis.VideoDecoder, EncodedVideoChunk: globalThis.EncodedVideoChunk };
  globalThis.EncodedVideoChunk = class {
    constructor(init) { Object.assign(this, init); }
  };
  let closes = 0;
  globalThis.VideoDecoder = class {
    constructor() { this.state = "unconfigured"; this.decodeQueueSize = 1; }
    configure() { this.state = "configured"; }
    decode() {}
    close() { this.state = "closed"; closes += 1; }
  };
  t.after(() => {
    for (const [k, v] of Object.entries(restore)) {
      if (v === undefined) delete globalThis[k];
      else globalThis[k] = v;
    }
  });

  const idrs = [];
  const dec = new DisplayVideoDecoder(0, { onNeedIdr: (d) => idrs.push(d) });
  const key = Uint8Array.of(0, 0, 1, 0x67, 0x64, 0, 0x32, 0xac, 0xd9, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80, 0, 0, 1, 0x65, 0x88);
  const pFrame = Uint8Array.of(0, 0, 1, 0x41, 0x9a, 0x22);
  dec.decodePacket({ frameSeq: 1, timestampUs: 1000, codec: 1, flags: 1, payload: key });
  dec.waitingForKey = true;
  nowMs = 2000;
  // 即使当前处于 waitingForKey 且收到非关键帧，顶置看门狗仍须立即重建并请求 IDR。
  dec.decodePacket({ frameSeq: 2, timestampUs: 2000, codec: 1, flags: 0, payload: pFrame });
  assert.equal(closes, 1);
  assert.equal(idrs.length, 1);
  dec.close();
});

test("Finding 3.4: AsyncSemaphore(4) 限流与 browseRemote 超时取消", async () => {
  const sem = new AsyncSemaphore(4);
  for (let i = 0; i < 4; i++) await sem.acquire();
  let fifthAcquired = false;
  const pending = sem.acquire().then(() => { fifthAcquired = true; });
  await Promise.resolve();
  assert.equal(fifthAcquired, false);
  sem.release();
  await pending;
  assert.equal(fifthAcquired, true);

  const ac = new AbortController();
  const cancelledWait = sem.acquire(ac.signal);
  ac.abort();
  await assert.rejects(() => cancelledWait, /Aborted/);

  const fm = new StreamingFileManager(() => ({
    wasm: { wasm_encode_file_browser: () => new Uint8Array([1]) },
    openBulkStream: () => new Promise(() => {}),
  }));
  await assert.rejects(() => fm.browseRemote("", { timeoutMs: 25 }), /超时/);
});

test("UX/V-1/V-4: HUD 默认关闭且弹窗遮罩防拖拽误关", () => {
  assert.equal(loadServerSettings().hudVisible, false);

  const backdrop = makeTarget();
  backdrop.hidden = true;
  let focused = 0;
  const trigger = { isConnected: true, focus() { focused += 1; } };
  const restoreDoc = globalThis.document;
  globalThis.document = { activeElement: trigger, addEventListener() {} };
  try {
    const modal = createTakeoverConfirmController({
      backdrop,
      form: makeTarget(),
      holderEl: { textContent: "" },
      reasonEl: { textContent: "", hidden: true },
      confirmBtn: { focus() {} },
      cancelBtn: makeTarget(),
      closeBtn: makeTarget(),
      onConfirm() {},
    });
    modal.open({ holderName: "Mac", reason: "", retryOpts: {} });
    // mousedown 在弹窗内部、mouseup/click 落在遮罩外部时不得误关。
    backdrop.dispatch("mousedown", { target: {} });
    backdrop.dispatch("click", { target: backdrop });
    assert.equal(modal.isOpen(), true);

    backdrop.dispatch("mousedown", { target: backdrop });
    backdrop.dispatch("click", { target: backdrop });
    assert.equal(modal.isOpen(), false);
    assert.equal(focused, 1);
  } finally {
    globalThis.document = restoreDoc;
  }
});
