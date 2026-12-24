// @author kongweiguang
// 账号设备快照投影与并发代次回归测试：锁定严格解析、主控分类和本机优先展示约定。

import assert from "node:assert/strict";
import test from "node:test";

import {
  advanceAuthGeneration,
  isCurrentAuthGeneration,
} from "../web/ui_console.js";
import {
  fetchAccountDevices,
  logoutAccount,
  projectAccountDevices,
  registerBrowserController,
} from "../web/api.js";

/** 构造最小 JSON Response 替身，让请求契约测试不依赖真实服务器。 */
function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => null },
    json: async () => body,
  };
}

/** 临时替换 fetch 并在测试结束时恢复，避免跨用例污染全局网络接口。 */
async function withFetch(handler, run) {
  const previous = globalThis.fetch;
  globalThis.fetch = handler;
  try {
    await run();
  } finally {
    globalThis.fetch = previous;
  }
}

test("fetchAccountDevices 对缺失或错误 devices 结构直接报错", async () => {
  for (const body of [{}, { devices: null }, { devices: {} }, { devices: "" }]) {
    await withFetch(async () => jsonResponse(body), async () => {
      await assert.rejects(
        () => fetchAccountDevices("https://desk.example", "token-a"),
        (error) => error instanceof Error && error.message === "服务器返回的设备列表格式无效"
      );
    });
  }
});

test("fetchAccountDevices 接受空快照并请求包含 controller 的完整列表", async () => {
  let requestedUrl = "";
  const payload = { devices: [], controller_endpoint_ids: ["controller-a"] };
  await withFetch(async (url) => {
    requestedUrl = url;
    return jsonResponse(payload);
  }, async () => {
    const result = await fetchAccountDevices("https://desk.example/", "token-a");
    assert.deepEqual(result, payload);
    assert.match(requestedUrl, /\/api\/v1\/devices\?include_controllers=true$/);
  });
});

test("projectAccountDevices 严格拒绝非数组快照", () => {
  assert.throws(
    () => projectAccountDevices({ devices: [] }),
    (error) => error instanceof Error && error.message === "服务器返回的设备列表格式无效"
  );
});

test("projectAccountDevices 在没有远端主机时仍把本机浏览器放在第一行", () => {
  const result = projectAccountDevices([], {
    localEndpointId: "LOCAL-EP",
    localName: "nnDesk Web (Chrome·Win)",
    localOs: "windows",
  });
  assert.deepEqual(result.devices, []);
  assert.equal(result.moreDevices.length, 1);
  assert.deepEqual(result.moreDevices[0], {
    endpoint_id: "LOCAL-EP",
    name: "nnDesk Web (Chrome·Win)",
    os: "windows",
    client_kind: "web",
    role: "controller",
    is_local: true,
    online: true,
    last_seen_at: null,
    kind_label: "本机 · 浏览器主控端",
  });
});

test("projectAccountDevices 折叠已配对桌面主控并保留未配对手机、浏览器和未知主控", () => {
  const result = projectAccountDevices(
    [
      { endpoint_id: "Host-A", name: "工作站", os: "windows", role: "host", online: true },
      {
        endpoint_id: "desktop-controller",
        name: "桌面控制器",
        os: "windows",
        role: "controller",
        client_kind: "desktop",
        host_endpoint_id: "hOsT-a",
      },
      {
        endpoint_id: "mobile-controller",
        name: "随身手机",
        os: "android",
        role: "controller",
        client_kind: "mobile",
        online: true,
      },
      {
        endpoint_id: "browser-controller",
        name: "浏览器主控",
        os: "windows",
        role: "controller",
        client_kind: "web",
        online: true,
        controller_endpoint_ids: ["trusted-host"],
      },
      {
        endpoint_id: "unknown-controller",
        name: "未知控制端",
        os: "linux",
        role: "controller",
        online: false,
      },
    ],
    { localEndpointId: "local-browser", localOs: "macos" }
  );

  assert.deepEqual(result.devices.map((device) => device.endpoint_id), ["Host-A"]);
  assert.deepEqual(
    result.moreDevices.map((device) => device.endpoint_id),
    ["local-browser", "mobile-controller", "browser-controller", "unknown-controller"]
  );
  assert.equal(result.moreDevices[1].kind_label, "手机主控端");
  assert.equal(result.moreDevices[2].kind_label, "浏览器主控端");
  assert.deepEqual(result.moreDevices[2].controller_endpoint_ids, ["trusted-host"]);
  assert.equal(result.moreDevices[3].kind_label, "主控端");
});

test("projectAccountDevices 按 client_kind 优先区分 Windows 浏览器主控端", () => {
  const { moreDevices } = projectAccountDevices(
    [{ endpoint_id: "web-win", name: "Web on Windows", os: "windows", role: "controller", client_kind: "web" }],
    { localEndpointId: "local" }
  );
  assert.equal(moreDevices[1].kind_label, "浏览器主控端");
});

test("projectAccountDevices 忽略大小写重复的本机 controller", () => {
  const { moreDevices } = projectAccountDevices(
    [
      { endpoint_id: "LOCAL-EP", role: "controller", client_kind: "web", name: "重复本机" },
      { endpoint_id: "local-ep", role: "controller", client_kind: "web", name: "重复本机二" },
      { endpoint_id: "other", role: "controller", client_kind: "mobile", os: "ios", name: "其他控制器" },
      { endpoint_id: "OTHER", role: "controller", client_kind: "mobile", os: "ios", name: "重复其他控制器" },
    ],
    { localEndpointId: "local-ep", localOs: "windows" }
  );
  assert.deepEqual(moreDevices.map((device) => device.endpoint_id), ["local-ep", "other"]);
  assert.equal(moreDevices[1].name, "其他控制器");
});

test("registerBrowserController 在请求体中声明 client_kind 为 web", async () => {
  let requestBody;
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { userAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/123.0" },
  });
  try {
    await withFetch(async (_url, init) => {
      requestBody = JSON.parse(init.body);
      return jsonResponse({ status: "ok" });
    }, async () => {
      await registerBrowserController("https://desk.example", "token-a", "browser-ep", "Chrome", "https://desk.example/relay");
    });
  } finally {
    if (previousNavigator) Object.defineProperty(globalThis, "navigator", previousNavigator);
    else delete globalThis.navigator;
  }
  assert.equal(requestBody.role, "controller");
  assert.equal(requestBody.client_kind, "web");
});

test("迟到的旧账号登出响应不会清除随后登录的新会话", async () => {
  const storage = new Map();
  const previousStorage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem: (key) => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, String(value)),
      removeItem: (key) => storage.delete(key),
    },
  });
  let finishDeviceUnlink;
  await withFetch((url) => {
    if (url.endsWith("/api/v1/devices/old-browser")) {
      return new Promise((resolve) => { finishDeviceUnlink = resolve; });
    }
    return Promise.resolve(jsonResponse({ status: "ok" }));
  }, async () => {
    try {
      const logout = logoutAccount("https://desk.example", "token-a", "old-browser");
      storage.set("nndesk_web_auth_session_v1", JSON.stringify({ token: "token-b" }));
      storage.set("nndesk_web_ed25519_sk_v1", "new-browser-key");
      finishDeviceUnlink(jsonResponse({ status: "ok" }));
      await logout;
      assert.equal(JSON.parse(storage.get("nndesk_web_auth_session_v1")).token, "token-b");
      assert.equal(storage.get("nndesk_web_ed25519_sk_v1"), "new-browser-key");
    } finally {
      if (previousStorage) Object.defineProperty(globalThis, "localStorage", previousStorage);
      else delete globalThis.localStorage;
    }
  });
});

test("账号会话代次递增后拒绝旧响应", () => {
  const state = { authGeneration: 8 };
  assert.equal(isCurrentAuthGeneration(state, 8), true);
  assert.equal(advanceAuthGeneration(state), 9);
  assert.equal(isCurrentAuthGeneration(state, 8), false);
  assert.equal(isCurrentAuthGeneration(state, 9), true);
});
