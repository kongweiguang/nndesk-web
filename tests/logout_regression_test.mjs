// @author kongweiguang
// B2 登出回归：旧身份解析、真实解绑/吊销结果、跨账号存储与浏览器密钥保护。

import assert from "node:assert/strict";
import test from "node:test";

import { AUTH_SESSION_KEY, logoutAccount, saveAuthSession } from "../web/api.js";
import { formatLogoutResultMessage, logoutCurrentAccount } from "../web/ui_console.js";
import { stopAccountSyncTimer } from "../web/ui_device_session.js";
import {
  deferred, jsonResponse, makeState, withFetch, withHarness,
} from "./support/account_session_harness.mjs";

test("B2 localEndpointId 为空时先解析旧身份再轮换密钥并解绑", async () => {
  await withHarness(async (harness) => {
    const state = makeState({ localEndpointId: "" });
    saveAuthSession(state.auth);
    harness.storage.set("nndesk_web_ed25519_sk_v1", "old-browser-key");
    const resolverGate = deferred();
    const calls = [];
    try {
      await withFetch((url, init) => {
        calls.push({ url, method: init.method });
        if (init.method === "DELETE") {
          assert.equal(harness.storage.has("nndesk_web_ed25519_sk_v1"), false);
          return Promise.resolve(jsonResponse({ status: "ok" }));
        }
        return Promise.resolve(jsonResponse({ status: "ok" }));
      }, async () => {
        const pending = logoutCurrentAccount(state, () => {}, {
          resolveEndpointId: () => {
            // 解析发生在身份轮换之前，且此时 UI 已同步清空。
            assert.equal(harness.storage.get("nndesk_web_ed25519_sk_v1"), "old-browser-key");
            assert.equal(state.auth, null);
            assert.equal(harness.elements.get("account-label").textContent, "登录账号");
            return resolverGate.promise;
          },
        });
        assert.equal(calls.length, 0);
        resolverGate.resolve("resolved-old-endpoint");
        const result = await pending;
        assert.equal(result.endpointId, "resolved-old-endpoint");
        assert.equal(result.unbindStatus, "unbound");
        assert.equal(result.logoutStatus, "revoked");
      });
    } finally {
      stopAccountSyncTimer(state);
    }
    assert.deepEqual(calls.map((call) => call.method), ["DELETE", "POST"]);
    assert.match(calls[0].url, /\/api\/v1\/devices\/resolved-old-endpoint$/);
  });
});

test("B2 DELETE 500 不阻断 POST 吊销，反馈明确说明解绑未完成", async () => {
  await withHarness(async (harness) => {
    const auth = makeState().auth;
    saveAuthSession(auth);
    const calls = [];
    await withFetch((url, init) => {
      calls.push({ url, method: init.method });
      if (init.method === "DELETE") {
        return Promise.resolve(jsonResponse({ error: { message: "删除失败" } }, 500));
      }
      return Promise.resolve(jsonResponse({ status: "ok" }));
    }, async () => {
      const result = await logoutAccount(auth.serverUrl, auth.token, "old-browser");
      assert.equal(result.unbindStatus, "failed");
      assert.equal(result.unbound, false);
      assert.equal(result.logoutStatus, "revoked");
      assert.equal(result.unbindError.status, 500);
      const message = formatLogoutResultMessage(result);
      assert.match(message, /设备解绑未完成/);
      assert.notEqual(message, "已退出登录并解绑当前浏览器");
    });
    assert.deepEqual(calls.map((call) => call.method), ["DELETE", "POST"]);
    assert.equal(harness.storage.has(AUTH_SESSION_KEY), false);
  });
});

test("B2 身份解析失败明确 skipped，不发送 DELETE 且不谎称已解绑", async () => {
  await withHarness(async () => {
    const auth = makeState().auth;
    const calls = [];
    await withFetch((url, init) => {
      calls.push({ url, method: init.method });
      return Promise.resolve(jsonResponse({ status: "ok" }));
    }, async () => {
      const result = await logoutAccount(auth.serverUrl, auth.token, "", {
        resolveEndpointId: async () => {
          throw new Error("WASM 不可用");
        },
      });
      assert.equal(result.unbindStatus, "skipped");
      assert.equal(result.unbound, null);
      assert.equal(result.logoutStatus, "revoked");
      assert.match(formatLogoutResultMessage(result), /身份尚未就绪，未执行设备解绑/);
    });
    assert.deepEqual(calls.map((call) => call.method), ["POST"]);
  });
});

test("B2 存储已属于新账号时跳过身份猜测并保留新会话和新密钥", async () => {
  await withHarness(async (harness) => {
    const oldAuth = makeState().auth;
    const newSession = {
      token: "token-b",
      serverUrl: "https://desk.example",
      user: { username: "bob" },
    };
    saveAuthSession(newSession);
    harness.storage.set("nndesk_web_ed25519_sk_v1", "new-browser-key");
    let resolverCalled = false;
    const calls = [];
    await withFetch((url, init) => {
      calls.push(init.method);
      assert.equal(init.headers.Authorization, "Bearer token-a");
      return Promise.resolve(jsonResponse({ status: "ok" }));
    }, async () => {
      const result = await logoutAccount(oldAuth.serverUrl, oldAuth.token, "", {
        resolveEndpointId: async () => {
          resolverCalled = true;
          return "must-not-guess-new-endpoint";
        },
      });
      assert.equal(result.unbindStatus, "skipped");
      assert.equal(result.logoutStatus, "revoked");
      assert.equal(resolverCalled, false);
    });
    assert.deepEqual(calls, ["POST"]);
    assert.equal(JSON.parse(harness.storage.get(AUTH_SESSION_KEY)).token, "token-b");
    assert.equal(harness.storage.get("nndesk_web_ed25519_sk_v1"), "new-browser-key");
  });
});

test("B2 浏览器解绑的 DELETE 404 视为目标已不存在", async () => {
  await withHarness(async () => {
    const auth = makeState().auth;
    const calls = [];
    await withFetch((url, init) => {
      calls.push(init.method);
      if (init.method === "DELETE") {
        return Promise.resolve(jsonResponse({ error: { message: "不存在" } }, 404));
      }
      return Promise.resolve(jsonResponse({ status: "ok" }));
    }, async () => {
      const result = await logoutAccount(auth.serverUrl, auth.token, "missing-browser");
      assert.equal(result.unbindStatus, "unbound");
      assert.equal(result.unbound, true);
      assert.equal(result.logoutStatus, "revoked");
      assert.equal(formatLogoutResultMessage(result), "已退出登录并解绑当前浏览器");
    });
    assert.deepEqual(calls, ["DELETE", "POST"]);
  });
});
