// @author kongweiguang
// R1/R1.1/N2 认证回归：迟到响应、存储原文竞争、重复事件幂等与成功响应必填字段。

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

import {
  AUTH_SESSION_KEY,
  loadAuthSession,
  loginAccount as loginAccountRequest,
  registerAccount as registerAccountRequest,
  saveAuthSession,
} from "../web/api.js";
import { AccountAuthController } from "../web/auth_form.js";
import { convergeAuthSession, wireAuthStorageEvents } from "../web/ui_console.js";
import {
  currentSessionGeneration,
  registerAccountSessionResetHandler,
  renderAccountSession,
  stopAccountSyncTimer,
} from "../web/ui_device_session.js";
import {
  deferred,
  jsonResponse,
  makeDeviceView,
  makeState,
  withFetch,
  withHarness,
} from "./support/account_session_harness.mjs";

const wasmStubSource = `
export default async function init() {}
export function get_or_create_browser_identity() {
  return globalThis.__nndeskAuthRaceWasmIdentity;
}
`;
const wasmStubUrl = `data:text/javascript;base64,${Buffer.from(wasmStubSource).toString("base64")}`;
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("./pkg/nndesk_web.js")) {
      return { url: wasmStubUrl, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

/**
 * 执行一个完整的迟到认证竞态。适配器故意不转发 AbortSignal，强制证明控制器自身的
 * persist:false、提交代次和 signal 二次校验共同有效，而不是只依赖底层 fetch 被中止。
 */
async function verifyDelayedAuthenticationRace(mode, { deferStorageEvent = false } = {}) {
  await withHarness(async (harness) => {
    const isRegister = mode === "register";
    const state = makeState({
      auth: null,
      registerMode: isRegister,
      registerPolicy: isRegister ? "open" : "unknown",
      activeConsoleView: "account",
      localEndpointId: "",
    });
    const tabB = makeState({ auth: null });
    const aliceResponse = deferred();
    const aliceStarted = deferred();
    const bobSession = {
      token: "token-bob",
      serverUrl: "https://desk.example",
      user: { username: "bob" },
    };
    let requestOptions = null;
    let authenticatedCalls = 0;
    let submitPromise = null;
    const syncCalls = { register: 0, list: 0 };
    const toasts = [];
    const showToast = (message) => toasts.push(message);

    const captureOptions = (options) => {
      requestOptions = options;
      assert.equal(options?.persist, false);
      assert.ok(options?.signal instanceof AbortSignal);
    };
    const controller = new AccountAuthController({
      state,
      elements: {
        serverUrl: harness.elements.get("acc-server-url"),
        username: harness.elements.get("acc-username"),
        password: harness.elements.get("acc-password"),
        inviteInput: harness.elements.get("acc-invite"),
        error: harness.elements.get("acc-error"),
        submit: harness.elements.get("btn-acc-submit"),
        toggle: harness.elements.get("btn-acc-toggle-mode"),
        title: harness.elements.get("acc-form-title"),
      },
      api: {
        loginAccount: (baseUrl, username, password, options) => {
          assert.equal(isRegister, false);
          captureOptions(options);
          return loginAccountRequest(baseUrl, username, password, { persist: false, signal: null });
        },
        registerAccount: (baseUrl, username, password, inviteCode, options) => {
          assert.equal(isRegister, true);
          captureOptions(options);
          return registerAccountRequest(baseUrl, username, password, inviteCode, {
            persist: false,
            signal: null,
          });
        },
      },
      onExternalSessionChange: (currentSession) =>
        convergeAuthSession(state, currentSession, showToast),
      onAuthenticated: () => {
        authenticatedCalls += 1;
        // 与生产入口一致，从最新存储恢复内存和账号 UI；若旧响应落库，三处断言都会失败。
        state.auth = loadAuthSession();
        renderAccountSession(state);
      },
    });
    registerAccountSessionResetHandler(state, (_state, { resetAuthForm }) => {
      if (resetAuthForm) controller.resetForSession();
    });
    const unwire = wireAuthStorageEvents(state, showToast);
    globalThis.__nndeskAuthRaceWasmIdentity = { endpoint_id: "bob-browser" };

    try {
      await withFetch((url, init) => {
        if (url.endsWith(`/api/v1/auth/${mode}`)) {
          aliceStarted.resolve();
          return aliceResponse.promise;
        }
        if (url.endsWith("/api/v1/devices/register")) {
          syncCalls.register += 1;
          assert.equal(init.headers.Authorization, "Bearer token-bob");
          return Promise.resolve(
            jsonResponse({
              endpoint_id: "bob-browser",
              name: "Bob Browser",
              os: "windows",
              role: "controller",
              client_kind: "web",
            })
          );
        }
        if (url.includes("/api/v1/devices?include_controllers=true")) {
          syncCalls.list += 1;
          assert.equal(init.headers.Authorization, "Bearer token-bob");
          return Promise.resolve(
            jsonResponse({
              devices: [makeDeviceView({ endpoint_id: "host-bob", name: "Bob 主机" })],
              controller_endpoint_ids: [],
            })
          );
        }
        throw new Error(`unexpected ${init.method} ${url}`);
      }, async () => {
        harness.elements.get("acc-server-url").value = "https://desk.example";
        harness.elements.get("acc-username").value = "alice";
        harness.elements.get("acc-password").value = "alice-secret";
        submitPromise = controller.submit({ preventDefault() {} });
        await aliceStarted.promise;
        assert.equal(requestOptions.persist, false);

        saveAuthSession(bobSession);
        tabB.auth = bobSession;
        if (!deferStorageEvent) {
          // 原 R1 分支：事件先送达，提交代次与 AbortSignal 负责拒绝 Alice。
          const events = await harness.window.dispatch("storage", {
            key: AUTH_SESSION_KEY,
            newValue: JSON.stringify(bobSession),
          });
          assert.deepEqual(events, [true]);
          assert.equal(requestOptions.signal.aborted, true);
          assert.equal(state.auth.token, "token-bob");
        } else {
          // R1.1 分支：存储已经是 Bob，但事件尚未送达，提交仍处于当前状态。
          assert.equal(requestOptions.signal.aborted, false);
          assert.equal(state.auth, null);
        }

        // 适配器未转发取消信号，因此 Alice 仍会返回；控制器必须在落库前拒绝它。
        aliceResponse.resolve(
          jsonResponse({
            token: "token-alice",
            expires_at: "2030-01-01T00:00:00Z",
            user: { username: "alice" },
          })
        );
        await submitPromise;

        const assertBob = () => {
          assert.equal(authenticatedCalls, 0);
          assert.equal(state.auth.token, "token-bob");
          assert.equal(tabB.auth.token, "token-bob");
          assert.equal(JSON.parse(harness.storage.get(AUTH_SESSION_KEY)).token, "token-bob");
          assert.equal(state.devices[0].endpoint_id, "host-bob");
          assert.equal(harness.elements.get("account-label").textContent, "bob");
          assert.equal(harness.elements.get("account-logged-in").hidden, false);
          assert.equal(harness.elements.get("account-logged-out").hidden, true);
          assert.equal(harness.elements.get("acc-password").value, "");
        };
        assertBob();

        if (deferStorageEvent) {
          // 迟到的重复 Bob 事件不得再次递增代次、同步设备或推送提示。
          const generation = currentSessionGeneration(state);
          const previousSyncCalls = { ...syncCalls };
          const toastCount = toasts.length;
          const delayedEvents = await harness.window.dispatch("storage", {
            key: AUTH_SESSION_KEY,
            newValue: JSON.stringify(bobSession),
          });
          assert.deepEqual(delayedEvents, [false]);
          assert.equal(currentSessionGeneration(state), generation);
          assert.deepEqual(syncCalls, previousSyncCalls);
          assert.equal(toasts.length, toastCount);
          assertBob();
        }
      });
    } finally {
      aliceResponse.resolve(
        jsonResponse({
          token: "token-alice",
          expires_at: "2030-01-01T00:00:00Z",
          user: { username: "alice" },
        })
      );
      if (submitPromise) await submitPromise;
      unwire();
      controller.destroy();
      stopAccountSyncTimer(state);
      stopAccountSyncTimer(tabB);
      delete globalThis.__nndeskAuthRaceWasmIdentity;
    }
  });
}

test("R1 延迟 login 在 Bob storage 事件后返回，内存、localStorage 和 UI 全部保持 Bob", async () => {
  await verifyDelayedAuthenticationRace("login");
});

test("R1 延迟 register 在 Bob storage 事件后返回，内存、localStorage 和 UI 全部保持 Bob", async () => {
  await verifyDelayedAuthenticationRace("register");
});

test("R1.1 延迟 login 在 Bob 已写入但事件未送达时返回，后续重复事件保持幂等", async () => {
  await verifyDelayedAuthenticationRace("login", { deferStorageEvent: true });
});

test("R1.1 延迟 register 在 Bob 已写入但事件未送达时返回，后续重复事件保持幂等", async () => {
  await verifyDelayedAuthenticationRace("register", { deferStorageEvent: true });
});

test("N2 HTTP 200 null 不写会话、不触发认证成功，并显示明确错误", async () => {
  await withHarness(async (harness) => {
    const existingSession = {
      token: "token-bob",
      serverUrl: "https://desk.example",
      user: { username: "bob" },
    };
    saveAuthSession(existingSession);
    const rawBefore = harness.storage.get(AUTH_SESSION_KEY);
    const state = makeState({ auth: existingSession, registerMode: false });
    let authenticatedCalls = 0;
    const controller = new AccountAuthController({
      state,
      elements: {
        serverUrl: harness.elements.get("acc-server-url"),
        username: harness.elements.get("acc-username"),
        password: harness.elements.get("acc-password"),
        error: harness.elements.get("acc-error"),
        submit: harness.elements.get("btn-acc-submit"),
        toggle: harness.elements.get("btn-acc-toggle-mode"),
        title: harness.elements.get("acc-form-title"),
      },
      onAuthenticated: () => {
        authenticatedCalls += 1;
      },
    });
    harness.elements.get("acc-server-url").value = "https://desk.example";
    harness.elements.get("acc-username").value = "alice";
    harness.elements.get("acc-password").value = "alice-secret";

    await withFetch(() => Promise.resolve(jsonResponse(null)), async () => {
      await controller.submit({ preventDefault() {} });
    });

    assert.equal(harness.storage.get(AUTH_SESSION_KEY), rawBefore);
    assert.equal(state.auth, existingSession);
    assert.equal(authenticatedCalls, 0);
    assert.equal(harness.elements.get("acc-error").hidden, false);
    assert.match(harness.elements.get("acc-error").textContent, /认证响应/);
    assert.match(harness.elements.get("acc-error").textContent, /token/);
    assert.equal(controller.authSubmitting, false);
    controller.destroy();
  });
});
