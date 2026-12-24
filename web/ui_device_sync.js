// @author kongweiguang
// 账号设备同步、心跳调度与旧会话响应隔离。

import {
  fetchAccountDevices,
  heartbeatBrowserController,
  projectAccountDevices,
  registerBrowserController,
  resolveDefaultRelayUrl,
  saveAuthSession,
} from "./api.js";
import { detectBrowserClientName, ensureWasmLoaded } from "./transport.js";
import { clearAccountDeviceSnapshot, localBrowserDevice, renderDevices, setSelectedItem } from "./ui_devices.js";

const $ = (id) => document.getElementById(id);

/**
 * 递增账号会话代次，使当前账号之前发出的请求无法再写入界面。
 */
export function advanceAuthGeneration(state) {
  state.authGeneration = (Number(state.authGeneration) || 0) + 1;
  return state.authGeneration;
}

/**
 * 判断异步响应所属会话是否仍为当前账号代次。
 */
export function isCurrentAuthGeneration(state, expectedGeneration) {
  return expectedGeneration === state.authGeneration;
}

/**
 * 清理账号设备同步周期计时器，避免登出后继续发送旧账号请求。
 */
export function stopAccountSyncTimer(state) {
  if (state.accountSyncTimer !== null && state.accountSyncTimer !== undefined) {
    clearInterval(state.accountSyncTimer);
  }
  state.accountSyncTimer = null;
}

/**
 * 每 30 秒刷新完整设备快照并续期浏览器主控心跳；请求入口共用 syncInFlight 串行化。
 */
function ensureAccountSyncTimer(state, showToast) {
  if (state.accountSyncTimer !== null && state.accountSyncTimer !== undefined) return;
  state.accountSyncTimer = setInterval(() => {
    if (!state.auth?.token) return;
    void syncAccountAndDevices(state, showToast, true, { heartbeat: true });
  }, 30_000);
}

/**
 * 让确认过期的当前会话立即退出；代次与令牌双重核验可隔离迟到的 401。
 */
function expireCurrentAuth(state, expectedGeneration, expiredAuth, showToast) {
  if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
  if (state.auth?.token !== expiredAuth?.token) return;

  stopAccountSyncTimer(state);
  state.auth = null;
  const expiryGeneration = advanceAuthGeneration(state);
  saveAuthSession(null);
  clearAccountDeviceSnapshot(state);
  if (!isCurrentAuthGeneration(state, expiryGeneration)) return;
  $("account-label").textContent = "登录账号";
  $("account-dot").className = "dot";
  $("account-logged-out").hidden = false;
  $("account-logged-in").hidden = true;
  showToast("登录已过期，请重新登录");
}

/**
 * 通过捕获的账号代次执行一次完整设备同步；每个网络等待点后都先验证会话仍有效。
 */
async function runAccountDeviceSync(state, showToast, quiet, expectedGeneration, auth, heartbeat) {
  const serverUrl = auth.serverUrl || state.settings.serverUrl;
  const relayUrl = resolveDefaultRelayUrl(serverUrl, state.settings.relayUrl);
  const syncWarnings = [];
  try {
    let endpointId = state.localEndpointId || "";
    if (heartbeat) {
      if (!endpointId) {
        const wasm = await ensureWasmLoaded();
        if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
        endpointId = wasm.get_or_create_browser_identity().endpoint_id;
        state.localEndpointId = endpointId;
        $("local-ep-display").value = endpointId;
      }
      try {
        await heartbeatBrowserController(serverUrl, auth.token, endpointId, relayUrl);
      } catch (err) {
        if (err?.status === 401) throw err;
        syncWarnings.push(`主控心跳未续期：${err?.message || err}`);
      }
      if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
    } else {
      const wasm = await ensureWasmLoaded();
      if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
      endpointId = wasm.get_or_create_browser_identity().endpoint_id;
      state.localEndpointId = endpointId;
      $("local-ep-display").value = endpointId;
      try {
        await registerBrowserController(
          serverUrl,
          auth.token,
          endpointId,
          detectBrowserClientName(),
          relayUrl
        );
      } catch (err) {
        if (err?.status === 401) throw err;
        syncWarnings.push(`浏览器主控注册失败：${err?.message || err}`);
      }
      if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
    }

    const response = await fetchAccountDevices(serverUrl, auth.token);
    if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
    const previousMore = state.moreDevices || [];
    const snapshot = projectAccountDevices(response.devices, {
      localEndpointId: endpointId,
      localName: detectBrowserClientName(),
      localOs: localBrowserDevice(state).os,
    });
    state.devices = snapshot.devices;
    state.moreDevices = snapshot.moreDevices;

    if (state.selectedItem?.kind === "host") {
      const selectedEndpointId = state.selectedItem.endpointId.toLowerCase();
      if (!state.devices.some((device) => String(device.endpoint_id ?? "").toLowerCase() === selectedEndpointId)) {
        setSelectedItem(state, null);
      }
    } else if (state.selectedItem?.kind === "info") {
      const selectedEndpointId = state.selectedItem.endpointId.toLowerCase();
      const remains = state.moreDevices.some(
        (device) => String(device.endpoint_id ?? "").toLowerCase() === selectedEndpointId
      );
      const wasLocal = previousMore.some(
        (device) => device.is_local && String(device.endpoint_id ?? "").toLowerCase() === selectedEndpointId
      );
      if (!remains && wasLocal) {
        setSelectedItem(state, { kind: "info", endpointId });
      } else if (!remains) {
        setSelectedItem(state, null);
      }
    } else if (state.devices.length) {
      setSelectedItem(state, { kind: "host", endpointId: String(state.devices[0].endpoint_id ?? "") });
    }

    renderDevices(state);
    if (!quiet) {
      const warning = syncWarnings.length ? `；${syncWarnings.join("；")}` : "";
      showToast(`已同步 ${state.devices.length} 台设备${warning}`);
    }
  } catch (err) {
    if (!isCurrentAuthGeneration(state, expectedGeneration)) return;
    if (err.status === 401) {
      expireCurrentAuth(state, expectedGeneration, auth, showToast);
    } else if (!quiet) {
      showToast(`同步失败：${err.message}`);
    }
  }
}

/**
 * 同步账号设备快照并按账号代次串行化；定时、前台恢复和手动入口共享同一 in-flight 请求。
 */
export function syncAccountAndDevices(state, showToast, quiet = false, { heartbeat = false, expectedGeneration } = {}) {
  const generation = expectedGeneration ?? state.authGeneration;
  if (!isCurrentAuthGeneration(state, generation)) return Promise.resolve();
  if (!state.auth?.token) {
    stopAccountSyncTimer(state);
    $("account-label").textContent = "登录账号";
    $("account-dot").className = "dot";
    $("account-logged-out").hidden = false;
    $("account-logged-in").hidden = true;
    clearAccountDeviceSnapshot(state);
    return Promise.resolve();
  }

  const auth = state.auth;
  $("account-label").textContent = auth.user?.username || "已登录";
  $("account-dot").className = "dot online";
  $("account-logged-out").hidden = true;
  $("account-logged-in").hidden = false;
  $("acc-user-title").textContent = `账号：${auth.user?.username || ""}`;
  $("acc-user-meta").textContent = `服务器：${auth.serverUrl}`;

  const inFlight = state.syncInFlight;
  if (inFlight) {
    if (inFlight.generation === generation) {
      if (heartbeat) inFlight.refreshAfter = true;
      return inFlight.promise;
    }
    return inFlight.promise.then(() => {
      if (!isCurrentAuthGeneration(state, generation)) return;
      return syncAccountAndDevices(state, showToast, quiet, { heartbeat, expectedGeneration: generation });
    });
  }

  ensureAccountSyncTimer(state, showToast);
  const flight = { generation, promise: null, refreshAfter: false };
  state.syncInFlight = flight;
  flight.promise = runAccountDeviceSync(state, showToast, quiet, generation, auth, heartbeat).finally(() => {
    if (state.syncInFlight === flight) state.syncInFlight = null;
    if (flight.refreshAfter && isCurrentAuthGeneration(state, generation) && state.auth?.token) {
      void syncAccountAndDevices(state, showToast, true, { heartbeat: true, expectedGeneration: generation });
    }
  });
  return flight.promise;
}
