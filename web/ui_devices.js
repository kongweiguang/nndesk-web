// @author kongweiguang
// 账号设备投影、分型选择与只读主控端列表/详情渲染。

import { projectAccountDevices } from "./api.js";
import { detectBrowserClientName, detectBrowserOs } from "./transport.js";
import { createOsBadgeElement, formatOsName } from "./ui_icons.js";

const $ = (id) => document.getElementById(id);

/**
 * 统一设置带类型的设备选择，信息节点不会落入主机操作分支。
 */
export function setSelectedItem(state, item) {
  state.selectedItem = item;
}

/**
 * 构造本机浏览器只读行；保持退出登录和零主机状态下「更多」仍可访问。
 */
export function localBrowserDevice(state) {
  const ua = navigator.userAgent || "";
  const localOs = /iPhone|iPad/i.test(ua)
    ? "ios"
    : /Android/i.test(ua)
      ? "android"
      : detectBrowserOs();
  return projectAccountDevices([], {
    localEndpointId: state.localEndpointId || "",
    localName: detectBrowserClientName(),
    localOs,
  }).moreDevices[0];
}

/**
 * 退出或切换账号时立即撤下旧账号快照，并清除可能指向远控主机的选择。
 */
export function clearAccountDeviceSnapshot(state) {
  state.devices = [];
  state.moreDevices = [localBrowserDevice(state)];
  setSelectedItem(state, null);
  renderDevices(state);
}

/**
 * 切换主控制台视图（`assist` / `devices` / `account` / `settings`），并按主机类型标记侧栏选择。
 */
export function switchConsoleView(state, view) {
  if (view === "assist" || view === "devices") state.lastMainView = view;
  state.activeConsoleView = view;
  for (const name of ["assist", "devices", "account", "settings"]) {
    const section = $(`view-${name}`);
    if (section) section.hidden = name !== view;
  }
  document.querySelectorAll('.sidebar .nav-item[data-nav]').forEach((button) => {
    const isAssist = button.dataset.nav === "assist";
    const isSelectedHost =
      button.dataset.ep &&
      state.selectedItem?.kind === "host" &&
      button.dataset.ep === state.selectedItem.endpointId;
    button.classList.toggle("active", (view === "assist" && isAssist) || (view === "devices" && Boolean(isSelectedHost)));
  });
  $("btn-nav-account")?.classList.toggle("active", view === "account");
  $("btn-nav-settings")?.classList.toggle("active", view === "settings");
}

/**
 * 以稳定文字展示主控端平台，覆盖 Android/iOS 与桌面系统的服务端枚举。
 */
function controllerPlatformName(os) {
  const value = String(os ?? "").trim().toLowerCase();
  if (value === "android") return "Android";
  if (value === "ios") return "iOS";
  if (value === "windows") return "Windows";
  if (value === "macos" || value === "darwin") return "macOS";
  if (value === "linux") return "Linux";
  return value || "未知";
}

/**
 * 渲染只读主控端详情；信息节点不复用包含远控操作的设备工作台。
 */
function renderInfoPane(device) {
  const osSlot = $("dev-info-os-slot");
  if (osSlot) {
    osSlot.innerHTML = "";
    const platformBadge = document.createElement("span");
    platformBadge.className = "device-info-platform-badge";
    platformBadge.textContent = controllerPlatformName(device.os);
    osSlot.appendChild(platformBadge);
  }
  $("dev-info-title").textContent = device.name || device.endpoint_id || "主控端";
  $("dev-info-role-badge").textContent = device.is_local ? "本机" : "主控端";
  const statusBadge = $("dev-info-status-badge");
  statusBadge.className = `status-badge${device.online ? " online" : ""}`;
  statusBadge.innerHTML = `<span class="dot${device.online ? " online" : ""}"></span>${device.online ? "在线" : "离线"}`;
  $("dev-info-platform").textContent = controllerPlatformName(device.os);
  $("dev-info-kind").textContent = device.kind_label || "主控端";
  $("dev-info-online").textContent = device.online ? "在线" : "离线";
  $("dev-info-endpoint").textContent = device.endpoint_id || "暂不可用";

  const lastSeenRow = $("dev-info-last-seen-row");
  lastSeenRow.hidden = !device.last_seen_at;
  $("dev-info-last-seen").textContent = device.last_seen_at ? String(device.last_seen_at) : "";
  const relayInfo = device.relay_url || device.relay_info || "";
  const relayRow = $("dev-info-relay-row");
  relayRow.hidden = !relayInfo;
  $("dev-info-relay").textContent = typeof relayInfo === "string" ? relayInfo : JSON.stringify(relayInfo);
  $("btn-dev-info-copy-ep").disabled = !device.endpoint_id;
}

/**
 * 渲染主机列表、始终可展开的「更多」只读节点列表，以及按选择类型隔离的详情面板。
 */
export function renderDevices(state) {
  const devices = Array.isArray(state.devices) ? state.devices : [];
  const remoteMore = Array.isArray(state.moreDevices) ? state.moreDevices.filter((item) => !item?.is_local) : [];
  state.moreDevices = [localBrowserDevice(state), ...remoteMore];

  const listEl = $("sidebar-device-list");
  const countEl = $("devices-count");
  const onlineCount = devices.filter((device) => device.online).length;
  if (countEl) countEl.textContent = `${onlineCount}/${devices.length}`;

  if (listEl) {
    listEl.innerHTML = "";
    listEl.hidden = Boolean(state.devicesCollapsed);
    if (!state.auth?.token) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "sidebar-hint-btn";
      button.textContent = "登录账号以同步设备…";
      button.onclick = () => switchConsoleView(state, "account");
      listEl.appendChild(button);
    } else if (!devices.length) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "sidebar-hint-btn";
      button.textContent = "暂无受控电脑（点击查看）";
      button.onclick = () => switchConsoleView(state, "devices");
      listEl.appendChild(button);
    } else {
      for (const device of devices) {
        const endpointId = String(device.endpoint_id ?? "");
        const isSelected =
          state.activeConsoleView === "devices" &&
          state.selectedItem?.kind === "host" &&
          state.selectedItem.endpointId === endpointId;
        const button = document.createElement("button");
        button.type = "button";
        button.className = `nav-item${isSelected ? " active" : ""}${device.online ? "" : " offline"}`;
        button.dataset.nav = "devices";
        button.dataset.ep = endpointId;
        const dot = document.createElement("span");
        dot.className = `dot${device.online ? " online" : ""}`;
        const osIcon = createOsBadgeElement(device.os, Boolean(device.online), "sm");
        const name = document.createElement("span");
        name.className = "nav-item-name";
        name.textContent = device.name || endpointId.slice(0, 12);
        button.append(dot, osIcon, name);
        button.onclick = () => {
          setSelectedItem(state, { kind: "host", endpointId });
          switchConsoleView(state, "devices");
          renderDevices(state);
        };
        listEl.appendChild(button);
      }
    }
  }

  const moreList = $("sidebar-more-list");
  const moreCount = $("more-devices-count");
  const moreToggle = $("btn-more-toggle");
  if (moreCount) moreCount.textContent = String(state.moreDevices.length);
  if (moreToggle) moreToggle.setAttribute("aria-expanded", String(!state.moreCollapsed));
  $("more-chevron")?.classList.toggle("collapsed", Boolean(state.moreCollapsed));
  if (moreList) {
    moreList.innerHTML = "";
    moreList.hidden = Boolean(state.moreCollapsed);
    for (const device of state.moreDevices) {
      const endpointId = String(device.endpoint_id ?? "");
      const isSelected =
        state.selectedItem?.kind === "info" &&
        state.selectedItem.endpointId.toLowerCase() === endpointId.toLowerCase();
      const button = document.createElement("button");
      button.type = "button";
      button.className = `more-device-item${isSelected ? " selected" : ""}${device.online ? "" : " offline"}`;
      button.title = device.name || endpointId;
      const dot = document.createElement("span");
      dot.className = `dot${device.online ? " online" : ""}`;
      const platform = document.createElement("span");
      platform.className = "more-device-platform";
      platform.textContent = controllerPlatformName(device.os);
      const name = document.createElement("span");
      name.className = "more-device-name";
      name.textContent = device.name || endpointId.slice(0, 12) || "当前浏览器";
      button.append(dot, platform, name);
      if (device.is_local) {
        const localPill = document.createElement("span");
        localPill.className = "more-local-pill";
        localPill.textContent = "本机";
        button.appendChild(localPill);
      }
      button.onclick = () => {
        setSelectedItem(state, { kind: "info", endpointId });
        switchConsoleView(state, "devices");
        renderDevices(state);
      };
      moreList.appendChild(button);
    }
  }

  const emptyCard = $("dev-empty-card");
  const workbench = $("dev-workbench");
  const infoPane = $("dev-info-pane");
  let selectedInfo = null;
  let selectedHost = null;
  if (state.selectedItem?.kind === "info") {
    const selectedEndpointId = state.selectedItem.endpointId.toLowerCase();
    selectedInfo = state.moreDevices.find(
      (device) => String(device.endpoint_id ?? "").toLowerCase() === selectedEndpointId
    );
    if (!selectedInfo) setSelectedItem(state, null);
  } else if (state.selectedItem?.kind === "host") {
    selectedHost = devices.find((device) => String(device.endpoint_id ?? "") === state.selectedItem.endpointId);
    if (!selectedHost) setSelectedItem(state, null);
  }

  if (selectedInfo) {
    if (emptyCard) emptyCard.hidden = true;
    if (workbench) workbench.hidden = true;
    if (infoPane) infoPane.hidden = false;
    renderInfoPane(selectedInfo);
    return;
  }
  if (infoPane) infoPane.hidden = true;

  if (!selectedHost) {
    if (emptyCard) emptyCard.hidden = false;
    if (workbench) workbench.hidden = true;
    const isLoggedIn = Boolean(state.auth?.token);
    if ($("dev-empty-title")) {
      $("dev-empty-title").textContent = devices.length
        ? "请选择一台受控电脑"
        : isLoggedIn
          ? "当前账号下暂无已注册的受控电脑"
          : "登录账号以同步你的受控电脑";
    }
    if ($("dev-empty-desc")) {
      $("dev-empty-desc").textContent = devices.length
        ? "从左侧「我的设备」选择主机后，可查看状态并使用远程控制工具。"
        : isLoggedIn
          ? "在需要被控的电脑上安装 nnDesk 桌面端并登录同一账号后，将自动出现在左侧「我的设备」列表。"
          : "登录后将自动把当前浏览器注册为同账号主控节点，一键免密直连在线设备。";
    }
    if ($("btn-dev-empty-action")) {
      $("btn-dev-empty-action").textContent = isLoggedIn ? "立即同步设备" : "前往登录";
    }
    return;
  }

  if (emptyCard) emptyCard.hidden = true;
  if (workbench) workbench.hidden = false;
  const osSlot = $("dev-os-slot");
  if (osSlot) {
    osSlot.innerHTML = "";
    osSlot.appendChild(createOsBadgeElement(selectedHost.os, Boolean(selectedHost.online), "lg"));
  }
  $("dev-title").textContent = selectedHost.name || selectedHost.endpoint_id.slice(0, 12);
  $("dev-status-badge").className = `status-badge${selectedHost.online ? " online" : ""}`;
  $("dev-status-badge").innerHTML = `<span class="dot${selectedHost.online ? " online" : ""}"></span>${selectedHost.online ? "在线" : "离线"}`;
  const shortEndpointId = `${selectedHost.endpoint_id.slice(0, 14)}…`;
  $("dev-summary").textContent = `${formatOsName(selectedHost.os)} · 同账号 Ed25519 免密信任 · ${shortEndpointId}`;
  const canConnect = Boolean(selectedHost.online && state.auth?.token);
  $("btn-dev-connect").disabled = !canConnect;
  $("btn-dev-viewonly").disabled = !canConnect;
  $("btn-dev-files").disabled = !canConnect;
  $("btn-dev-force-relay").disabled = !canConnect;
}
