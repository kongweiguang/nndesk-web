// @author kongweiguang
// 账号设备快照的纯投影：区分可远控主机与只读 controller 展示行。

/**
 * 将账号快照拆为可远控主机与只读主控端；委托桌面主控折叠到对应主机行展示。
 */
export function projectAccountDevices(rawDevices, { localEndpointId = "", localName = "", localOs = "" } = {}) {
  if (!Array.isArray(rawDevices)) throw new Error("服务器返回的设备列表格式无效");

  const endpointKey = (value) => String(value ?? "").trim().toLowerCase();
  const isMobileOs = (os) => os === "android" || os === "ios";
  const hosts = [];
  const controllers = [];
  for (const device of rawDevices) {
    if (!device || typeof device !== "object") continue;
    const os = String(device.os ?? "").trim().toLowerCase();
    const role = String(device.role ?? "").trim().toLowerCase();
    if (role === "controller" || isMobileOs(os)) controllers.push(device);
    else hosts.push(device);
  }

  const hostEndpointSet = new Set(hosts.map((device) => endpointKey(device.endpoint_id)).filter(Boolean));
  const localKey = endpointKey(localEndpointId);
  const localDevice = {
    endpoint_id: localEndpointId,
    name: localName || "当前浏览器",
    os: localOs,
    client_kind: "web",
    role: "controller",
    is_local: true,
    online: true,
    last_seen_at: null,
    kind_label: "本机 · 浏览器主控端",
  };
  const seen = new Set([localKey]);
  const remoteControllers = [];

  for (const controller of controllers) {
    const endpointId = String(controller.endpoint_id ?? "").trim();
    const key = endpointKey(endpointId);
    const hostEndpointId = endpointKey(controller.host_endpoint_id);
    if (key === localKey || (hostEndpointId && hostEndpointSet.has(hostEndpointId)) || seen.has(key)) continue;
    seen.add(key);

    const os = String(controller.os ?? "").trim().toLowerCase();
    const clientKind = String(controller.client_kind ?? "").trim().toLowerCase();
    const kindLabel =
      clientKind === "mobile" || isMobileOs(os)
        ? "手机主控端"
        : clientKind === "web"
          ? "浏览器主控端"
          : clientKind === "desktop"
            ? "桌面主控端"
            : "主控端";
    remoteControllers.push({ ...controller, kind_label: kindLabel });
  }

  // 排序保持稳定、可预测：在线优先，其次手机，再按名称与 EndpointId 排序。
  const controllerRank = (device) => {
    const clientKind = String(device.client_kind ?? "").toLowerCase();
    return clientKind === "mobile" || isMobileOs(String(device.os ?? "").toLowerCase())
      ? 0
      : clientKind === "web" || clientKind === "desktop"
        ? 1
        : 2;
  };
  remoteControllers.sort((a, b) => {
    const onlineOrder = Number(Boolean(b.online)) - Number(Boolean(a.online));
    if (onlineOrder) return onlineOrder;
    const kindOrder = controllerRank(a) - controllerRank(b);
    if (kindOrder) return kindOrder;
    const nameOrder = String(a.name ?? "").toLowerCase().localeCompare(String(b.name ?? "").toLowerCase());
    return nameOrder || endpointKey(a.endpoint_id).localeCompare(endpointKey(b.endpoint_id));
  });

  return { devices: hosts, moreDevices: [localDevice, ...remoteControllers] };
}
