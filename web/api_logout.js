// @author kongweiguang
// 登出编排：先解析旧浏览器身份，再分别执行设备解绑与账号吊销并返回真实结果。

import { apiFetch, deleteDevice } from "./api_http.js";
import {
  authSessionMatches,
  clearAuthSessionIfMatching,
  hasConflictingAuthSession,
  loadAuthSession,
} from "./api_session.js";

/**
 * 退出登录并分别报告设备解绑与账号吊销结果。
 *
 * 设计约束：旧 EndpointId 必须在浏览器身份轮换前解析；DELETE 失败不阻断 POST 吊销，
 * 无法解析身份时明确返回 skipped。本地会话只按旧 Token 条件清理，迟到响应绝不删除新账号。
 */
export async function logoutAccount(
  baseUrl,
  token,
  endpointId = "",
  { rotateIdentity = true, resolveEndpointId = null } = {}
) {
  const savedSession = loadAuthSession();
  const savedSessionMatches = authSessionMatches(savedSession, baseUrl, token);
  const hasConflictAtStart = hasConflictingAuthSession(baseUrl, token);
  let resolvedEndpointId = String(endpointId ?? "").trim();
  if (!resolvedEndpointId && savedSessionMatches) {
    resolvedEndpointId = String(
      savedSession.localEndpointId || savedSession.endpointId || ""
    ).trim();
  }

  clearAuthSessionIfMatching(baseUrl, token);
  // 存储已属于新账号时不得用当前 WASM 身份猜测旧解绑目标，避免把新浏览器误报为已解绑。
  if (!resolvedEndpointId && !hasConflictAtStart && typeof resolveEndpointId === "function") {
    try {
      const resolved = await resolveEndpointId();
      resolvedEndpointId = String(resolved?.endpoint_id || resolved || "").trim();
    } catch {
      resolvedEndpointId = "";
    }
  }

  // 解析身份期间其他标签页可能已登录新账号；出现冲突会话时保留其浏览器密钥。
  if (rotateIdentity && !hasConflictingAuthSession(baseUrl, token)) {
    try {
      localStorage.removeItem("nndesk_web_ed25519_sk_v1");
    } catch {}
  }

  const result = {
    endpointId: resolvedEndpointId,
    unbindStatus: "skipped",
    unbound: null,
    unbindError: null,
    logoutStatus: token ? "failed" : "skipped",
    logoutError: null,
  };
  if (token && resolvedEndpointId) {
    try {
      await deleteDevice(baseUrl, token, resolvedEndpointId, { allowNotFound: true });
      result.unbindStatus = "unbound";
      result.unbound = true;
    } catch (err) {
      result.unbindStatus = "failed";
      result.unbound = false;
      result.unbindError = err;
    }
  }
  if (token) {
    try {
      await apiFetch(baseUrl, "/api/v1/auth/logout", { method: "POST", token });
      result.logoutStatus = "revoked";
    } catch (err) {
      result.logoutStatus = "failed";
      result.logoutError = err;
    }
  }
  return result;
}
