// @author kongweiguang
// 账号会话持久化与跨标签页所有权判定：只有严格匹配旧 Token 和归一化服务器的存储才可清理。

export const AUTH_SESSION_KEY = "nndesk_web_auth_session_v1";

/**
 * 规范化后端基准 URL（去除末尾斜杠）；为空时回退当前页面 `location.origin`。
 */
export function normalizeServerBase(rawUrl) {
  const trimmed = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (trimmed) return trimmed;
  return typeof window !== "undefined" ? window.location.origin : "";
}

/** 安全读取认证存储原文；存储不可用时返回 null，供提交前后精确比较。 */
export function readRawAuthSession() {
  try {
    return localStorage.getItem(AUTH_SESSION_KEY);
  } catch {
    return null;
  }
}

/** 读取已登录的账号 Bearer Token 会话；损坏或不可用的存储按未登录处理。 */
export function loadAuthSession() {
  try {
    const raw = readRawAuthSession();
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

/** 保存或清除账号 Bearer Token 会话；需要条件清理时必须改用下方匹配函数。 */
export function saveAuthSession(session) {
  try {
    if (session) localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(session));
    else localStorage.removeItem(AUTH_SESSION_KEY);
  } catch {}
}

/**
 * 仅在认证存储原文未被其他会话替换时写入新会话。
 * 即使 storage 事件尚未送达也能阻止迟到认证响应覆盖 Bob；写入失败同样返回 saved:false，绝不谎报成功。
 */
export function saveAuthSessionIfUnchanged(expectedRawSession, nextSession) {
  const currentRaw = readRawAuthSession();
  const currentSession = loadAuthSession();
  if (currentRaw !== expectedRawSession && Boolean(currentSession?.token)) {
    return { saved: false, currentSession };
  }
  try {
    localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(nextSession));
    return { saved: true, currentSession: nextSession };
  } catch {
    return { saved: false, currentSession };
  }
}

/** 判断持久化会话是否仍属于调用方捕获的旧账号，URL 归一化后 Token 必须严格一致。 */
export function authSessionMatches(session, expectedServerUrl, expectedToken) {
  return Boolean(
    session &&
      typeof session === "object" &&
      typeof session.token === "string" &&
      session.token === String(expectedToken || "") &&
      normalizeServerBase(session.serverUrl) === normalizeServerBase(expectedServerUrl)
  );
}

/**
 * 仅清理仍与旧会话匹配的持久化登录状态；其他标签页已经写入新账号时返回 false 且绝不删除。
 * 读取与删除集中在此处，供显式登出、401 过期和跨标签页会话清理共同遵守同一所有权规则。
 */
export function clearAuthSessionIfMatching(expectedServerUrl, expectedToken) {
  if (!expectedToken) return false;
  const current = loadAuthSession();
  if (!authSessionMatches(current, expectedServerUrl, expectedToken)) return false;
  try {
    localStorage.removeItem(AUTH_SESSION_KEY);
    return true;
  } catch {
    return false;
  }
}

/** 判断存储中是否已出现其他账号会话；身份轮换前必须避让，防止旧页删除新页的浏览器密钥。 */
export function hasConflictingAuthSession(expectedServerUrl, expectedToken) {
  const current = loadAuthSession();
  return Boolean(current?.token) && !authSessionMatches(current, expectedServerUrl, expectedToken);
}
