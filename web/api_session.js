// @author kongweiguang
// 账号会话持久化与跨标签页所有权判定：单次快照、Web Locks 互斥及无锁同步降级。

export const AUTH_SESSION_KEY = "nndesk_web_auth_session_v1";
export const AUTH_SESSION_LOCK_NAME = "nndesk_web_auth_session_v1_lock";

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

/** 纯解析认证存储原文；空值或畸形 JSON 统一按未登录处理，不产生任何存储副作用。 */
export function parseRawAuthSession(raw) {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/** 同一操作只读取一次存储，确保原文比较与会话判定使用完全相同的快照。 */
function readAuthSessionSnapshot() {
  const raw = readRawAuthSession();
  return { raw, session: parseRawAuthSession(raw) };
}

/** 读取已登录的账号 Bearer Token 会话；损坏或不可用的存储按未登录处理。 */
export function loadAuthSession() {
  return parseRawAuthSession(readRawAuthSession());
}

/** 保存或清除账号 Bearer Token 会话；需要条件清理时必须改用下方匹配函数。 */
export function saveAuthSession(session) {
  try {
    if (session) localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(session));
    else localStorage.removeItem(AUTH_SESSION_KEY);
  } catch {}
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
 * 在跨标签页同名锁内执行短时同步存储操作；无 Web Locks 时直接执行，保持旧浏览器和测试环境可用。
 * 调用方不得把网络请求、WASM 或设备同步放进 fn，避免长时间独占认证存储锁。
 */
export async function withAuthSessionLock(fn) {
  if (typeof navigator !== "undefined" && typeof navigator.locks?.request === "function") {
    return navigator.locks.request(AUTH_SESSION_LOCK_NAME, async () => fn());
  }
  return fn();
}

/**
 * 认证提交的共享同步核心：shouldCommit 在锁内再次检查，所有分支均只读取一次存储快照。
 * conflict 表示其他有效会话已接管，stale 表示当前提交已失效，storage_error 必须交由表单明确提示。
 */
export function commitAuthSessionCore(expectedRawSession, nextSession, shouldCommit) {
  if (typeof shouldCommit === "function" && !shouldCommit()) {
    const { session } = readAuthSessionSnapshot();
    return { saved: false, reason: "stale", currentSession: session };
  }

  const { raw: currentRaw, session: currentSession } = readAuthSessionSnapshot();
  if (currentRaw !== expectedRawSession && Boolean(currentSession?.token)) {
    return { saved: false, reason: "conflict", currentSession };
  }
  try {
    localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(nextSession));
    return { saved: true, reason: "saved", currentSession: nextSession };
  } catch (err) {
    return { saved: false, reason: "storage_error", currentSession, error: err };
  }
}

/** 在认证存储锁内提交登录/注册结果，锁等待期间再次执行 shouldCommit，拒绝迟到旧提交。 */
export async function commitAuthSessionIfUnchanged(
  expectedRawSession,
  nextSession,
  { shouldCommit } = {}
) {
  return withAuthSessionLock(() =>
    commitAuthSessionCore(expectedRawSession, nextSession, shouldCommit)
  );
}

/** 无锁环境的同步兼容入口；返回(saved, reason, currentSession)及可能的存储错误。 */
export function saveAuthSessionIfUnchanged(expectedRawSession, nextSession) {
  return commitAuthSessionCore(expectedRawSession, nextSession);
}

/** 清理旧会话的同步核心；读取、匹配和删除使用同一快照，除空 Token 前置拒绝外只读一次。 */
function clearAuthSessionCore(expectedServerUrl, expectedToken) {
  if (!expectedToken) return false;
  const { session: current } = readAuthSessionSnapshot();
  if (!authSessionMatches(current, expectedServerUrl, expectedToken)) return false;
  try {
    localStorage.removeItem(AUTH_SESSION_KEY);
    return true;
  } catch {
    return false;
  }
}

/** 同步条件清理旧会话，供无 Web Locks 的环境及需要立即完成存储清理的调用方使用。 */
export function clearAuthSessionIfMatching(expectedServerUrl, expectedToken) {
  return clearAuthSessionCore(expectedServerUrl, expectedToken);
}

/** 在与登录/注册相同的锁内条件清理旧会话，避免旧登出删除并发写入的新账号。 */
export async function clearAuthSessionIfMatchingLocked(expectedServerUrl, expectedToken) {
  return withAuthSessionLock(() => clearAuthSessionCore(expectedServerUrl, expectedToken));
}

/** 判断存储中是否已出现其他账号会话；单次快照用于身份轮换和旧 DELETE 前置检查。 */
export function hasConflictingAuthSession(expectedServerUrl, expectedToken) {
  const { session: current } = readAuthSessionSnapshot();
  return Boolean(current?.token) && !authSessionMatches(current, expectedServerUrl, expectedToken);
}
