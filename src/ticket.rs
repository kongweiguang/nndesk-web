//! `nnd1:` 协助分享票据（复用 `nndesk_proto::ticket` SSOT）、智能口令拆分与浏览器 Ed25519 身份派生。
//!
//! 设计原因：直接复用 `nndesk-proto` 的 `ShareTicket` / `blake3_hash`，消除重复 Base64URL/JSON
//! 编解码并剔除 `base64`/`blake3` 直接依赖；本模块仅保留浏览器特有的智能分享文案 PIN 提取与密钥派生。
//!
//! @author kongweiguang

use iroh::SecretKey;
use nndesk_proto::{EndpointIdentity, blake3_hash};
pub use nndesk_proto::{SHARE_TICKET_PREFIX, ShareTicket, TicketPeerAddress};
use serde::{Deserialize, Serialize};

/// 智能口令解析结果：分离出目标（`nnd1:...` 票据或裸 `EndpointId`）、可选 6 位 PIN 与解码后的票据。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParsedShareInput {
    pub target: String,
    pub pin: Option<String>,
    pub ticket: Option<ShareTicket>,
}

/// 智能解析用户粘贴的远程协助文本（支持 `nnd1:...` 票据、裸 `EndpointId` 或带验证码的完整口令）。
///
/// 约束：全部基于 UTF-8 字符边界定位，安全处理中文全角冒号/空格/换行，绝不发生字节切片 panic。
pub fn parse_assist_share_input(raw: &str) -> ParsedShareInput {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedShareInput {
            target: String::new(),
            pin: None,
            ticket: None,
        };
    }

    if let Some(start) = trimmed.find(SHARE_TICKET_PREFIX) {
        let rest = &trimmed[start..];
        let ticket_len = rest
            .char_indices()
            .take_while(|(_, ch)| is_ticket_char(*ch))
            .last()
            .map(|(idx, ch)| idx + ch.len_utf8())
            .unwrap_or(0);
        if ticket_len > SHARE_TICKET_PREFIX.len() {
            let ticket_str = rest[..ticket_len].to_owned();
            let surrounding = format!("{} {}", &trimmed[..start], &rest[ticket_len..]);
            let pin = extract_pin_from_text(&surrounding);
            let ticket = ShareTicket::decode(&ticket_str).ok();
            return ParsedShareInput {
                target: ticket_str,
                pin,
                ticket,
            };
        }
    }

    let pin = extract_pin_from_text(trimmed);
    let target = if pin.is_some() {
        extract_endpoint_candidate(trimmed).unwrap_or_else(|| trimmed.to_owned())
    } else {
        trimmed.to_owned()
    };

    ParsedShareInput {
        target,
        pin,
        ticket: None,
    }
}

/// 由 32 字节密钥种子构造 `iroh::SecretKey` 并返回十六进制表示，用于持久化浏览器身份。
pub fn secret_key_from_hex(secret_hex: &str) -> Result<SecretKey, String> {
    let raw = hex::decode(secret_hex.trim())
        .map_err(|err| format!("Ed25519 私钥十六进制格式错误：{err}"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "Ed25519 私钥长度必须为 32 字节（64 位十六进制）".to_owned())?;
    Ok(SecretKey::from_bytes(&bytes))
}

/// 生成全新的 32 字节全熵密码学随机 Ed25519 私钥（64 位小写十六进制）。
///
/// 设计原因：采集 3 组 UUIDv4（共 366 bit CSPRNG 随机熵，自动复用原生与 wasm32 的 `crypto.getRandomValues`）
/// 经 `nndesk_proto::blake3_hash` 压缩为均匀 256-bit 种子，消除 UUIDv4 固定版本/变体位偏差。
pub fn generate_secret_key_hex() -> String {
    let mut raw = [0u8; 48];
    raw[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    raw[16..32].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    raw[32..48].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let sk = SecretKey::from_bytes(&blake3_hash(&raw));
    hex::encode(sk.to_bytes())
}

/// 从十六进制 Ed25519 私钥派生标准 64 字符 `EndpointId` 公钥字符串。
pub fn public_endpoint_id_from_secret(secret_hex: &str) -> Result<String, String> {
    let sk = secret_key_from_hex(secret_hex)?;
    Ok(sk.public().to_string())
}

/// 判断字符是否属于 `nnd1:...` 有效载荷字符集。
fn is_ticket_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, ':' | '-' | '_' | '.' | '+' | '/' | '=')
}

/// 从分享口令文本中提取 6 位数字验证码（先匹配中英文标签，再匹配分组 `NNN NNN` 或独立 6 位数字）。
fn extract_pin_from_text(text: &str) -> Option<String> {
    for label in ["验证码", "PIN", "pin", "Pin", "口令", "密码"] {
        if let Some(pos) = text.find(label) {
            let tail = &text[pos + label.len()..];
            let mut digits = String::with_capacity(6);
            let mut started = false;
            for ch in tail.chars() {
                if ch.is_ascii_digit() {
                    started = true;
                    digits.push(ch);
                    if digits.len() == 6 {
                        return Some(digits);
                    }
                } else if (!started && (ch.is_whitespace() || matches!(ch, ':' | '：' | '=' | '-')))
                    || (started && (ch == ' ' || ch == '-'))
                {
                    continue;
                } else {
                    break;
                }
            }
        }
    }

    let tokens: Vec<&str> = text
        .split(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    ':' | '：' | ',' | '，' | ';' | '；' | '(' | ')' | '（' | '）'
                )
        })
        .filter(|tok| !tok.is_empty())
        .collect();

    for window in tokens.windows(2) {
        if window[0].len() == 3
            && window[1].len() == 3
            && window[0].bytes().all(|b| b.is_ascii_digit())
            && window[1].bytes().all(|b| b.is_ascii_digit())
        {
            return Some(format!("{}{}", window[0], window[1]));
        }
    }

    tokens
        .into_iter()
        .find(|token| token.len() == 6 && token.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_owned)
}

/// 从含验证码的文本中提取最像 `EndpointId`（64 位十六进制或合法 `EndpointIdentity`）的目标 token。
fn extract_endpoint_candidate(text: &str) -> Option<String> {
    text.split(|ch: char| ch.is_whitespace() || matches!(ch, ':' | '：' | ',' | '，' | ';' | '；'))
        .find(|tok| {
            tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit())
                || (tok.len() >= 16
                    && tok.len() <= 128
                    && !tok.bytes().all(|b| b.is_ascii_digit())
                    && EndpointIdentity::parse(tok).is_ok())
        })
        .map(str::to_owned)
}
