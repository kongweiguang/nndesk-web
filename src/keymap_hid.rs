//! W3C `KeyboardEvent.code` → USB HID Usage Page 0x07 与 Windows PS/2 Set-1 扫描码映射桥。
//!
//! 设计原因：完全复用 `nndesk_proto::hid_keymap` 唯一跨平台键码枢纽，杜绝在 JS 层或此处
//! 重复维护别名表；仅做 W3C 特有前缀（`Key*` / `Digit*`）与少数别名归一化，再交由 `key_name_to_hid`。
//!
//! @author kongweiguang

use nndesk_proto::hid_keymap::{
    MacKeyMapping, ModifierMappingPolicy, hid_to_win_scancode, key_name_to_hid,
};
use nndesk_proto::{DeviceOs, KeyState, ModifierFlags, ReliableInputEvent};

/// 将 W3C `KeyboardEvent.code` 规范化为 USB HID Usage ID（复用 `nndesk_proto::hid_keymap`）。
///
/// 约束：浏览器 `KeyboardEvent.code` 表示物理键位而不受输入法影响，优先于 `event.key`。
pub fn dom_code_to_hid(code: &str) -> Option<u16> {
    if let Some(letter) = code.strip_prefix("Key")
        && letter.len() == 1
        && letter.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return key_name_to_hid(letter);
    }
    if let Some(digit) = code.strip_prefix("Digit")
        && digit.len() == 1
        && digit.bytes().all(|b| b.is_ascii_digit())
    {
        return key_name_to_hid(digit);
    }
    let alias = match code {
        "IntlYen" => "backslash",
        "OSLeft" => "metaleft",
        "OSRight" => "metaright",
        other => other,
    };
    key_name_to_hid(alias)
}

/// 构造发往远端的 `ReliableInputEvent::Key`：将浏览器物理键位转换为目标 OS 适配后的 HID 与 Set-1 扫描码。
///
/// 取舍：当 `swap_ctrl_cmd == true` 且本地与远端 OS 跨 Windows/Linux ↔ macOS 时自动应用
/// `ModifierMappingPolicy::for_os_pair` 重映射修饰键与标志位；无法识别的键位直接返回 `None`。
pub fn build_key_event(
    dom_code: &str,
    pressed: bool,
    modifier_bits: u8,
    local_os: DeviceOs,
    remote_os: DeviceOs,
    swap_ctrl_cmd: bool,
) -> Option<ReliableInputEvent> {
    let raw_hid = dom_code_to_hid(dom_code)?;
    let policy = if swap_ctrl_cmd {
        ModifierMappingPolicy::for_os_pair(local_os, remote_os, MacKeyMapping::ctrl_command_swap())
    } else {
        ModifierMappingPolicy::Identity
    };
    let remapped_hid = policy.remap_hid_usage(raw_hid);
    let remapped_mods = policy.remap_modifier_flags(ModifierFlags(modifier_bits));
    let scancode = hid_to_win_scancode(remapped_hid)
        .map(|sc| sc.to_wire_scancode())
        .unwrap_or(0);

    Some(ReliableInputEvent::Key {
        scancode,
        hid_usage: Some(remapped_hid),
        state: if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        },
        modifiers: remapped_mods,
    })
}

/// 将字符串形式的 OS 标识（如 `"windows"` / `"macos"` / `"linux"`）解析为领域 `DeviceOs`。
pub fn parse_device_os(raw: &str) -> DeviceOs {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" => DeviceOs::Windows,
        "macos" | "mac" | "darwin" => DeviceOs::MacOs,
        "linux" => DeviceOs::Linux,
        _ => DeviceOs::Unknown,
    }
}
