//! Plane 0 双通道有界控制队列：为不可丢弃输入与信令预留专属槽位（Finding 3.2）。
//!
//! 设计原因：单条 256 槽有界通道被高频 `MouseWheel` 或大文本 `ClipboardUpdate` 填满时，
//! `KeyUp` / `MouseButtonUp` / `ReleaseAllModifiers` / `SwitchDisplay` / `Pong` / `WebRtcSignal`
//! 会被连带丢弃导致远端卡键、卡拖拽或断连。此处拆为 `192` 普通 + `64` 关键双通道（总容量仍 256），
//! 接收端 `biased;` 优先排空关键通道，确保任何拥塞下关键控制帧仍有专属容量与最低延迟。
//!
//! @author kongweiguang

use nndesk_proto::{
    ControlMessage, KeyState, ReliableInputEvent, try_decode_control_frame_tolerant,
};
use tokio::sync::mpsc;

/// Plane 0 控制发送总有界容量（与原单通道上限保持一致）。
pub const CONTROL_CHANNEL_CAPACITY: usize = 256;

/// 专用于不可丢弃关键控制帧的预留槽位数。
pub const CRITICAL_CONTROL_RESERVE: usize = 64;

/// 普通可背压控制帧的最大排队槽位数（`256 - 64 = 192`）。
pub const NORMAL_CONTROL_CAPACITY: usize = CONTROL_CHANNEL_CAPACITY - CRITICAL_CONTROL_RESERVE;

/// 判定一条已编码 Plane 0 控制帧是否属于不可丢弃的关键控制类。
///
/// 约束：解码失败或新版未知枚举保守归为普通通道，避免畸形帧挤占关键预留槽。
pub fn is_critical_control_frame(framed: &[u8]) -> bool {
    let Ok(Some((Some(msg), _))) = try_decode_control_frame_tolerant(framed) else {
        return false;
    };
    matches!(
        msg,
        ControlMessage::InputReliable(
            ReliableInputEvent::Key {
                state: KeyState::Released,
                ..
            } | ReliableInputEvent::MouseButton {
                state: KeyState::Released,
                ..
            } | ReliableInputEvent::ReleaseAllModifiers
        ) | ControlMessage::SwitchDisplay { .. }
            | ControlMessage::Pong { .. }
            | ControlMessage::WebRtcSignal { .. }
            | ControlMessage::RequestIdr { .. }
    )
}

/// Plane 0 分级控制发送端。
pub struct ControlSender {
    critical: mpsc::Sender<Vec<u8>>,
    normal: mpsc::Sender<Vec<u8>>,
}

impl ControlSender {
    /// 非阻塞入队已编码控制帧：关键帧走预留 64 槽，普通帧走 192 槽。
    pub fn try_send(&self, framed: Vec<u8>) -> Result<(), &'static str> {
        let tx = if is_critical_control_frame(&framed) {
            &self.critical
        } else {
            &self.normal
        };
        match tx.try_send(framed) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err("Plane 0 控制通道已满，请稍后重试"),
            Err(mpsc::error::TrySendError::Closed(_)) => Err("Plane 0 控制通道已关闭"),
        }
    }
}

/// Plane 0 分级控制接收端（优先排空关键控制帧，且安全处理任一分支先行关闭）。
pub struct ControlReceiver {
    critical: mpsc::Receiver<Vec<u8>>,
    normal: mpsc::Receiver<Vec<u8>>,
    critical_open: bool,
    normal_open: bool,
}

impl ControlReceiver {
    /// 取出下一条待发送控制帧；两通道同时就绪时恒优先返回关键控制帧。
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            if !self.critical_open && !self.normal_open {
                return None;
            }
            tokio::select! {
                biased;
                res = self.critical.recv(), if self.critical_open => match res {
                    Some(frame) => return Some(frame),
                    None => self.critical_open = false,
                },
                res = self.normal.recv(), if self.normal_open => match res {
                    Some(frame) => return Some(frame),
                    None => self.normal_open = false,
                },
            }
        }
    }
}

/// 创建总容量 256 的双通道有界控制队列（64 关键预留 + 192 普通）。
pub fn bounded_control_channel() -> (ControlSender, ControlReceiver) {
    let (critical_tx, critical_rx) = mpsc::channel(CRITICAL_CONTROL_RESERVE);
    let (normal_tx, normal_rx) = mpsc::channel(NORMAL_CONTROL_CAPACITY);
    (
        ControlSender {
            critical: critical_tx,
            normal: normal_tx,
        },
        ControlReceiver {
            critical: critical_rx,
            normal: normal_rx,
            critical_open: true,
            normal_open: true,
        },
    )
}
