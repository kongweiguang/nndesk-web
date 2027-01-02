//! B03 / B10 / B11 确定性回归测试：有界流式读取、并发信号量上限与 JS `u53` 校验。
//!
//! @author kongweiguang

use std::collections::VecDeque;
use std::sync::Arc;

use nndesk_proto::{
    BulkChannelKind, ControlMessage, KeyState, MAX_BULK_FRAME_BYTES, MAX_VIDEO_PAYLOAD_BYTES,
    ModifierFlags, MouseButton, ReliableInputEvent, WebRtcSignalKind, encode_control_frame,
};
use nndesk_web::codec::{
    encode_file_chunk_bulk_frame, encode_mouse_button_frame, wrap_webrtc_bulk_framed,
};
use nndesk_web::control_queue::{
    NORMAL_CONTROL_CAPACITY, bounded_control_channel, is_critical_control_frame,
};
use nndesk_web::stream_guard::{
    AsyncChunkReader, INITIAL_FRAME_BUFFER_CAP, JS_MAX_SAFE_INTEGER,
    MAX_CONCURRENT_VIDEO_RECEIVERS, read_bounded_length_prefixed_frame, read_bounded_payload,
    try_js_u53_checked,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// 内存分块读取桩：精确记录读取次数与请求切片大小，验证不按未校验帧头一次性分配或读满。
struct ScriptedReader {
    chunks: VecDeque<Vec<u8>>,
    reads: usize,
    max_buf_requested: usize,
}

impl ScriptedReader {
    /// 以固定切分粒度构造待读取字节流。
    fn from_bytes(data: &[u8], chunk_size: usize) -> Self {
        let chunks = if data.is_empty() {
            VecDeque::new()
        } else {
            data.chunks(chunk_size).map(|c| c.to_vec()).collect()
        };
        Self {
            chunks,
            reads: 0,
            max_buf_requested: 0,
        }
    }
}

impl AsyncChunkReader for ScriptedReader {
    /// 返回下一片测试字节；模拟网络短读与早 EOF。
    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        self.reads += 1;
        self.max_buf_requested = self.max_buf_requested.max(buf.len());
        let Some(mut next) = self.chunks.pop_front() else {
            return Ok(None);
        };
        let n = next.len().min(buf.len());
        buf[..n].copy_from_slice(&next[..n]);
        if n < next.len() {
            self.chunks.push_front(next.split_off(n));
        }
        Ok(Some(n))
    }
}

/// B03：伪造 32 MiB 载荷头但仅发送 16 字节后断开，绝不能触发 32 MiB 预分配或长循环。
#[tokio::test]
async fn fake_32mib_video_header_never_eagerly_allocates() {
    let mut reader = ScriptedReader::from_bytes(&[0xABu8; 16], 16);
    let err = read_bounded_payload(
        &mut reader,
        MAX_VIDEO_PAYLOAD_BYTES as usize,
        MAX_VIDEO_PAYLOAD_BYTES as usize,
        || true,
    )
    .await
    .expect_err("truncated 32MiB payload must fail");
    assert!(err.contains("提前结束"));
    assert_eq!(reader.max_buf_requested, INITIAL_FRAME_BUFFER_CAP);
    assert_eq!(reader.reads, 2);
}

/// B03：超出 `MAX_VIDEO_PAYLOAD_BYTES` 的载荷头在首次读取前即被拒绝。
#[tokio::test]
async fn oversize_payload_header_rejected_before_reading() {
    let mut reader = ScriptedReader::from_bytes(&[0u8; 128], 64);
    let err = read_bounded_payload(
        &mut reader,
        (MAX_VIDEO_PAYLOAD_BYTES as usize) + 1,
        MAX_VIDEO_PAYLOAD_BYTES as usize,
        || true,
    )
    .await
    .expect_err("oversize payload must fail");
    assert!(err.contains("超上限"));
    assert_eq!(reader.reads, 0);
}

/// B03：路由代际在分块读取中途过期时立即早停，绝不继续消费或扩容剩余载荷。
#[tokio::test]
async fn stale_generation_aborts_chunked_read_early() {
    let data = vec![0x5Au8; 512 * 1024];
    let mut reader = ScriptedReader::from_bytes(&data, 64 * 1024);
    let mut calls = 0usize;
    let res = read_bounded_payload(
        &mut reader,
        data.len(),
        MAX_VIDEO_PAYLOAD_BYTES as usize,
        || {
            calls += 1;
            calls <= 2
        },
    )
    .await
    .expect("stale abort returns Ok(None)");
    assert!(res.is_none());
    assert_eq!(reader.reads, 1);
}

/// B03：跨 0B / 1B / 64KiB / 多短读边界时，流式读取结果必须逐字节无损。
#[tokio::test]
async fn chunked_read_exact_across_boundaries() {
    for len in [0usize, 1, 64 * 1024, 64 * 1024 + 1, 150 * 1024 + 17] {
        let expected: Vec<u8> = (0..len).map(|i| ((i * 73) & 0xff) as u8).collect();
        let mut reader = ScriptedReader::from_bytes(&expected, 1200);
        let got = read_bounded_payload(&mut reader, len, MAX_VIDEO_PAYLOAD_BYTES as usize, || true)
            .await
            .expect("read succeeds")
            .expect("kept alive");
        assert_eq!(got, expected);
    }
}

/// B03：控制/批量帧长度前缀读取器复用同一有界分块策略，并识别空流 EOF 与超限头。
#[tokio::test]
async fn length_prefixed_reader_handles_eof_and_oversize() {
    let mut eof_reader = ScriptedReader::from_bytes(&[], 16);
    assert_eq!(
        read_bounded_length_prefixed_frame(&mut eof_reader, 1024)
            .await
            .expect("eof ok"),
        None
    );

    let oversize_hdr = (MAX_BULK_FRAME_BYTES as u32 + 1).to_be_bytes();
    let mut big_reader = ScriptedReader::from_bytes(&oversize_hdr, 2);
    let err = read_bounded_length_prefixed_frame(&mut big_reader, MAX_BULK_FRAME_BYTES)
        .await
        .expect_err("oversize must fail");
    assert!(err.contains("超上限"));
}

/// B03：`Semaphore(16)` 精确拦截第 17 条并发视频流，释放一条后立刻允许补位。
#[test]
fn video_receiver_semaphore_caps_at_sixteen() {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_VIDEO_RECEIVERS));
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_VIDEO_RECEIVERS {
        held.push(Arc::clone(&sem).try_acquire_owned().expect("within cap"));
    }
    assert!(Arc::clone(&sem).try_acquire_owned().is_err());
    held.pop();
    assert!(Arc::clone(&sem).try_acquire_owned().is_ok());
}

/// B11：`try_js_u53_checked` 放行合法安全整数，拒绝 `NaN`/无穷大/负数/小数/`> 2^53 - 1`。
#[test]
fn try_js_u53_validates_safe_integer_bounds() {
    assert_eq!(try_js_u53_checked(0.0, "x").expect("0"), 0);
    assert_eq!(try_js_u53_checked(-0.0, "x").expect("-0"), 0);
    assert_eq!(try_js_u53_checked(42.0, "x").expect("42"), 42);
    assert_eq!(
        try_js_u53_checked(JS_MAX_SAFE_INTEGER, "x").expect("max safe"),
        (1u64 << 53) - 1
    );

    for bad in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -1.0,
        -0.0001,
        1.5,
        JS_MAX_SAFE_INTEGER + 1.0,
        u64::MAX as f64,
    ] {
        assert!(
            try_js_u53_checked(bad, "offset").is_err(),
            "must reject {bad}"
        );
    }
}

/// 审计修复：未知鼠标按键码报错、超大文件块提前拒绝、`wrap_webrtc_bulk_framed` 零重编码往返校验。
#[test]
fn codec_input_guards_and_zero_reencode_bulk_wrap() {
    assert!(encode_mouse_button_frame(99, true, 0, 0.5, 0.5).is_err());
    assert!(encode_mouse_button_frame(0, true, 0, 0.5, 0.5).is_ok());

    let tid = Uuid::new_v4().to_string();
    let too_big = vec![0u8; MAX_BULK_FRAME_BYTES + 1];
    assert!(encode_file_chunk_bulk_frame(&tid, 0, &too_big).is_err());

    let framed = encode_file_chunk_bulk_frame(&tid, 64, b"hello").expect("valid chunk");
    let wrapped =
        wrap_webrtc_bulk_framed(BulkChannelKind::FileTransfer as u8, 5, &framed).expect("wrap ok");
    assert_eq!(wrapped[0], BulkChannelKind::FileTransfer as u8);
    assert_eq!(
        u32::from_be_bytes([wrapped[1], wrapped[2], wrapped[3], wrapped[4]]),
        5
    );
    assert_eq!(&wrapped[5..], framed.as_slice());

    assert!(wrap_webrtc_bulk_framed(BulkChannelKind::FileTransfer as u8, 5, &framed[..3]).is_err());
    assert!(
        wrap_webrtc_bulk_framed(
            BulkChannelKind::FileTransfer as u8,
            5,
            &framed[..framed.len() - 1]
        )
        .is_err()
    );
    assert!(wrap_webrtc_bulk_framed(255, 5, &framed).is_err());
}

/// Finding 3.2：普通通道填满 192 槽后，KeyUp/MouseButtonUp/ReleaseAllModifiers/SwitchDisplay/Pong/WebRtcSignal
/// 仍必须成功进入预留 64 槽，且接收端严格优先排空关键控制帧。
#[tokio::test]
async fn critical_control_frames_bypass_saturated_normal_queue() {
    let key_down = encode_control_frame(&ControlMessage::InputReliable(ReliableInputEvent::Key {
        scancode: 0x1e,
        hid_usage: Some(0x04),
        state: KeyState::Pressed,
        modifiers: ModifierFlags(0),
    }))
    .expect("encode key down");
    let key_up = encode_control_frame(&ControlMessage::InputReliable(ReliableInputEvent::Key {
        scancode: 0x1e,
        hid_usage: Some(0x04),
        state: KeyState::Released,
        modifiers: ModifierFlags(0),
    }))
    .expect("encode key up");
    let mouse_up = encode_control_frame(&ControlMessage::InputReliable(
        ReliableInputEvent::MouseButton {
            button: MouseButton::Left,
            state: KeyState::Released,
            display_id: 0,
            pos: None,
        },
    ))
    .expect("encode mouse up");
    let release_all = encode_control_frame(&ControlMessage::InputReliable(
        ReliableInputEvent::ReleaseAllModifiers,
    ))
    .expect("encode release all");
    let switch_disp = encode_control_frame(&ControlMessage::SwitchDisplay { display_id: 1 })
        .expect("encode switch display");
    let pong = encode_control_frame(&ControlMessage::Pong {
        seq: 1,
        client_ts_us: 10,
        host_rx_us: 20,
    })
    .expect("encode pong");
    let signal = encode_control_frame(&ControlMessage::WebRtcSignal {
        kind: WebRtcSignalKind::FallbackRelay,
        payload: "test".to_owned(),
        mid: None,
        mline_index: None,
    })
    .expect("encode signal");
    let wheel = encode_control_frame(&ControlMessage::InputReliable(
        ReliableInputEvent::MouseWheel {
            delta_x: 0,
            delta_y: -120,
            high_resolution: false,
        },
    ))
    .expect("encode wheel");

    assert!(!is_critical_control_frame(&key_down));
    assert!(!is_critical_control_frame(&wheel));
    for crit in [
        &key_up,
        &mouse_up,
        &release_all,
        &switch_disp,
        &pong,
        &signal,
    ] {
        assert!(is_critical_control_frame(crit));
    }

    let (tx, mut rx) = bounded_control_channel();
    for _ in 0..NORMAL_CONTROL_CAPACITY {
        tx.try_send(wheel.clone()).expect("normal slot available");
    }
    assert!(
        tx.try_send(wheel.clone()).is_err(),
        "normal queue must cap at 192"
    );

    for crit in [
        &key_up,
        &mouse_up,
        &release_all,
        &switch_disp,
        &pong,
        &signal,
    ] {
        tx.try_send(crit.clone())
            .expect("critical reserve must accept");
    }

    // 接收端必须先按序吐出全部 6 帧关键控制消息，再排空普通队列。
    let mut drained = Vec::new();
    drop(tx);
    while let Some(frame) = rx.recv().await {
        drained.push(frame);
    }
    assert_eq!(drained.len(), NORMAL_CONTROL_CAPACITY + 6);
    assert_eq!(&drained[0], &key_up);
    assert_eq!(&drained[1], &mouse_up);
    assert_eq!(&drained[2], &release_all);
    assert_eq!(&drained[3], &switch_disp);
    assert_eq!(&drained[4], &pong);
    assert_eq!(&drained[5], &signal);
    assert_eq!(&drained[6], &wheel);
}
