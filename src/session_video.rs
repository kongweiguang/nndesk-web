//! 浏览器 QUIC Plane 2 视频 GoP Uni-Stream 接收泵（`wasm32` `iroh` 传输子模块）。
//!
//! 设计原因：从 `session.rs` 拆出视频流并发限流与代次早停泵以保持单文件 `<= 500` 行；
//! 配合 `stream_guard` 的 `Semaphore(16)`、`64 KiB` 封顶流式读取与 `VideoEpochGate`
//! 根治 32 位 WASM 假头 3.2 GB OOM 炸弹（B03）及旧代次无前导慢流串帧问题。
//!
//! @author kongweiguang

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use iroh::endpoint::{Connection, VarInt};
use js_sys::{Array, Function, Uint8Array};
use nndesk_proto::{
    EpochAdvanceResult, MAX_VIDEO_PAYLOAD_BYTES, VIDEO_FRAME_HEADER_SIZE, VideoEpochGate,
    VideoFrameHeader,
};
use tokio::sync::Semaphore;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::session::IrohChunkReader;
use crate::stream_guard::{MAX_CONCURRENT_VIDEO_RECEIVERS, read_bounded_payload};

/// 启动 Plane 2 视频 `accept_uni` 接收循环，强制并发上限与代际早停。
pub(super) fn spawn_video_pump(conn: Connection, on_video: Function) {
    let on_vid_cb = Arc::new(on_video);
    let epoch_gate = Rc::new(RefCell::new(VideoEpochGate::new()));
    let video_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_VIDEO_RECEIVERS));
    spawn_local(async move {
        while let Ok(mut stream) = conn.accept_uni().await {
            let Ok(permit) = Arc::clone(&video_permits).try_acquire_owned() else {
                let _ = stream.stop(VarInt::from_u32(0));
                continue;
            };
            // 必须在首次 await 读首块之前捕获代际，防止旧代次无前导慢流被误标为新代次。
            let initial_gen = epoch_gate.borrow().current_generation();
            let vid_cb = Arc::clone(&on_vid_cb);
            let gate = Rc::clone(&epoch_gate);
            spawn_local(async move {
                let _permit = permit;
                let mut hdr_buf = [0u8; VIDEO_FRAME_HEADER_SIZE];
                if stream.read_exact(&mut hdr_buf).await.is_err() {
                    return;
                }
                let mut stream_gen = initial_gen;
                let mut have_header = match gate.borrow_mut().try_consume_prefix(&hdr_buf) {
                    Some(EpochAdvanceResult::AcceptedCurrent { generation, .. }) => {
                        stream_gen = generation;
                        false
                    }
                    Some(EpochAdvanceResult::Advanced { new_generation, .. }) => {
                        stream_gen = new_generation;
                        false
                    }
                    Some(
                        EpochAdvanceResult::RejectedStale { .. } | EpochAdvanceResult::InvalidZero,
                    ) => {
                        let _ = stream.stop(VarInt::from_u32(0));
                        return;
                    }
                    None => true,
                };
                loop {
                    if gate.borrow().current_generation() != stream_gen {
                        let _ = stream.stop(VarInt::from_u32(0));
                        break;
                    }
                    if !have_header && stream.read_exact(&mut hdr_buf).await.is_err() {
                        break;
                    }
                    have_header = false;
                    let Ok(header) = VideoFrameHeader::decode(&hdr_buf) else {
                        let _ = stream.stop(VarInt::from_u32(0));
                        break;
                    };
                    if header.payload_len > MAX_VIDEO_PAYLOAD_BYTES {
                        let _ = stream.stop(VarInt::from_u32(0));
                        break;
                    }
                    let mut reader = IrohChunkReader(&mut stream);
                    let Ok(Some(payload)) = read_bounded_payload(
                        &mut reader,
                        header.payload_len as usize,
                        MAX_VIDEO_PAYLOAD_BYTES as usize,
                        || gate.borrow().current_generation() == stream_gen,
                    )
                    .await
                    else {
                        let _ = stream.stop(VarInt::from_u32(0));
                        break;
                    };
                    if gate.borrow().current_generation() != stream_gen {
                        let _ = stream.stop(VarInt::from_u32(0));
                        break;
                    }
                    let args = Array::new();
                    // 帧序号和采集时间戳跨 JS 时保持十进制字符串，避免 u64 精度丢失。
                    args.push(&JsValue::from_str(&header.frame_seq.to_string()));
                    args.push(&JsValue::from_str(&header.capture_timestamp_us.to_string()));
                    args.push(&JsValue::from(header.display_id));
                    args.push(&JsValue::from(header.codec));
                    args.push(&JsValue::from(header.flags));
                    args.push(&JsValue::from(header.encode_time_us));
                    args.push(&Uint8Array::from(payload.as_slice()).into());
                    let _ = vid_cb.apply(&JsValue::NULL, &args);
                }
            });
        }
    });
}
