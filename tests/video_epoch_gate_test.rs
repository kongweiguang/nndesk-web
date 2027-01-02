//! 浏览器 QUIC Plane 2 复用 `nndesk_proto::VideoEpochGate` 路由代次前导过滤与半环回绕回归测试。
//!
//! @author kongweiguang

use std::num::NonZeroU16;

use nndesk_proto::{
    EpochAdvanceResult, FrameFlags, VIDEO_FRAME_HEADER_SIZE, VideoEpochGate, VideoFrameHeader,
    video_epoch_prefix, video_wire_epoch,
};

/// 普通帧头直接穿透，不影响未携带代次前导的初始流。
#[test]
fn plain_video_header_passes_through_without_advancing_epoch() {
    let mut gate = VideoEpochGate::new();
    let header = VideoFrameHeader {
        frame_seq: 1,
        capture_timestamp_us: 1000,
        display_id: 0,
        codec: 1,
        flags: FrameFlags::KEY_FRAME,
        encode_time_us: 500,
        payload_len: 16,
    };
    let mut encoded = [0u8; VIDEO_FRAME_HEADER_SIZE];
    header.encode_into(&mut encoded).expect("valid header");
    assert_eq!(gate.try_consume_prefix(&encoded), None);
    assert_eq!(gate.current_generation(), 0);
}

/// 前导推进代次后立即淘汰迟到旧流，同时允许同代次多条流共存并拒绝无效前导。
#[test]
fn epoch_prefix_advances_generation_drops_stale_streams_and_rejects_corrupted_prefix() {
    let mut gate = VideoEpochGate::new();

    let p2 = video_epoch_prefix(NonZeroU16::new(2).unwrap());
    assert_eq!(
        gate.try_consume_prefix(&p2),
        Some(EpochAdvanceResult::Advanced {
            previous_generation: 0,
            new_generation: 1,
            wire_epoch: 2,
        })
    );
    assert_eq!(gate.current_generation(), 1);

    assert_eq!(
        gate.try_consume_prefix(&p2),
        Some(EpochAdvanceResult::AcceptedCurrent {
            generation: 1,
            wire_epoch: 2,
        })
    );

    let p1 = video_epoch_prefix(NonZeroU16::new(1).unwrap());
    assert_eq!(
        gate.try_consume_prefix(&p1),
        Some(EpochAdvanceResult::RejectedStale {
            current_wire_epoch: 2,
            wire_epoch: 1,
        })
    );
    assert_eq!(gate.current_generation(), 1);

    let mut corrupted = p2;
    corrupted[VIDEO_FRAME_HEADER_SIZE - 1] = 0x00;
    assert_eq!(gate.try_consume_prefix(&corrupted), None);
    let mut zero_epoch = [0xff; VIDEO_FRAME_HEADER_SIZE];
    zero_epoch[..12].copy_from_slice(b"NNDeskEpoch1");
    zero_epoch[12..14].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(gate.try_consume_prefix(&zero_epoch), None);
}

/// 跨 `u16::MAX -> 1` 回绕时保持单调递增不误判过期。
#[test]
fn epoch_gate_handles_u16_max_to_one_wraparound() {
    let mut gate = VideoEpochGate::new();
    for step in [20_000u16, 40_000, 65_535] {
        let prefix = video_epoch_prefix(NonZeroU16::new(step).unwrap());
        assert!(
            gate.try_consume_prefix(&prefix)
                .is_some_and(|r| r.is_accepted())
        );
    }
    assert_eq!(gate.current_generation(), 65_534);
    assert_eq!(video_wire_epoch(gate.current_generation()), u16::MAX);

    let wrap = video_epoch_prefix(NonZeroU16::new(1).unwrap());
    assert_eq!(
        gate.try_consume_prefix(&wrap),
        Some(EpochAdvanceResult::Advanced {
            previous_generation: 65_534,
            new_generation: 65_535,
            wire_epoch: 1,
        })
    );
    assert_eq!(gate.current_generation(), 65_535);
}
