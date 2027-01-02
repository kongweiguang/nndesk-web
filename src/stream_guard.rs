//! 跨平台流式有界读取、并发限流常量与 JS `u53` 整数边界校验。
//!
//! 设计原因：集中收口 `nndesk-web` 的内存与数值安全不变量，使原生 `cargo test` 与
//! `wasm32-unknown-unknown` 共享完全相同的防炸弹逻辑（对应 B03 / B10 / B11）：
//! - 严禁按未校验的 28B 视频帧头或 4B 控制/批量帧长度前缀一次性预分配大块内存；
//! - 初始容量封顶 `64 KiB`，按实际到达字节流式增长，每块读取前复查路由代际实现早停；
//! - JS `f64` 转 Rust `u64` 必须拒绝 `NaN`/无穷大/负数/小数/`> 2^53 - 1`，杜绝静默饱和为 0。
//!
//! @author kongweiguang

use nndesk_protocol::VIDEO_FRAME_HEADER_SIZE;

/// 浏览器端 Plane 2 视频 `accept_uni` 最大并发流上限（与桌面端 `video_receiver.rs` 对齐）。
pub const MAX_CONCURRENT_VIDEO_RECEIVERS: usize = 16;

/// 接收流单帧初始缓冲容量上限（64 KiB）：即使伪造 32 MiB 帧头也绝不瞬间申请大内存。
pub const INITIAL_FRAME_BUFFER_CAP: usize = 64 * 1024;

/// 接收流每次流式分块读取的目标字节数（64 KiB）。
pub const STREAM_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Plane 0 控制发送通道有界容量：消除 `unbounded_channel` 在拥塞或关闭后无限堆积内存（B10）。
pub const CONTROL_CHANNEL_CAPACITY: usize = 256;

/// 单次 Plane 0 握手协商阶段允许跳过/处理的最大控制消息数，防止畸形对端死循环挂起 `connect()`。
pub const MAX_NEGOTIATION_MESSAGES: usize = 64;

/// JavaScript IEEE-754 双精度安全整数上限（`2^53 - 1`）。
pub const JS_MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// 校验并转换 JS 传入的 `f64` 为精确 `u64`（安全整数范围 `[0, 2^53 - 1]`）。
///
/// 约束：拒绝 `NaN`、无穷大、负数、非整数与超出 `Number.MAX_SAFE_INTEGER` 的值，
/// 避免 `f64 as u64` 静默饱和为 `0` 导致文件分块覆写偏移 `0` 或序号错乱（B11）。
pub fn try_js_u53_checked(val: f64, name: &str) -> Result<u64, String> {
    if !val.is_finite() {
        return Err(format!("参数 {name} 必须为有限数值"));
    }
    if val < 0.0 {
        return Err(format!("参数 {name} 不能为负数：{val}"));
    }
    if val.fract() != 0.0 {
        return Err(format!("参数 {name} 必须为整数：{val}"));
    }
    if val > JS_MAX_SAFE_INTEGER {
        return Err(format!(
            "参数 {name} 超出 JS 安全整数上限（2^53 - 1）：{val}"
        ));
    }
    Ok(val as u64)
}

/// 抽象流式字节读取原语（原生 RPITIT，零 `#[async_trait]` 堆分配且兼容 `wasm32` `!Send`）。
pub trait AsyncChunkReader {
    /// 读取下一段可用字节写入 `buf`；返回 `Ok(None)` 表示对端已正常结束流。
    fn read_chunk(
        &mut self,
        buf: &mut [u8],
    ) -> impl std::future::Future<Output = Result<Option<usize>, String>>;
}

/// 按 `INITIAL_FRAME_BUFFER_CAP` 封顶初始容量并分块流式读取帧载荷，支持代际过期即时早停。
///
/// 约束：
/// 1. `expected_len > max_len` 在任何内存分配和读取前立即报错；
/// 2. 每轮读取前调用 `keep_alive()`，返回 `false` 时立即返回 `Ok(None)` 放弃剩余载荷；
/// 3. 不把大缓冲放在异步状态机栈上，避免 32 位 WASM 栈溢出。
pub async fn read_bounded_payload<R: AsyncChunkReader>(
    reader: &mut R,
    expected_len: usize,
    max_len: usize,
    mut keep_alive: impl FnMut() -> bool,
) -> Result<Option<Vec<u8>>, String> {
    if expected_len > max_len {
        return Err(format!("入站帧长度超上限：{expected_len} > {max_len}"));
    }
    if !keep_alive() {
        return Ok(None);
    }
    if expected_len == 0 {
        return Ok(Some(Vec::new()));
    }

    let mut out = Vec::with_capacity(expected_len.min(INITIAL_FRAME_BUFFER_CAP));
    if !read_bounded_into(reader, &mut out, expected_len, keep_alive).await? {
        return Ok(None);
    }
    Ok(Some(out))
}

/// 将 `expected_len` 字节分块追加写入 `out`（仅在调用方需要保留 4B 长度前缀等头字节时复用）。
///
/// 返回 `Ok(true)` 表示完整读满 `expected_len` 字节；返回 `Ok(false)` 表示 `keep_alive` 中途终止。
pub async fn read_bounded_into<R: AsyncChunkReader>(
    reader: &mut R,
    out: &mut Vec<u8>,
    expected_len: usize,
    mut keep_alive: impl FnMut() -> bool,
) -> Result<bool, String> {
    let mut remaining = expected_len;
    while remaining > 0 {
        if !keep_alive() {
            return Ok(false);
        }
        let step = remaining.min(STREAM_READ_CHUNK_BYTES);
        let prev_len = out.len();
        out.resize(prev_len + step, 0);
        match reader.read_chunk(&mut out[prev_len..prev_len + step]).await {
            Ok(Some(0)) | Ok(None) => {
                out.truncate(prev_len);
                return Err(format!(
                    "入站帧载荷提前结束：仍缺 {remaining} / {expected_len} 字节"
                ));
            }
            Ok(Some(n)) => {
                out.truncate(prev_len + n);
                remaining -= n;
            }
            Err(err) => {
                out.truncate(prev_len);
                return Err(err);
            }
        }
    }
    Ok(true)
}

/// 读取携带 4 字节大端长度前缀的完整帧（返回 `[4B len][payload]`），避免预分配攻击。
///
/// 约束：空流首字节即 EOF 时返回 `Ok(None)` 表示对端正常关闭控制/批量流；
/// `payload_len > max_payload` 在分配载荷缓冲前直接拒绝。
pub async fn read_bounded_length_prefixed_frame<R: AsyncChunkReader>(
    reader: &mut R,
    max_payload: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        match reader.read_chunk(&mut len_buf[filled..]).await {
            Ok(Some(0)) | Ok(None) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(format!("读取帧长度前缀提前结束：仅收到 {filled}/4 字节"));
            }
            Ok(Some(n)) => filled += n,
            Err(err) => return Err(format!("读取帧长度前缀失败：{err}")),
        }
    }
    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if payload_len > max_payload {
        return Err(format!("入站帧长度超上限：{payload_len} > {max_payload}"));
    }
    let initial_cap = 4usize.saturating_add(payload_len.min(INITIAL_FRAME_BUFFER_CAP));
    let mut framed = Vec::with_capacity(initial_cap);
    framed.extend_from_slice(&len_buf);
    if payload_len > 0 {
        read_bounded_into(reader, &mut framed, payload_len, || true)
            .await
            .map_err(|err| format!("读取帧载荷失败：{err}"))?;
    }
    Ok(Some(framed))
}

/// 计算视频帧读取时的安全初始容量（保留常量引用的最小自检边界）。
#[inline]
pub const fn video_frame_header_len() -> usize {
    VIDEO_FRAME_HEADER_SIZE
}
