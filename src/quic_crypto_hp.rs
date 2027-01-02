//! RFC 9001 QUIC 头部保护（AES-ECB / ChaCha20）与失败关闭密钥兜底实现。
//!
//! 设计原因：从 `quic_crypto.rs` 拆出头部保护与无恐慌失败关闭适配器，
//! 保持单文件 `<= 500` 行并彻底消除 `quic::Algorithm` 构造路径的 `.expect()` 恐慌。
//!
//! @author kongweiguang

use aes::cipher::{Array, BlockCipherEncrypt};
use rustls::{Error, quic};

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const SAMPLE_LEN: usize = 16;

/// 按 RFC 9001 §5.4.1 用 5 字节掩码施加或移除头部保护。
///
/// 约束：长包头仅掩码首字节低 4 位、短包头掩码低 5 位；解密方向必须先还原首字节才能得到真实包号长度，
/// 因此 `masked == true` 时以去掩码后的首字节计算 `pn_len`，避免按密文长度越界改写包号。
pub(crate) fn apply_header_mask(
    mask: [u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
    masked: bool,
) -> Result<(), Error> {
    let first_mask = mask[0];
    let pn_mask = &mask[1..];
    if packet_number.len() > pn_mask.len() {
        return Err(Error::General("packet number too long".into()));
    }

    const LONG_HEADER_FORM: u8 = 0x80;
    let bits = if *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
        0x0f
    } else {
        0x1f
    };

    let first_plain = if masked {
        *first ^ (first_mask & bits)
    } else {
        *first
    };
    let pn_len = (first_plain & 0x03) as usize + 1;

    *first ^= first_mask & bits;
    for (dst, m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
        *dst ^= *m;
    }
    Ok(())
}

/// AES-ECB 单块头部保护密钥（AES-128 / AES-256 共用实现，按块密码泛型复用）。
pub(crate) struct AesHpKey<C>(pub(crate) C);

impl<C> AesHpKey<C>
where
    C: BlockCipherEncrypt,
{
    /// RFC 9001 §5.4.3：对 16 字节采样做一次 AES-ECB 加密，取前 5 字节作为掩码。
    fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        let mut block = Array::try_from(sample)
            .map_err(|_| Error::General("sample of invalid length".into()))?;
        self.0.encrypt_block(&mut block);
        Ok([block[0], block[1], block[2], block[3], block[4]])
    }
}

impl<C> quic::HeaderProtectionKey for AesHpKey<C>
where
    C: BlockCipherEncrypt + Send + Sync,
{
    /// 发送方向施加头部保护。
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, false)
    }

    /// 接收方向移除头部保护。
    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, true)
    }

    /// 头部保护采样长度固定 16 字节。
    #[inline]
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

/// 计算 RFC 8439 §2.3 单个 ChaCha20 密钥流块。
///
/// 设计原因：通用流密码实现会在 `counter == u32::MAX` 时因计数器溢出 panic，而 QUIC 头部保护的
/// 计数器直接取自随机密文采样，必须允许任意 32 位值，因此手写 wrapping 运算的单块实现。
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    /// ChaCha20 四分之一轮（RFC 8439 §2.1）。
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for (i, word) in key.as_chunks::<4>().0.iter().enumerate() {
        initial[4 + i] = u32::from_le_bytes(*word);
    }
    initial[12] = counter;
    for (i, word) in nonce.as_chunks::<4>().0.iter().enumerate() {
        initial[13 + i] = u32::from_le_bytes(*word);
    }

    let mut state = initial;
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *chunk = state[i].wrapping_add(initial[i]).to_le_bytes();
    }
    out
}

/// ChaCha20 头部保护密钥。
pub(crate) struct ChaCha20HpKey(pub(crate) [u8; 32]);

impl ChaCha20HpKey {
    /// RFC 9001 §5.4.4：采样前 4 字节为小端计数器、后 12 字节为 nonce，加密 5 字节零得到掩码。
    fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        let Ok(sample) = <&[u8; SAMPLE_LEN]>::try_from(sample) else {
            return Err(Error::General("sample of invalid length".into()));
        };
        let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sample[4..16]);
        let block = chacha20_block(&self.0, counter, &nonce);
        Ok([block[0], block[1], block[2], block[3], block[4]])
    }
}

impl quic::HeaderProtectionKey for ChaCha20HpKey {
    /// 发送方向施加头部保护。
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, false)
    }

    /// 接收方向移除头部保护。
    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, true)
    }

    /// 头部保护采样长度固定 16 字节。
    #[inline]
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

/// 密钥长度不匹配时的失败关闭包保护实现，避免 `.expect()` 恐慌且绝不回退全零弱密钥。
pub(crate) struct InvalidKeyPacketKey;

impl quic::PacketKey for InvalidKeyPacketKey {
    fn encrypt_in_place(&self, _: u64, _: &[u8], _: &mut [u8]) -> Result<quic::Tag, Error> {
        Err(Error::EncryptError)
    }
    fn encrypt_in_place_for_path(
        &self,
        _: u32,
        _: u64,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        Err(Error::EncryptError)
    }
    fn decrypt_in_place<'a>(&self, _: u64, _: &[u8], _: &'a mut [u8]) -> Result<&'a [u8], Error> {
        Err(Error::DecryptError)
    }
    fn decrypt_in_place_for_path<'a>(
        &self,
        _: u32,
        _: u64,
        _: &[u8],
        _: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        Err(Error::DecryptError)
    }
    fn tag_len(&self) -> usize {
        TAG_LEN
    }
    fn confidentiality_limit(&self) -> u64 {
        0
    }
    fn integrity_limit(&self) -> u64 {
        0
    }
}

/// 密钥长度不匹配时的失败关闭头部保护实现。
pub(crate) struct InvalidKeyHpKey;

impl quic::HeaderProtectionKey for InvalidKeyHpKey {
    fn encrypt_in_place(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::General(
            "invalid header protection key length".into(),
        ))
    }
    fn decrypt_in_place(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::General(
            "invalid header protection key length".into(),
        ))
    }
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}
