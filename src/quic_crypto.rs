//! 纯 Rust RFC 9001 QUIC 包保护与头部保护 `rustls::crypto::CryptoProvider`（wasm32 零 C 依赖）。
//!
//! 设计原因：`rustls-rustcrypto` 提供纯 Rust 的 TLS 1.3 握手原语（X25519 / SHA-2 / HKDF / Ed25519），
//! 但其 TLS 1.3 套件 `quic: None`，而 `iroh`（`noq`）建链至少要求 `TLS13_AES_128_GCM_SHA256`
//! 携带 QUIC 算法。本模块在不引入 `ring` / `aws-lc-rs`（二者在 wasm32 需要 clang）的前提下，
//! 为三种 TLS 1.3 套件补齐完整的 RFC 9001 `quic::Algorithm`：
//! - `TLS13_AES_128_GCM_SHA256`：AES-128-GCM 包保护 + AES-128 ECB 头部保护；
//! - `TLS13_AES_256_GCM_SHA384`：AES-256-GCM 包保护 + AES-256 ECB 头部保护；
//! - `TLS13_CHACHA20_POLY1305_SHA256`：ChaCha20-Poly1305 包保护 + RFC 8439 ChaCha20 头部保护。
//!
//! 包保护同时实现 QUIC Multipath 的 `*_for_path` 变体（nonce 混入 `path_id`），与 iroh 1.x 多路径对齐。
//!
//! @author kongweiguang

use aead::{AeadInOut, KeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::crypto::{CipherSuiteCommon, CryptoProvider};
use rustls::{Error, SupportedCipherSuite, Tls13CipherSuite, quic};

use crate::quic_crypto_hp::{
    AesHpKey, ChaCha20HpKey, InvalidKeyHpKey, InvalidKeyPacketKey, TAG_LEN,
};

// RFC 9001 §6.6 机密性 / 完整性使用上限（与 rustls ring / aws-lc-rs 后端保持一致）。
const AES_GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 23;
const AES_GCM_INTEGRITY_LIMIT: u64 = 1 << 52;
const CHACHA20_CONFIDENTIALITY_LIMIT: u64 = u64::MAX;
const CHACHA20_INTEGRITY_LIMIT: u64 = 1 << 36;

/// 在编译期从 `SupportedCipherSuite` 中取出 TLS 1.3 套件引用。
///
/// 约束：仅用于 `rustls-rustcrypto` 导出的三种 TLS 1.3 常量，传入 TLS 1.2 套件属于编程错误，
/// 因此在 `const` 求值期直接 panic（编译失败），不会在运行期触发。
const fn extract_tls13(suite: SupportedCipherSuite) -> &'static Tls13CipherSuite {
    match suite {
        SupportedCipherSuite::Tls13(s) => s,
        _ => panic!("expected TLS 1.3 cipher suite"),
    }
}

const BASE_AES_128_GCM: &Tls13CipherSuite =
    extract_tls13(rustls_rustcrypto::TLS13_AES_128_GCM_SHA256);
const BASE_AES_256_GCM: &Tls13CipherSuite =
    extract_tls13(rustls_rustcrypto::TLS13_AES_256_GCM_SHA384);
const BASE_CHACHA20_POLY1305: &Tls13CipherSuite =
    extract_tls13(rustls_rustcrypto::TLS13_CHACHA20_POLY1305_SHA256);

/// 逐字段复制 `CipherSuiteCommon`（该结构未实现 `const Clone`），用于在静态量中复用基础套件的哈希与上限。
const fn clone_common(c: &CipherSuiteCommon) -> CipherSuiteCommon {
    CipherSuiteCommon {
        suite: c.suite,
        hash_provider: c.hash_provider,
        confidentiality_limit: c.confidentiality_limit,
    }
}

/// 携带 RFC 9001 QUIC 算法的 `TLS13_AES_128_GCM_SHA256`（QUIC Initial 包强制使用）。
pub static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: clone_common(&BASE_AES_128_GCM.common),
    hkdf_provider: BASE_AES_128_GCM.hkdf_provider,
    aead_alg: BASE_AES_128_GCM.aead_alg,
    quic: Some(&Aes128GcmQuicAlg),
};

/// 携带 RFC 9001 QUIC 算法的 `TLS13_AES_256_GCM_SHA384`。
pub static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: clone_common(&BASE_AES_256_GCM.common),
    hkdf_provider: BASE_AES_256_GCM.hkdf_provider,
    aead_alg: BASE_AES_256_GCM.aead_alg,
    quic: Some(&Aes256GcmQuicAlg),
};

/// 携带 RFC 9001 QUIC 算法的 `TLS13_CHACHA20_POLY1305_SHA256`。
pub static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: clone_common(&BASE_CHACHA20_POLY1305.common),
    hkdf_provider: BASE_CHACHA20_POLY1305.hkdf_provider,
    aead_alg: BASE_CHACHA20_POLY1305.aead_alg,
    quic: Some(&ChaCha20Poly1305QuicAlg),
};

/// 返回带完整 RFC 9001 QUIC 支持的纯 Rust `CryptoProvider`。
///
/// 取舍：仅保留 TLS 1.3 套件（QUIC 只允许 TLS 1.3），其余密钥交换 / 签名校验沿用 `rustls-rustcrypto`。
pub fn provider() -> CryptoProvider {
    let mut base = rustls_rustcrypto::provider();
    base.cipher_suites = vec![
        SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
        SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
        SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
    ];
    base
}

/// 通用 AEAD 包保护密钥（RFC 9001 §5.3 + QUIC Multipath `path_id` nonce 派生）。
struct AeadPacketKey<C> {
    cipher: C,
    iv: Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl<C> AeadPacketKey<C>
where
    C: AeadInOut<NonceSize = aead::consts::U12, TagSize = aead::consts::U16> + Send + Sync,
{
    /// 以给定 nonce 原地加密载荷并返回分离的 16 字节标签。
    fn encrypt_with_nonce(
        &self,
        nonce: [u8; 12],
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce.into(), header, payload.into())
            .map_err(|_| Error::EncryptError)?;
        Ok(quic::Tag::from(tag.as_slice()))
    }

    /// 以给定 nonce 原地解密“密文 + 尾部标签”，返回明文切片。
    ///
    /// 约束：载荷短于标签长度时直接返回 `DecryptError`，绝不 panic（防御截断包）。
    fn decrypt_with_nonce<'a>(
        &self,
        nonce: [u8; 12],
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }
        let plain_len = payload.len() - TAG_LEN;
        let (msg, tag_slice) = payload.split_at_mut(plain_len);
        let tag_arr: [u8; TAG_LEN] = (*tag_slice).try_into().map_err(|_| Error::DecryptError)?;
        self.cipher
            .decrypt_inout_detached(&nonce.into(), header, msg.into(), &tag_arr.into())
            .map_err(|_| Error::DecryptError)?;
        Ok(&payload[..plain_len])
    }
}

impl<C> quic::PacketKey for AeadPacketKey<C>
where
    C: AeadInOut<NonceSize = aead::consts::U12, TagSize = aead::consts::U16> + Send + Sync,
{
    /// 单路径包加密：nonce = IV XOR 包号。
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.encrypt_with_nonce(Nonce::new(&self.iv, packet_number).0, header, payload)
    }

    /// 多路径包加密：nonce 额外混入 `path_id`。
    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.encrypt_with_nonce(
            Nonce::for_path(path_id, &self.iv, packet_number).0,
            header,
            payload,
        )
    }

    /// 单路径包解密。
    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.decrypt_with_nonce(Nonce::new(&self.iv, packet_number).0, header, payload)
    }

    /// 多路径包解密。
    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.decrypt_with_nonce(
            Nonce::for_path(path_id, &self.iv, packet_number).0,
            header,
            payload,
        )
    }

    /// AEAD 标签长度固定 16 字节。
    #[inline]
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    /// RFC 9001 §6.6 机密性上限。
    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    /// RFC 9001 §6.6 完整性上限。
    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

/// AES-128-GCM QUIC 算法。
struct Aes128GcmQuicAlg;

impl quic::Algorithm for Aes128GcmQuicAlg {
    /// 构造 AES-128-GCM 包保护密钥；密钥长度异常时失败关闭而不恐慌。
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let Ok(cipher) = Aes128Gcm::new_from_slice(key.as_ref()) else {
            return Box::new(InvalidKeyPacketKey);
        };
        Box::new(AeadPacketKey {
            cipher,
            iv,
            confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
            integrity_limit: AES_GCM_INTEGRITY_LIMIT,
        })
    }

    /// 构造 AES-128 ECB 头部保护密钥；密钥长度异常时失败关闭而不恐慌。
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        let Ok(cipher) = Aes128::new_from_slice(key.as_ref()) else {
            return Box::new(InvalidKeyHpKey);
        };
        Box::new(AesHpKey(cipher))
    }

    /// AES-128 密钥长度。
    fn aead_key_len(&self) -> usize {
        16
    }

    /// 纯 Rust 实现不具备 FIPS 认证。
    fn fips(&self) -> bool {
        false
    }
}

/// AES-256-GCM QUIC 算法。
struct Aes256GcmQuicAlg;

impl quic::Algorithm for Aes256GcmQuicAlg {
    /// 构造 AES-256-GCM 包保护密钥；密钥长度异常时失败关闭而不恐慌。
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let Ok(cipher) = Aes256Gcm::new_from_slice(key.as_ref()) else {
            return Box::new(InvalidKeyPacketKey);
        };
        Box::new(AeadPacketKey {
            cipher,
            iv,
            confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
            integrity_limit: AES_GCM_INTEGRITY_LIMIT,
        })
    }

    /// 构造 AES-256 ECB 头部保护密钥；密钥长度异常时失败关闭而不恐慌。
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        let Ok(cipher) = Aes256::new_from_slice(key.as_ref()) else {
            return Box::new(InvalidKeyHpKey);
        };
        Box::new(AesHpKey(cipher))
    }

    /// AES-256 密钥长度。
    fn aead_key_len(&self) -> usize {
        32
    }

    /// 纯 Rust 实现不具备 FIPS 认证。
    fn fips(&self) -> bool {
        false
    }
}

/// ChaCha20-Poly1305 QUIC 算法。
struct ChaCha20Poly1305QuicAlg;

impl quic::Algorithm for ChaCha20Poly1305QuicAlg {
    /// 构造 ChaCha20-Poly1305 包保护密钥；密钥长度异常时失败关闭而不恐慌。
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let Ok(cipher) = ChaCha20Poly1305::new_from_slice(key.as_ref()) else {
            return Box::new(InvalidKeyPacketKey);
        };
        Box::new(AeadPacketKey {
            cipher,
            iv,
            confidentiality_limit: CHACHA20_CONFIDENTIALITY_LIMIT,
            integrity_limit: CHACHA20_INTEGRITY_LIMIT,
        })
    }

    /// 构造 ChaCha20 头部保护密钥；密钥长度异常时失败关闭而不恐慌。
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        let Ok(arr) = <[u8; 32]>::try_from(key.as_ref()) else {
            return Box::new(InvalidKeyHpKey);
        };
        Box::new(ChaCha20HpKey(arr))
    }

    /// ChaCha20 密钥长度。
    fn aead_key_len(&self) -> usize {
        32
    }

    /// 纯 Rust 实现不具备 FIPS 认证。
    fn fips(&self) -> bool {
        false
    }
}
