//! 鍵導出 (Argon2id) と認証つき暗号 (ChaCha20-Poly1305)。

use crate::Error;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

pub const SALT_LEN: usize = 16;
pub const TAG_LEN: usize = 16;

/// Argon2id のメモリ量 (KiB)・反復回数。PIN は 4 桁 (1 万通り) しかないので、
/// 1 回の試行をあえて重くして総当たりの手間を増やす (スマートフォンで 1 秒前後)。
pub const KDF_MEMORY_KIB: u32 = 64 * 1024;
pub const KDF_ITERATIONS: u32 = 4;

/// このソフトウェア固有の値。Argon2 の secret (pepper) と associated data に入れ、
/// 同じ PIN・同じ画像でも、このソフト以外の手順では鍵が一致しないようにする。
const APP_PEPPER: &[u8] =
    b"secret-image/v1 \xe7\xa7\x98\xe5\xaf\x86\xe3\x81\xae\xe6\x96\x87\xe6\x9b\xb8 2f9c41d7e0b35a86";
const AD_HEADER: &[u8] = b"secret-image/v1 header";
const AD_BODY: &[u8] = b"secret-image/v1 body";

/// PIN から導出した鍵。
pub struct Keys {
    /// 暗号化の鍵
    pub cipher: [u8; 32],
    /// 埋め込み位置 (置換) の鍵
    pub layout: [u8; 32],
}

impl Drop for Keys {
    fn drop(&mut self) {
        // ベストエフォートで消去する
        for b in self.cipher.iter_mut().chain(self.layout.iter_mut()) {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// PIN が「数字 4 桁」か検査する。
pub fn check_pin(pin: &str) -> Result<(), Error> {
    if pin.len() == 4 && pin.bytes().all(|b| b.is_ascii_digit()) { Ok(()) } else { Err(Error::InvalidPin) }
}

pub fn derive_keys(pin: &str, salt: &[u8; SALT_LEN]) -> Result<Keys, Error> {
    check_pin(pin)?;
    let params = Params::new(KDF_MEMORY_KIB, KDF_ITERATIONS, 1, Some(64)).map_err(|_| Error::Internal("kdf params"))?;
    let argon = Argon2::new_with_secret(APP_PEPPER, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| Error::Internal("kdf init"))?;
    let mut out = [0u8; 64];
    argon.hash_password_into(pin.as_bytes(), salt, &mut out).map_err(|_| Error::Internal("kdf"))?;
    let mut keys = Keys { cipher: [0; 32], layout: [0; 32] };
    keys.cipher.copy_from_slice(&out[..32]);
    keys.layout.copy_from_slice(&out[32..]);
    out.fill(0);
    Ok(keys)
}

/// ソルトは埋め込みごとに乱数なので鍵も毎回異なる。よってノンスは固定値でよい
/// (ヘッダと本文で別の値を使う)。
fn nonce(n: u8) -> Nonce {
    let mut b = [0u8; 12];
    b[0] = n;
    Nonce::from(b)
}

pub fn seal_header(keys: &Keys, plain: &[u8]) -> Vec<u8> {
    seal(keys, 1, AD_HEADER, plain)
}

pub fn open_header(keys: &Keys, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    open(keys, 1, AD_HEADER, sealed)
}

pub fn seal_body(keys: &Keys, plain: &[u8]) -> Vec<u8> {
    seal(keys, 2, AD_BODY, plain)
}

pub fn open_body(keys: &Keys, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    open(keys, 2, AD_BODY, sealed).map_err(|_| Error::Corrupted)
}

fn seal(keys: &Keys, n: u8, ad: &[u8], plain: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(Key::from_slice(&keys.cipher));
    c.encrypt(&nonce(n), Payload { msg: plain, aad: ad }).expect("encrypt")
}

fn open(keys: &Keys, n: u8, ad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let c = ChaCha20Poly1305::new(Key::from_slice(&keys.cipher));
    c.decrypt(&nonce(n), Payload { msg: sealed, aad: ad }).map_err(|_| Error::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_format() {
        assert!(check_pin("0000").is_ok());
        assert!(check_pin("1234").is_ok());
        for bad in ["", "123", "12345", "12a4", "１２３４", " 123"] {
            assert!(check_pin(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn keys_depend_on_pin_and_salt() {
        let s1 = [1u8; SALT_LEN];
        let s2 = [2u8; SALT_LEN];
        let a = derive_keys("1234", &s1).unwrap();
        let b = derive_keys("1235", &s1).unwrap();
        let c = derive_keys("1234", &s2).unwrap();
        let a2 = derive_keys("1234", &s1).unwrap();
        assert_eq!(a.cipher, a2.cipher);
        assert_ne!(a.cipher, b.cipher);
        assert_ne!(a.cipher, c.cipher);
        assert_ne!(a.cipher, a.layout);
        let sealed = seal_header(&a, b"hello");
        assert_eq!(open_header(&a, &sealed).unwrap(), b"hello");
        assert!(open_header(&b, &sealed).is_err());
        assert!(open_body(&a, &sealed).is_err(), "header と body は区別される");
    }
}
