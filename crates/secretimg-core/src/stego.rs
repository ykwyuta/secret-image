//! 画素への埋め込み / 読み取り。
//!
//! 画像の R・G・B の各値を「サンプル」と呼び、サンプルの下位ビットにデータを載せる。
//!
//! ```text
//! サンプル列 (W×H×3)
//!  ├─ ソルト 16 B   … アプリ固有の置換で選んだ 128 サンプル × 1 bit (平文: 乱数なので見ても無意味)
//!  └─ 鍵 (PIN + ソルト → Argon2id) で決まる置換の順に
//!       ├─ ヘッダ 26 B … 版・深さ・本文長 を暗号化したもの (208 サンプル × 1 bit)
//!       └─ 本文       … 文書を圧縮・暗号化したもの (深さ 1 or 2 bit / サンプル)
//! ```
//!
//! PIN が違うと置換も鍵も変わるので、どのサンプルを読むべきかすら分からず、
//! ヘッダの認証 (Poly1305) に失敗する。

use crate::crypto::{self, SALT_LEN, TAG_LEN};
use crate::perm::{Permutation, Rng};
use crate::secret::Secret;
use crate::{Error, RgbImage};

const VERSION: u8 = 1;
const SALT_SAMPLES: u64 = (SALT_LEN * 8) as u64;
const HEADER_PLAIN_LEN: usize = 10;
const HEADER_SAMPLES: u64 = ((HEADER_PLAIN_LEN + TAG_LEN) * 8) as u64;
/// 1 サンプルに載せる最大ビット数。2 bit までなら色の変化は ±2 程度で目では分からない。
pub const MAX_DEPTH: u8 = 2;
/// ソルトの位置を決める置換の鍵 (公開)。
const SALT_LAYOUT_KEY: &[u8] = b"secret-image/v1 salt layout";

/// 埋め込みの結果。
#[derive(Clone, Debug)]
pub struct EmbedReport {
    /// 1 サンプルあたりのビット数 (1 or 2)
    pub depth: u8,
    /// 埋め込んだ暗号文 (本文) のバイト数
    pub body_bytes: usize,
    /// 変更の対象になったサンプル数 / 全サンプル数
    pub used_samples: u64,
    pub total_samples: u64,
}

impl EmbedReport {
    /// 画像の容量に対する使用率 (0..=1)。
    pub fn usage(&self) -> f64 {
        self.used_samples as f64 / self.total_samples as f64
    }
}

fn samples(img: &RgbImage) -> u64 {
    img.width as u64 * img.height as u64 * 3
}

/// 本文に使えるサンプル数。
fn body_samples(total: u64) -> u64 {
    total.saturating_sub(SALT_SAMPLES + HEADER_SAMPLES)
}

/// 幅 × 高さの画像に埋め込める暗号文 (本文) の最大バイト数。
pub fn capacity_bytes(width: u32, height: u32) -> usize {
    let total = width as u64 * height as u64 * 3;
    (body_samples(total) * MAX_DEPTH as u64 / 8) as usize
}

/// 幅 × 高さの画像に入る文書 (圧縮前・ファイル名なし) のおおよその最大バイト数。
pub fn capacity_for_document(width: u32, height: u32) -> usize {
    capacity_bytes(width, height).saturating_sub(TAG_LEN + crate::secret::OVERHEAD)
}

/// 文書を埋め込むのに必要な暗号文のバイト数 (圧縮後)。
pub fn required_bytes(secret: &Secret) -> usize {
    secret.serialize().len() + TAG_LEN
}

/// サンプルの位置の列。置換の順に、ソルトの位置を飛ばして返す。
struct Layout {
    perm: Permutation,
    salt: Vec<u64>,
    next: u64,
}

impl Layout {
    fn new(total: u64, key: &[u8], salt: &[u64]) -> Self {
        let mut salt = salt.to_vec();
        salt.sort_unstable();
        Layout { perm: Permutation::new(total, key), salt, next: 0 }
    }
}

impl Iterator for Layout {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        while self.next < self.perm.len() {
            let p = self.perm.apply(self.next);
            self.next += 1;
            if self.salt.binary_search(&p).is_err() {
                return Some(p as usize);
            }
        }
        None
    }
}

fn salt_positions(img: &RgbImage) -> Vec<u64> {
    let mut key = SALT_LAYOUT_KEY.to_vec();
    key.extend_from_slice(&img.width.to_le_bytes());
    key.extend_from_slice(&img.height.to_le_bytes());
    let p = Permutation::new(samples(img), &key);
    (0..SALT_SAMPLES).map(|i| p.apply(i)).collect()
}

/// `v` を下位 `k` bit が `t` になる最も近い値に変える (LSB マッチング)。
/// 候補が 2 つ等距離にあるときは乱数で選ぶので、ヒストグラムに偏りが出にくい。
#[inline]
fn set_low_bits(v: u8, t: u8, k: u32, rng: &mut Rng) -> u8 {
    let m = 1i32 << k;
    let v = v as i32;
    let base = (v & !(m - 1)) | t as i32;
    let alt = if base > v { base - m } else { base + m };
    if base == v || !(0..=255).contains(&alt) {
        return base as u8;
    }
    let (d_base, d_alt) = ((base - v).abs(), (alt - v).abs());
    let pick_alt = d_alt < d_base || (d_alt == d_base && rng.coin());
    (if pick_alt { alt } else { base }) as u8
}

/// バイト列を MSB から `k` bit ずつ取り出す。
fn symbols(bytes: &[u8], k: u32) -> impl Iterator<Item = u8> + '_ {
    let per_byte = 8 / k;
    let mask = ((1u16 << k) - 1) as u8;
    bytes.iter().flat_map(move |&b| (0..per_byte).map(move |i| (b >> (8 - k * (i + 1))) & mask))
}

fn write(img: &mut RgbImage, pos: &mut impl Iterator<Item = usize>, bytes: &[u8], k: u32, rng: &mut Rng) {
    for t in symbols(bytes, k) {
        let p = pos.next().expect("capacity checked");
        img.data[p] = set_low_bits(img.data[p], t, k, rng);
    }
}

fn read(img: &RgbImage, pos: &mut impl Iterator<Item = usize>, len: usize, k: u32) -> Result<Vec<u8>, Error> {
    let per_byte = 8 / k;
    let mask = (1u8 << k) - 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let mut b = 0u8;
        for _ in 0..per_byte {
            let p = pos.next().ok_or(Error::NotFound)?;
            b = (b << k) | (img.data[p] & mask);
        }
        out.push(b);
    }
    Ok(out)
}

fn check_size(img: &RgbImage) -> Result<u64, Error> {
    let total = samples(img);
    if img.data.len() as u64 != total {
        return Err(Error::Internal("image buffer size"));
    }
    // ヘッダと、最低限の本文が入る大きさ
    if body_samples(total) < 64 * 8 {
        return Err(Error::ImageTooSmall);
    }
    Ok(total)
}

/// `secret` を PIN で暗号化して `img` に埋め込む。`salt` は埋め込みごとに新しい乱数を渡すこと。
pub fn embed(img: &mut RgbImage, secret: &Secret, pin: &str, salt: [u8; SALT_LEN]) -> Result<EmbedReport, Error> {
    crypto::check_pin(pin)?;
    let total = check_size(img)?;
    let plain = secret.serialize();
    let need = plain.len() + TAG_LEN;
    let avail = body_samples(total);
    let depth = (1..=MAX_DEPTH)
        .find(|&k| (need as u64 * 8).div_ceil(k as u64) <= avail)
        .ok_or(Error::TooLarge { need, capacity: capacity_bytes(img.width, img.height) })?;

    let keys = crypto::derive_keys(pin, &salt)?;
    let body = crypto::seal_body(&keys, &plain);
    debug_assert_eq!(body.len(), need);
    let mut header = [0u8; HEADER_PLAIN_LEN];
    header[0] = VERSION;
    header[1] = depth;
    header[2..6].copy_from_slice(&(body.len() as u32).to_le_bytes());
    let header = crypto::seal_header(&keys, &header);

    let mut rng = Rng::new(u64::from_le_bytes(keys.layout[24..32].try_into().unwrap()) ^ u64::from(img.width));
    let salt_pos = salt_positions(img);
    write(img, &mut salt_pos.iter().map(|&p| p as usize), &salt, 1, &mut rng);
    let mut pos = Layout::new(total, &keys.layout, &salt_pos);
    write(img, &mut pos, &header, 1, &mut rng);
    write(img, &mut pos, &body, depth as u32, &mut rng);

    let body_samples_used = (body.len() as u64 * 8).div_ceil(depth as u64);
    Ok(EmbedReport {
        depth,
        body_bytes: body.len(),
        used_samples: SALT_SAMPLES + HEADER_SAMPLES + body_samples_used,
        total_samples: total,
    })
}

/// PIN で `img` から秘密の文書を読み取る。
pub fn extract(img: &RgbImage, pin: &str) -> Result<Secret, Error> {
    crypto::check_pin(pin)?;
    let total = check_size(img).map_err(|e| if e == Error::ImageTooSmall { Error::NotFound } else { e })?;
    let salt_pos = salt_positions(img);
    let salt: [u8; SALT_LEN] = read(img, &mut salt_pos.iter().map(|&p| p as usize), SALT_LEN, 1)?.try_into().unwrap();
    let keys = crypto::derive_keys(pin, &salt)?;

    let mut pos = Layout::new(total, &keys.layout, &salt_pos);
    let sealed = read(img, &mut pos, HEADER_PLAIN_LEN + TAG_LEN, 1)?;
    let header = crypto::open_header(&keys, &sealed)?;
    if header[0] != VERSION {
        return Err(Error::UnsupportedVersion(header[0]));
    }
    let depth = header[1];
    let len = u32::from_le_bytes(header[2..6].try_into().unwrap()) as usize;
    if !(1..=MAX_DEPTH).contains(&depth) || (len as u64 * 8).div_ceil(depth as u64) > body_samples(total) {
        return Err(Error::Corrupted);
    }
    let body = read(img, &mut pos, len, depth as u32)?;
    let plain = crypto::open_body(&keys, &body)?;
    Secret::deserialize(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 滑らかなグラデーション + ノイズの画像。
    fn test_image(w: u32, h: u32, seed: u64) -> RgbImage {
        let mut rng = Rng::new(seed);
        let mut data = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                for c in 0..3u32 {
                    let base = (x * 255 / w + y * 128 / h + c * 40) % 256;
                    let noise = (rng.next_u64() % 7) as i32 - 3;
                    data.push((base as i32 + noise).clamp(0, 255) as u8);
                }
            }
        }
        RgbImage { width: w, height: h, data }
    }

    #[test]
    fn set_low_bits_is_nearest() {
        let mut rng = Rng::new(1);
        for k in 1..=2u32 {
            for v in 0..=255u8 {
                for t in 0..(1u8 << k) {
                    let r = set_low_bits(v, t, k, &mut rng);
                    assert_eq!(r & ((1 << k) - 1), t);
                    let d = (r as i32 - v as i32).abs();
                    // 0 / 255 の近くでは片側に寄せるしかない
                    let edge = (v as i32) < (1 << k) || (v as i32) > 255 - (1 << k);
                    let limit = if edge { (1 << k) - 1 } else { 1 << (k - 1) };
                    assert!(d <= limit, "k={k} v={v} t={t} r={r}");
                }
            }
        }
    }

    #[test]
    fn roundtrip_text() {
        let orig = test_image(200, 150, 1);
        let mut img = orig.clone();
        let s = Secret::text("会議は 3 月 14 日 15:00、第 2 会議室にて。\nパスワード: hunter2");
        let rep = embed(&mut img, &s, "0420", [7; SALT_LEN]).unwrap();
        assert_eq!(rep.depth, 1);
        assert_eq!(extract(&img, "0420").unwrap(), s);
        // 変化は各サンプル ±1 以内で、ごく一部のサンプルだけ
        let changed = orig.data.iter().zip(&img.data).filter(|(a, b)| a != b).count();
        assert!(orig.data.iter().zip(&img.data).all(|(a, b)| (*a as i32 - *b as i32).abs() <= 1));
        assert!(changed < 1500, "{changed}");
    }

    #[test]
    fn wrong_pin_fails() {
        let mut img = test_image(120, 90, 2);
        let s = Secret::text("top secret");
        embed(&mut img, &s, "1234", [3; SALT_LEN]).unwrap();
        for pin in ["1235", "0000", "4321"] {
            assert_eq!(extract(&img, pin), Err(Error::NotFound), "{pin}");
        }
        assert_eq!(extract(&img, "12345"), Err(Error::InvalidPin));
        // 埋め込んでいない画像
        assert_eq!(extract(&test_image(120, 90, 2), "1234"), Err(Error::NotFound));
    }

    #[test]
    fn large_file_uses_depth_2() {
        let mut img = test_image(160, 120, 3);
        // 圧縮できないデータ
        let mut rng = Rng::new(9);
        let cap1 = body_samples(samples(&img)) / 8;
        let data: Vec<u8> = (0..cap1 as usize + 500).map(|_| rng.next_u64() as u8).collect();
        let s = Secret::file("data.bin", "application/octet-stream", data);
        let rep = embed(&mut img, &s, "9876", [5; SALT_LEN]).unwrap();
        assert_eq!(rep.depth, 2);
        assert!(rep.usage() > 0.5);
        assert_eq!(extract(&img, "9876").unwrap(), s);
    }

    #[test]
    fn too_large() {
        let mut img = test_image(64, 64, 4);
        let mut rng = Rng::new(1);
        let data: Vec<u8> = (0..capacity_bytes(64, 64) + 1).map(|_| rng.next_u64() as u8).collect();
        let r = embed(&mut img, &Secret::file("a", "b", data), "1111", [0; SALT_LEN]);
        assert!(matches!(r, Err(Error::TooLarge { .. })), "{r:?}");
        assert!(matches!(
            embed(&mut test_image(8, 8, 1), &Secret::text("x"), "1111", [0; 16]),
            Err(Error::ImageTooSmall)
        ));
    }

    #[test]
    fn exact_capacity_fits() {
        let mut img = test_image(100, 100, 5);
        let mut rng = Rng::new(2);
        let cap = capacity_for_document(100, 100);
        let data: Vec<u8> = (0..cap).map(|_| rng.next_u64() as u8).collect();
        let s = Secret { name: String::new(), mime: String::new(), data };
        embed(&mut img, &s, "2222", [1; SALT_LEN]).unwrap();
        assert_eq!(extract(&img, "2222").unwrap(), s);
    }

    #[test]
    fn different_salt_different_layout() {
        let base = test_image(100, 80, 6);
        let s = Secret::text("same");
        let (mut a, mut b) = (base.clone(), base.clone());
        embed(&mut a, &s, "1234", [1; SALT_LEN]).unwrap();
        embed(&mut b, &s, "1234", [2; SALT_LEN]).unwrap();
        assert_ne!(a.data, b.data);
        assert_eq!(extract(&a, "1234").unwrap(), s);
        assert_eq!(extract(&b, "1234").unwrap(), s);
    }

    #[test]
    fn damaged_image_is_detected() {
        let mut img = test_image(100, 80, 7);
        let s = Secret::text(&"abcdefghij".repeat(200));
        embed(&mut img, &s, "5555", [9; SALT_LEN]).unwrap();
        // JPEG 化のように全体の下位ビットが乱れると読めない (誤った内容は返さない)
        let mut rng = Rng::new(3);
        let mut damaged = img.clone();
        for v in damaged.data.iter_mut() {
            if rng.next_u64().is_multiple_of(4) {
                *v ^= 1;
            }
        }
        assert!(extract(&damaged, "5555").is_err());
        // 1 画素ずらす (トリミング) と読めない
        let cropped = RgbImage { width: 99, height: 80, data: crop(&img, 1) };
        assert!(extract(&cropped, "5555").is_err());
    }

    fn crop(img: &RgbImage, left: u32) -> Vec<u8> {
        let mut v = Vec::new();
        for y in 0..img.height {
            let row = &img.data[(y * img.width * 3) as usize..((y + 1) * img.width * 3) as usize];
            v.extend_from_slice(&row[(left * 3) as usize..]);
        }
        v
    }
}
