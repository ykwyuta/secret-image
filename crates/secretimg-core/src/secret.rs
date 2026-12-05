//! 秘密の文書 (テキスト または 任意のファイル) と、その直列化・圧縮。

use crate::Error;

/// 埋め込む / 読み取った秘密の文書。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    /// ファイル名 (テキストの場合は空)
    pub name: String,
    /// MIME タイプ (例: `text/plain;charset=utf-8`, `application/pdf`)
    pub mime: String,
    pub data: Vec<u8>,
}

pub const TEXT_MIME: &str = "text/plain;charset=utf-8";

/// ファイル名・MIME の最大長 (バイト)。
pub const MAX_META_LEN: usize = 255;

/// 直列化の固定部分の大きさ (フラグ 1 + 元の長さ 4 + 名前長 2 + MIME 長 2)。
pub const OVERHEAD: usize = 9;

const FLAG_DEFLATE: u8 = 1;

impl Secret {
    /// テキストの文書。
    pub fn text(s: &str) -> Self {
        Secret { name: String::new(), mime: TEXT_MIME.into(), data: s.as_bytes().to_vec() }
    }

    /// ファイル。MIME が空なら `application/octet-stream`。
    pub fn file(name: &str, mime: &str, data: Vec<u8>) -> Self {
        let mime = if mime.trim().is_empty() { "application/octet-stream" } else { mime.trim() };
        Secret { name: truncate(base_name(name), MAX_META_LEN), mime: truncate(mime, MAX_META_LEN), data }
    }

    /// テキスト (ファイル名なしの text/plain) として入力されたものか。
    pub fn is_text(&self) -> bool {
        self.name.is_empty() && self.mime.starts_with("text/plain")
    }

    /// UTF-8 のテキストとして読めるならその文字列。
    pub fn as_text(&self) -> Option<&str> {
        std::str::from_utf8(&self.data).ok()
    }

    fn inner(&self) -> Vec<u8> {
        let name = truncate(&self.name, MAX_META_LEN);
        let mime = truncate(&self.mime, MAX_META_LEN);
        let mut v = Vec::with_capacity(4 + name.len() + mime.len() + self.data.len());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(&(mime.len() as u16).to_le_bytes());
        v.extend_from_slice(mime.as_bytes());
        v.extend_from_slice(&self.data);
        v
    }

    /// 暗号化する前の本文。圧縮して小さくなる場合だけ Deflate で圧縮する。
    pub(crate) fn serialize(&self) -> Vec<u8> {
        let inner = self.inner();
        let packed = miniz_oxide::deflate::compress_to_vec(&inner, 9);
        let (flags, payload) = if packed.len() < inner.len() { (FLAG_DEFLATE, &packed) } else { (0, &inner) };
        let mut v = Vec::with_capacity(5 + payload.len());
        v.push(flags);
        v.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    pub(crate) fn deserialize(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 5 {
            return Err(Error::Corrupted);
        }
        let flags = b[0];
        let len = u32::from_le_bytes(b[1..5].try_into().unwrap()) as usize;
        let inner = if flags & FLAG_DEFLATE != 0 {
            miniz_oxide::inflate::decompress_to_vec_with_limit(&b[5..], len).map_err(|_| Error::Corrupted)?
        } else {
            b[5..].to_vec()
        };
        if inner.len() != len {
            return Err(Error::Corrupted);
        }
        let mut r = Reader(&inner);
        let name = r.string()?;
        let mime = r.string()?;
        Ok(Secret { name, mime, data: r.0.to_vec() })
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        if self.0.len() < n {
            return Err(Error::Corrupted);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn string(&mut self) -> Result<String, Error> {
        let n = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| Error::Corrupted)
    }
}

/// パスを除いたファイル名。
fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// UTF-8 の文字境界で `max` バイト以下に切り詰める。
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for s in [
            Secret::text(""),
            Secret::text("秘密の文書です。\n2 行目"),
            Secret::text(&"くりかえし".repeat(500)),
            Secret::file("dir/報告書.pdf", "application/pdf", (0..=255u8).cycle().take(3000).collect()),
            Secret::file("x.bin", "", vec![]),
        ] {
            let b = s.serialize();
            assert_eq!(Secret::deserialize(&b).unwrap(), s);
        }
        let s = Secret::file("a/b\\c.txt", "text/plain", vec![1]);
        assert_eq!(s.name, "c.txt");
        assert!(!s.is_text());
        assert!(Secret::text("x").is_text());
    }

    #[test]
    fn compresses_repetitive() {
        let s = Secret::text(&"abc".repeat(10_000));
        assert!(s.serialize().len() < 1000);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Secret::deserialize(&[]).is_err());
        assert!(Secret::deserialize(&[1, 10, 0, 0, 0, 1, 2, 3]).is_err());
        assert!(Secret::deserialize(&[0, 100, 0, 0, 0, 1, 2]).is_err());
    }

    #[test]
    fn long_names_truncated_on_char_boundary() {
        let s = Secret::file(&"あ".repeat(200), "x", vec![]);
        assert!(s.name.len() <= MAX_META_LEN);
        assert_eq!(Secret::deserialize(&s.serialize()).unwrap(), s);
    }
}
