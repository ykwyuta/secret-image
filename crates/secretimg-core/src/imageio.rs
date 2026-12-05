//! 画像の入出力。埋め込んだ画像は可逆形式 (PNG) で書き出す必要がある。

use crate::Error;
use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{ImageEncoder, ImageFormat};

/// 8 bit RGB の画像 (行優先、1 画素 3 バイト)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbImage {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

impl RgbImage {
    /// RGBA から作る。半透明の画素は白の背景に合成する
    /// (透明部分の色はブラウザや画像編集ソフトで失われやすく、データを載せられないため)。
    pub fn from_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Self, Error> {
        if rgba.len() as u64 != width as u64 * height as u64 * 4 {
            return Err(Error::Internal("rgba buffer size"));
        }
        let data = rgba
            .chunks_exact(4)
            .flat_map(|p| {
                let a = p[3] as u32;
                [0, 1, 2].map(|c| ((p[c] as u32 * a + 255 * (255 - a) + 127) / 255) as u8)
            })
            .collect();
        Ok(RgbImage { width, height, data })
    }

    pub fn to_rgba(&self) -> Vec<u8> {
        self.data.chunks_exact(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect()
    }
}

/// PNG で書き出す。
pub fn encode_png(img: &RgbImage) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    PngEncoder::new_with_quality(&mut out, CompressionType::Default, FilterType::Adaptive)
        .write_image(&img.data, img.width, img.height, image::ExtendedColorType::Rgb8)
        .map_err(|e| Error::Encode(e.to_string()))?;
    Ok(out)
}

/// ファイルの中身が JPEG (非可逆形式) か。
pub fn is_lossy_format(bytes: &[u8]) -> bool {
    matches!(image::guess_format(bytes), Ok(ImageFormat::Jpeg))
        || bytes.starts_with(&[0xff, 0xd8, 0xff])
        // HEIC / HEIF / AVIF (ISO BMFF)
        || (bytes.len() > 12 && &bytes[4..8] == b"ftyp")
}

/// 画像ファイルを読み込む (PNG・WebP。CLI 版では JPEG なども)。
/// 埋め込み済み画像の読み取りでは、画素値を正確に得るためにこれを使う
/// (ブラウザの Canvas 経由だとカラーマネジメントや指紋対策のノイズで値が変わることがある)。
pub fn decode_image(bytes: &[u8]) -> Result<RgbImage, Error> {
    let img = image::load_from_memory(bytes)
        .map_err(|e| if is_lossy_format(bytes) { Error::LossyImage } else { Error::Decode(e.to_string()) })?;
    let (width, height) = (img.width(), img.height());
    let data = if img.color().has_alpha() {
        RgbImage::from_rgba(width, height, img.to_rgba8().as_raw())?.data
    } else {
        img.to_rgb8().into_raw()
    };
    Ok(RgbImage { width, height, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_roundtrip_is_exact() {
        let data: Vec<u8> = (0..37 * 23 * 3).map(|i| (i * 7 % 256) as u8).collect();
        let img = RgbImage { width: 37, height: 23, data };
        let png = encode_png(&img).unwrap();
        assert!(png.starts_with(b"\x89PNG"));
        assert_eq!(decode_image(&png).unwrap(), img);
    }

    #[test]
    fn flatten_alpha() {
        let img = RgbImage::from_rgba(2, 1, &[10, 20, 30, 255, 0, 0, 0, 0]).unwrap();
        assert_eq!(img.data, vec![10, 20, 30, 255, 255, 255]);
        assert_eq!(img.to_rgba(), vec![10, 20, 30, 255, 255, 255, 255, 255]);
    }

    #[test]
    fn lossy_detection() {
        assert!(is_lossy_format(&[0xff, 0xd8, 0xff, 0xe0, 0, 0]));
        assert!(!is_lossy_format(b"\x89PNG\r\n\x1a\n"));
        assert!(matches!(decode_image(b"not an image"), Err(Error::Decode(_))));
    }
}
