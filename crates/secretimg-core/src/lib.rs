//! Secret Image — 任意の画像に、4 桁の PIN でしか読み取れない秘密の文書を埋め込む。
//!
//! - [`embed`]: 文書 (テキスト / ファイル) を圧縮・暗号化し、画像の画素の下位ビットに分散して埋め込む
//! - [`extract`]: PIN で読み取る。PIN が違う・埋め込まれていない・画像が加工された場合は [`Error::NotFound`]
//! - [`decode_image`] / [`encode_png`]: 画像の読み込み・可逆形式 (PNG) での書き出し
//!
//! プラットフォーム非依存 (WebAssembly 版・CLI 版の共通部分)。乱数源を持たないので、
//! ソルトは呼び出し側が OS / ブラウザの乱数で作って渡す。

mod crypto;
mod imageio;
mod perm;
mod secret;
mod stego;

pub use crypto::{KDF_ITERATIONS, KDF_MEMORY_KIB, SALT_LEN, check_pin};
pub use imageio::{RgbImage, decode_image, encode_png, is_lossy_format};
pub use secret::{Secret, TEXT_MIME};
pub use stego::{EmbedReport, MAX_DEPTH, capacity_bytes, capacity_for_document, embed, extract, required_bytes};

/// エラー。`Display` は利用者向けの日本語のメッセージ。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// PIN が数字 4 桁でない
    InvalidPin,
    /// 画像が小さすぎて埋め込めない
    ImageTooSmall,
    /// 文書が画像の容量を超える (バイト数は暗号化後)
    TooLarge {
        need: usize,
        capacity: usize,
    },
    /// PIN が違う / 埋め込まれていない / 画像が加工された (区別できない)
    NotFound,
    /// 認証には成功したが中身が壊れている
    Corrupted,
    /// 新しい版のソフトで埋め込まれたもの
    UnsupportedVersion(u8),
    /// JPEG などの非可逆形式 (読み取り時)
    LossyImage,
    /// 画像を読み込めない
    Decode(String),
    /// 画像を書き出せない
    Encode(String),
    Internal(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidPin => write!(f, "PIN は数字 4 桁で指定してください"),
            Error::ImageTooSmall => write!(f, "画像が小さすぎます (目安として 64×64 画素以上の画像を使ってください)"),
            Error::TooLarge { need, capacity } => write!(
                f,
                "文書が大きすぎます (必要 {} / この画像の容量 {})。もっと大きな画像を使うか、文書を小さくしてください",
                human_bytes(*need),
                human_bytes(*capacity)
            ),
            Error::NotFound => write!(
                f,
                "読み取れませんでした。PIN が違うか、秘密の文書が埋め込まれていません (画像が縮小・切り抜き・再圧縮された場合も読み取れません)"
            ),
            Error::Corrupted => write!(f, "埋め込まれたデータが壊れています"),
            Error::UnsupportedVersion(v) => {
                write!(f, "新しい版のソフトウェアで埋め込まれています (形式 {v})。ソフトウェアを更新してください")
            }
            Error::LossyImage => write!(
                f,
                "JPEG などの非可逆形式の画像です。秘密の文書は PNG のまま受け渡す必要があり、JPEG に変換された画像からは読み取れません"
            ),
            Error::Decode(e) => write!(f, "画像を読み込めませんでした: {e}"),
            Error::Encode(e) => write!(f, "画像を書き出せませんでした: {e}"),
            Error::Internal(e) => write!(f, "内部エラー: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// バイト数を "12.3 KB" のように表す。
pub fn human_bytes(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MB", n as f64 / (1024.0 * 1024.0))
    }
}
