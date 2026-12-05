//! Secret Image のコマンドライン版。
//!
//! ```text
//! secretimg embed photo.jpg -o secret.png --text "秘密の文書"      # テキストを埋め込む
//! secretimg embed photo.jpg -o secret.png --file report.pdf        # ファイルを埋め込む
//! secretimg extract secret.png                                     # 読み取る (PIN を尋ねる)
//! secretimg capacity photo.jpg                                     # 入る量を調べる
//! ```

use clap::{Args, Parser, Subcommand};
use secretimg_core::{self as core, RgbImage, Secret, human_bytes};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "secretimg",
    version,
    about = "任意の画像に、4 桁の PIN でしか読み取れない秘密の文書を埋め込む / 読み取る"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 画像に秘密の文書を埋め込み、PNG で書き出す
    Embed(EmbedArgs),
    /// 画像から秘密の文書を読み取る
    Extract(ExtractArgs),
    /// 画像に埋め込める量を表示する
    Capacity {
        /// 元の画像 (PNG / JPEG / WebP / BMP / GIF / TIFF)
        image: PathBuf,
        /// 長辺をこの画素数以下に縮小した場合の容量
        #[arg(long)]
        max_side: Option<u32>,
    },
}

#[derive(Args)]
struct EmbedArgs {
    /// 元の画像 (PNG / JPEG / WebP / BMP / GIF / TIFF)
    cover: PathBuf,
    /// 出力する画像 (PNG)
    #[arg(short, long)]
    output: PathBuf,
    /// 埋め込むテキスト ("-" で標準入力から読む)
    #[arg(short, long, conflicts_with = "file", required_unless_present = "file")]
    text: Option<String>,
    /// 埋め込むファイル (PDF・Word・画像など何でも可)
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// 数字 4 桁の PIN (省略すると環境変数 SECRETIMG_PIN、無ければ入力を求める)
    #[arg(short, long)]
    pin: Option<String>,
    /// 長辺をこの画素数以下に縮小してから埋め込む (出力ファイルを小さくしたいとき)
    #[arg(long)]
    max_side: Option<u32>,
    /// 出力ファイルが既にあれば上書きする
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct ExtractArgs {
    /// 秘密の文書が埋め込まれた画像 (PNG)
    image: PathBuf,
    /// 数字 4 桁の PIN (省略すると環境変数 SECRETIMG_PIN、無ければ入力を求める)
    #[arg(short, long)]
    pin: Option<String>,
    /// 文書の保存先。省略時: テキストは標準出力、ファイルは埋め込み時のファイル名でカレントディレクトリに保存
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// 保存先が既にあれば上書きする
    #[arg(long)]
    force: bool,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("エラー: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Embed(a) => embed(a),
        Cmd::Extract(a) => extract(a),
        Cmd::Capacity { image, max_side } => {
            let img = load_cover(&image, max_side)?;
            println!("画像: {}×{}", img.width, img.height);
            println!(
                "容量: 約 {} (圧縮前の文書の目安。テキストなど圧縮できるものはさらに多く入ります)",
                human_bytes(core::capacity_for_document(img.width, img.height))
            );
            Ok(())
        }
    }
}

fn embed(a: EmbedArgs) -> Result<(), String> {
    if a.output.exists() && !a.force {
        return Err(format!("{} は既にあります (上書きするには --force)", a.output.display()));
    }
    if !matches!(a.output.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref(), Some("png")) {
        eprintln!("注意: 出力は PNG 形式です。拡張子は .png にしてください");
    }
    let secret = match (&a.text, &a.file) {
        (Some(t), _) if t == "-" => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| format!("標準入力: {e}"))?;
            Secret::text(&s)
        }
        (Some(t), _) => Secret::text(t),
        (None, Some(f)) => {
            let data = std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
            let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            Secret::file(&name, guess_mime(f), data)
        }
        (None, None) => unreachable!("clap"),
    };
    let mut img = load_cover(&a.cover, a.max_side)?;
    let pin = get_pin(a.pin, true)?;

    let mut salt = [0u8; core::SALT_LEN];
    getrandom::fill(&mut salt).map_err(|e| format!("乱数を取得できません: {e}"))?;
    let rep = core::embed(&mut img, &secret, &pin, salt).map_err(|e| e.to_string())?;
    let png = core::encode_png(&img).map_err(|e| e.to_string())?;
    std::fs::write(&a.output, &png).map_err(|e| format!("{}: {e}", a.output.display()))?;

    eprintln!(
        "{} に埋め込みました ({}×{}, {}, 文書 {} → 暗号化後 {}, 容量の {:.1}% を使用)",
        a.output.display(),
        img.width,
        img.height,
        human_bytes(png.len()),
        human_bytes(secret.data.len()),
        human_bytes(rep.body_bytes),
        rep.usage() * 100.0
    );
    eprintln!(
        "※ PNG のまま受け渡してください。縮小・切り抜き・JPEG への変換 (SNS やチャットの画像圧縮) をすると読み取れなくなります"
    );
    Ok(())
}

fn extract(a: ExtractArgs) -> Result<(), String> {
    let bytes = std::fs::read(&a.image).map_err(|e| format!("{}: {e}", a.image.display()))?;
    if core::is_lossy_format(&bytes) {
        return Err(core::Error::LossyImage.to_string());
    }
    let img = core::decode_image(&bytes).map_err(|e| e.to_string())?;
    let pin = get_pin(a.pin, false)?;
    let secret = core::extract(&img, &pin).map_err(|e| e.to_string())?;

    let out = match (&a.output, secret.is_text()) {
        (Some(o), _) => Some(o.clone()),
        (None, true) => None,
        (None, false) => {
            let name = if secret.name.is_empty() { "secret.bin".to_string() } else { secret.name.clone() };
            Some(PathBuf::from(name))
        }
    };
    match out {
        None => {
            let mut so = std::io::stdout().lock();
            so.write_all(&secret.data).and_then(|_| so.flush()).map_err(|e| e.to_string())?;
            if std::io::stdout().is_terminal() && !secret.data.ends_with(b"\n") {
                println!();
            }
        }
        Some(path) => {
            if path.exists() && !a.force {
                return Err(format!("{} は既にあります (上書きするには --force、別名は -o)", path.display()));
            }
            std::fs::write(&path, &secret.data).map_err(|e| format!("{}: {e}", path.display()))?;
            eprintln!("{} に保存しました ({}, {})", path.display(), secret.mime, human_bytes(secret.data.len()));
        }
    }
    Ok(())
}

/// 元の画像を読み込む (必要なら縮小)。
fn load_cover(path: &Path, max_side: Option<u32>) -> Result<RgbImage, String> {
    let mut img = image::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(m) = max_side
        && img.width().max(img.height()) > m
    {
        img = img.resize(m, m, image::imageops::FilterType::Lanczos3);
    }
    let rgba = img.to_rgba8();
    RgbImage::from_rgba(rgba.width(), rgba.height(), rgba.as_raw()).map_err(|e| e.to_string())
}

/// PIN を引数・環境変数・入力のいずれかから得る。
fn get_pin(arg: Option<String>, confirm: bool) -> Result<String, String> {
    if let Some(p) = arg.or_else(|| std::env::var("SECRETIMG_PIN").ok()) {
        core::check_pin(p.trim()).map_err(|e| e.to_string())?;
        return Ok(p.trim().to_string());
    }
    let ask = |msg: &str| -> Result<String, String> {
        eprint!("{msg}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
        Ok(line.trim().to_string())
    };
    let pin = ask("PIN (数字 4 桁): ")?;
    core::check_pin(&pin).map_err(|e| e.to_string())?;
    if confirm && ask("PIN (確認): ")? != pin {
        return Err("PIN が一致しません".into());
    }
    Ok(pin)
}

fn guess_mime(path: &Path) -> &'static str {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "md" | "csv" | "log" => "text/plain",
        "pdf" => "application/pdf",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "zip" => "application/zip",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}
