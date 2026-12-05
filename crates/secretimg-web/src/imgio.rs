//! 画像の読み込み (ブラウザの画像デコーダ / Canvas を利用)。
//!
//! 元の画像 (カバー画像) は JPEG・HEIC などブラウザが表示できる形式なら何でもよいので、
//! ブラウザでデコードする。埋め込み済みの画像の読み取りは画素値を正確に得るため Rust で PNG をデコードする。

use crate::dom::el;
use crate::platform;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Blob, CanvasRenderingContext2d, HtmlCanvasElement, HtmlImageElement};

/// 読み込んだ画像 (RGBA)。
pub struct Source {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

fn ctx2d(canvas: &HtmlCanvasElement) -> Option<CanvasRenderingContext2d> {
    canvas.get_context("2d").ok().flatten().map(|c| c.unchecked_into())
}

/// 作業用キャンバス (表示しない)。読み出し用に `willReadFrequently` を付けて初期化する。
fn work_canvas() -> HtmlCanvasElement {
    let c: HtmlCanvasElement = el("work-canvas");
    if c.get_attribute("data-init").is_none() {
        let opts = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&opts, &"willReadFrequently".into(), &JsValue::TRUE);
        let _ = c.get_context_with_context_options("2d", &opts);
        let _ = c.set_attribute("data-init", "1");
    }
    c
}

/// Blob (JPEG / PNG / HEIC など) をデコードする。EXIF の向きはブラウザが適用する。
/// 長辺が `max_side` を超える場合は縮小する。
pub async fn decode_blob(blob: &Blob, max_side: u32) -> Result<Source, String> {
    let url = web_sys::Url::create_object_url_with_blob(blob).map_err(|e| platform::err_text(&e))?;
    let img = HtmlImageElement::new().map_err(|e| platform::err_text(&e))?;
    img.set_src(&url);
    let decoded = JsFuture::from(img.decode()).await;
    platform::revoke_url(&url);
    decoded.map_err(|_| "画像を読み込めませんでした (対応していない形式の可能性があります)".to_string())?;
    let (nw, nh) = (img.natural_width(), img.natural_height());
    if nw == 0 || nh == 0 {
        return Err("画像の大きさが 0 です".into());
    }
    let k = (max_side as f64 / nw.max(nh) as f64).min(1.0);
    let (w, h) = (((nw as f64 * k).round() as u32).max(1), ((nh as f64 * k).round() as u32).max(1));
    let canvas = work_canvas();
    canvas.set_width(w);
    canvas.set_height(h);
    let ctx = ctx2d(&canvas).ok_or("Canvas を使えません")?;
    ctx.set_image_smoothing_enabled(true);
    ctx.draw_image_with_html_image_element_and_dw_and_dh(&img, 0.0, 0.0, w as f64, h as f64)
        .map_err(|e| platform::err_text(&e))?;
    let data = ctx.get_image_data(0.0, 0.0, w as f64, h as f64).map_err(|e| platform::err_text(&e))?;
    let src = Source { width: w, height: h, rgba: data.data().0 };
    // 大きなキャンバスのメモリを解放
    canvas.set_width(1);
    canvas.set_height(1);
    Ok(src)
}

/// Blob の中身をバイト列で読む。
pub async fn read_blob(blob: &Blob) -> Result<Vec<u8>, String> {
    let buf = JsFuture::from(blob.array_buffer()).await.map_err(|e| platform::err_text(&e))?;
    Ok(js_sys::Uint8Array::new(&buf).to_vec())
}
