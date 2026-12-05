//! ブラウザ API (乱数, 共有, ダウンロード, クリップボード) の薄いラッパー。
//! 未対応ブラウザでも失敗しないよう Reflect 経由で呼び出す。

use crate::dom::{doc, window};
use js_sys::{Array, Function, Object, Reflect, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

fn get(obj: &JsValue, key: &str) -> Option<JsValue> {
    Reflect::get(obj, &JsValue::from_str(key)).ok().filter(|v| !v.is_undefined() && !v.is_null())
}

fn call(obj: &JsValue, method: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
    let f: Function = get(obj, method).ok_or_else(|| JsValue::from_str("no method"))?.dyn_into()?;
    let arr: Array = args.iter().collect();
    f.apply(obj, &arr)
}

/// 暗号論的に安全な乱数 (crypto.getRandomValues)。
pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    let crypto = window().crypto().map_err(|e| err_text(&e))?;
    crypto.get_random_values_with_u8_array(&mut b).map_err(|e| err_text(&e))?;
    Ok(b)
}

fn bytes_array(data: &[u8]) -> Array {
    let u8a = Uint8Array::new_with_length(data.len() as u32);
    u8a.copy_from(data);
    Array::of1(&u8a)
}

pub fn make_file(data: &[u8], name: &str, mime: &str) -> Result<web_sys::File, JsValue> {
    let bag = web_sys::FilePropertyBag::new();
    bag.set_type(mime);
    web_sys::File::new_with_u8_array_sequence_and_options(&bytes_array(data), name, &bag)
}

/// `<a download>` でファイルを保存する。
pub fn download_url(url: &str, name: &str) {
    let a: web_sys::HtmlAnchorElement = doc().create_element("a").unwrap().unchecked_into();
    a.set_href(url);
    a.set_download(name);
    a.set_rel("noopener");
    let _ = doc().body().unwrap().append_child(&a);
    a.click();
    a.remove();
}

fn share_data(file: &web_sys::File, title: &str) -> Object {
    let data = Object::new();
    let _ = Reflect::set(&data, &"files".into(), &Array::of1(file));
    if !title.is_empty() {
        let _ = Reflect::set(&data, &"title".into(), &JsValue::from_str(title));
    }
    data
}

/// Web Share API でファイル共有が可能か。
pub fn can_share_file(file: &web_sys::File) -> bool {
    let nav: JsValue = window().navigator().into();
    if get(&nav, "share").is_none() {
        return false;
    }
    call(&nav, "canShare", &[share_data(file, "").into()]).map(|v| v.is_truthy()).unwrap_or(false)
}

/// 共有シートを開く。ユーザーがキャンセルした場合も Ok を返す。
pub async fn share_file(file: &web_sys::File, title: &str) -> Result<(), String> {
    let nav: JsValue = window().navigator().into();
    let p: js_sys::Promise = call(&nav, "share", &[share_data(file, title).into()])
        .map_err(|e| err_text(&e))?
        .dyn_into()
        .map_err(|_| "share() が Promise を返しませんでした".to_string())?;
    match JsFuture::from(p).await {
        Ok(_) => Ok(()),
        Err(e) => {
            let name = get(&e, "name").and_then(|n| n.as_string()).unwrap_or_default();
            if name == "AbortError" { Ok(()) } else { Err(err_text(&e)) }
        }
    }
}

/// テキストをクリップボードにコピーする。
pub async fn copy_text(text: &str) -> Result<(), String> {
    let nav: JsValue = window().navigator().into();
    let cb = get(&nav, "clipboard").ok_or("この端末ではコピーできません")?;
    let p: js_sys::Promise =
        call(&cb, "writeText", &[JsValue::from_str(text)]).map_err(|e| err_text(&e))?.dyn_into().map_err(|_| "?")?;
    JsFuture::from(p).await.map(|_| ()).map_err(|e| err_text(&e))
}

pub fn err_text(e: &JsValue) -> String {
    if let Some(m) = get(e, "message").and_then(|m| m.as_string()) {
        let n = get(e, "name").and_then(|n| n.as_string()).unwrap_or_default();
        return if n.is_empty() { m } else { format!("{n}: {m}") };
    }
    e.as_string().unwrap_or_else(|| format!("{e:?}"))
}

/// バイト列を指す object URL を作る (不要になったら `revoke_url`)。
pub fn bytes_url(data: &[u8], mime: &str) -> String {
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type(mime);
    web_sys::Blob::new_with_u8_array_sequence_and_options(&bytes_array(data), &bag)
        .ok()
        .and_then(|b| web_sys::Url::create_object_url_with_blob(&b).ok())
        .unwrap_or_default()
}

pub fn revoke_url(url: &str) {
    if !url.is_empty() {
        let _ = web_sys::Url::revoke_object_url(url);
    }
}

/// ファイル名用の日時 "YYYYMMDD-HHMMSS" (端末の現地時刻)。
pub fn timestamp() -> String {
    let d = js_sys::Date::new_0();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes(),
        d.get_seconds()
    )
}
