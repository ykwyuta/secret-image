//! 画面のロジック (埋め込み・読み取り)。

use crate::dom::{self, busy, el, set_text, show, toast};
use crate::imgio::{self, Source};
use crate::{go, platform};
use secretimg_core::{self as core, RgbImage, Secret, human_bytes};
use std::cell::RefCell;
use wasm_bindgen::JsCast;
use web_sys::{
    File, HtmlButtonElement, HtmlElement, HtmlImageElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement,
};

/// 埋め込む文書として選んだファイル。
struct PickedFile {
    name: String,
    mime: String,
    data: Vec<u8>,
    /// 埋め込みに必要なバイト数 (圧縮・暗号化後)
    need: usize,
}

/// 埋め込み結果の PNG。
struct Output {
    png: Vec<u8>,
    url: String,
    name: String,
    info: String,
}

#[derive(Default)]
struct State {
    // ---- 埋め込み ----
    cover_file: Option<File>,
    cover_url: String,
    cover_name: String,
    cover: Option<Source>,
    use_file: bool,
    secret_file: Option<PickedFile>,
    output: Option<Output>,
    // ---- 読み取り ----
    stego: Option<Vec<u8>>,
    stego_url: String,
    stego_name: String,
    secret: Option<Secret>,
    secret_url: String,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn input(id: &str) -> HtmlInputElement {
    el(id)
}

fn button(id: &str) -> HtmlButtonElement {
    el(id)
}

/// `<input type=file>` で選ばれた最初のファイル (同じファイルを選び直せるよう値は空に戻す)。
fn take_file(id: &str) -> Option<File> {
    let i = input(id);
    let f = i.files().and_then(|l| l.get(0));
    i.set_value("");
    f
}

fn spawn(f: impl std::future::Future<Output = ()> + 'static) {
    wasm_bindgen_futures::spawn_local(f);
}

fn stem(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// PIN 欄: 数字以外を取り除き 4 桁までにする。
fn sanitize_pin(id: &str) -> String {
    let i = input(id);
    let v: String = i.value().chars().filter(|c| c.is_ascii_digit()).take(4).collect();
    if v != i.value() {
        i.set_value(&v);
    }
    v
}

pub fn init() {
    // ---- 埋め込み ----
    dom::on("cover-input", "change", |_| {
        if let Some(f) = take_file("cover-input") {
            spawn(load_cover(f));
        }
    });
    dom::on("opt-size", "change", |_| {
        if let Some(f) = with(|s| s.cover_file.clone()) {
            spawn(load_cover(f));
        }
    });
    dom::on("kind-text", "click", |_| set_kind(false));
    dom::on("kind-file", "click", |_| set_kind(true));
    dom::on("secret-text", "input", |_| update_embed());
    dom::on("secret-file-input", "change", |_| {
        if let Some(f) = take_file("secret-file-input") {
            spawn(load_secret_file(f));
        }
    });
    for id in ["pin1", "pin2"] {
        dom::on(id, "input", move |_| {
            sanitize_pin(id);
            update_embed();
        });
    }
    dom::on("pin-show", "change", |_| {
        let t = if input("pin-show").checked() { "text" } else { "password" };
        input("pin1").set_type(t);
        input("pin2").set_type(t);
    });
    dom::on("embed-btn", "click", |_| spawn(do_embed()));

    // ---- 埋め込み完了 ----
    dom::on("done-save", "click", |_| {
        with(|s| {
            if let Some(o) = &s.output {
                platform::download_url(&o.url, &o.name);
            }
        })
    });
    dom::on("done-share", "click", |_| {
        let file = with(|s| s.output.as_ref().and_then(|o| platform::make_file(&o.png, &o.name, "image/png").ok()));
        if let Some(file) = file {
            spawn(async move {
                if let Err(e) = platform::share_file(&file, "").await {
                    toast(&format!("共有できませんでした: {e}"), true);
                }
            });
        }
    });
    dom::on("done-check", "click", |_| {
        let out = with(|s| s.output.as_ref().map(|o| (o.png.clone(), o.name.clone())));
        if let Some((png, name)) = out {
            set_stego(png, &name, "image/png");
            go("extract");
        }
    });
    dom::on("done-again", "click", |_| {
        input("secret-text").set_value("");
        with(|s| s.secret_file = None);
        go("embed");
    });

    // ---- 読み取り ----
    dom::on("stego-input", "change", |_| {
        if let Some(f) = take_file("stego-input") {
            spawn(load_stego(f));
        }
    });
    dom::on("pin-x", "input", |_| {
        sanitize_pin("pin-x");
        update_extract();
    });
    dom::on("pin-x", "keydown", |e| {
        let key = js_sys::Reflect::get(&e, &"key".into()).ok().and_then(|k| k.as_string());
        if key.as_deref() == Some("Enter") && !button("extract-btn").disabled() {
            spawn(do_extract());
        }
    });
    dom::on("extract-btn", "click", |_| spawn(do_extract()));

    // ---- 読み取った文書 ----
    dom::on("out-copy", "click", |_| {
        let text = with(|s| s.secret.as_ref().and_then(|x| x.as_text().map(str::to_string)));
        if let Some(t) = text {
            spawn(async move {
                match platform::copy_text(&t).await {
                    Ok(()) => toast("コピーしました", false),
                    Err(e) => toast(&format!("コピーできませんでした: {e}"), true),
                }
            });
        }
    });
    dom::on("out-save-text", "click", |_| save_secret());
    dom::on("out-save", "click", |_| save_secret());
    dom::on("out-share", "click", |_| {
        let file = with(|s| s.secret.as_ref().and_then(|x| platform::make_file(&x.data, &file_name(x), &x.mime).ok()));
        if let Some(file) = file {
            spawn(async move {
                if let Err(e) = platform::share_file(&file, "").await {
                    toast(&format!("共有できませんでした: {e}"), true);
                }
            });
        }
    });
    dom::on("secret-close", "click", |_| {
        clear_secret();
        go("home");
    });
}

// =====================================================================
// 埋め込み
// =====================================================================

fn max_side() -> u32 {
    let s: HtmlSelectElement = el("opt-size");
    s.value().parse().unwrap_or(4000)
}

async fn load_cover(file: File) {
    busy(Some("画像を読み込んでいます…"));
    dom::paint().await;
    let res = imgio::decode_blob(&file, max_side()).await;
    busy(None);
    match res {
        Ok(src) => {
            let url = web_sys::Url::create_object_url_with_blob(&file).unwrap_or_default();
            let name = file.name();
            with(|s| {
                platform::revoke_url(&s.cover_url);
                s.cover_url = url;
                s.cover_name = name;
                s.cover = Some(src);
                s.cover_file = Some(file);
            });
        }
        Err(e) => toast(&e, true),
    }
    update_embed();
}

async fn load_secret_file(file: File) {
    busy(Some("ファイルを読み込んでいます…"));
    dom::paint().await;
    let res = imgio::read_blob(&file).await;
    match res {
        Ok(data) => {
            busy(Some("圧縮しています…"));
            dom::paint().await;
            let secret = Secret::file(&file.name(), &file.type_(), data);
            let need = core::required_bytes(&secret);
            with(|s| {
                s.secret_file = Some(PickedFile { name: secret.name, mime: secret.mime, data: secret.data, need })
            });
        }
        Err(e) => toast(&format!("ファイルを読み込めませんでした: {e}"), true),
    }
    busy(None);
    update_embed();
}

fn set_kind(file: bool) {
    with(|s| s.use_file = file);
    update_embed();
}

fn text_value() -> String {
    let t: HtmlTextAreaElement = el("secret-text");
    t.value()
}

/// 埋め込む文書と、その必要バイト数。
fn current_need() -> Option<usize> {
    if with(|s| s.use_file) {
        with(|s| s.secret_file.as_ref().map(|f| f.need))
    } else {
        let t = text_value();
        if t.is_empty() { None } else { Some(core::required_bytes(&Secret::text(&t))) }
    }
}

/// 埋め込み画面の表示を状態に合わせる。
pub fn update_embed() {
    let (use_file, cover) = with(|s| (s.use_file, s.cover.as_ref().map(|c| (c.width, c.height))));
    let _ = button("kind-text").class_list().toggle_with_force("on", !use_file);
    let _ = button("kind-file").class_list().toggle_with_force("on", use_file);
    show("panel-text", !use_file);
    show("panel-file", use_file);

    // 画像
    with(|s| {
        show("cover-box", s.cover.is_some());
        if let Some(c) = &s.cover {
            let img: HtmlImageElement = el("cover-preview");
            if img.src() != s.cover_url {
                img.set_src(&s.cover_url);
            }
            set_text("cover-label", &s.cover_name);
            set_text(
                "cover-info",
                &format!(
                    "{}×{} · 入る量 約 {}",
                    c.width,
                    c.height,
                    human_bytes(core::capacity_for_document(c.width, c.height))
                ),
            );
        } else {
            set_text("cover-label", "画像を選ぶ / 撮影する");
        }
        // ファイル
        match &s.secret_file {
            Some(f) => {
                set_text("secret-file-label", &f.name);
                set_text("secret-file-info", &format!("{} · {}", human_bytes(f.data.len()), f.mime));
            }
            None => {
                set_text("secret-file-label", "ファイルを選ぶ");
                set_text("secret-file-info", "PDF・Word・Excel・画像など何でも");
            }
        }
    });

    // 容量
    let need = current_need();
    let bar: HtmlElement = el("cap-bar");
    let mut fits = false;
    match (cover, need) {
        (Some((w, h)), need) => {
            let cap = core::capacity_bytes(w, h);
            let need = need.unwrap_or(0);
            fits = need <= cap;
            let pct = (need as f64 / cap.max(1) as f64 * 100.0).min(100.0);
            let _ = bar.style().set_property("width", &format!("{pct:.1}%"));
            let _ = bar.class_list().toggle_with_force("over", !fits);
            let msg = if !fits {
                format!(
                    "⚠️ 文書が大きすぎます (必要 {} / 容量 {})。大きな画像を選ぶか「出力する画像の大きさ」を上げてください",
                    human_bytes(need),
                    human_bytes(cap)
                )
            } else if need == 0 {
                format!("この画像の容量: {}", human_bytes(cap))
            } else {
                format!("使用量: {} / 容量 {} (圧縮・暗号化後)", human_bytes(need), human_bytes(cap))
            };
            set_text("cap-info", &msg);
        }
        (None, _) => {
            let _ = bar.style().set_property("width", "0");
            set_text("cap-info", "画像を選ぶと、入る量を表示します");
        }
    }

    // PIN
    let (p1, p2) = (input("pin1").value(), input("pin2").value());
    let pin_ok = core::check_pin(&p1).is_ok() && p1 == p2;
    let _ = input("pin2").class_list().toggle_with_force("bad", p2.len() == 4 && p1 != p2);

    button("embed-btn").set_disabled(!(cover.is_some() && need.is_some() && fits && pin_ok));
}

async fn do_embed() {
    let pin = input("pin1").value();
    if core::check_pin(&pin).is_err() || pin != input("pin2").value() {
        toast("PIN を確認してください", true);
        return;
    }
    let secret = if with(|s| s.use_file) {
        with(|s| s.secret_file.as_ref().map(|f| Secret::file(&f.name, &f.mime, f.data.clone())))
    } else {
        let t = text_value();
        (!t.is_empty()).then(|| Secret::text(&t))
    };
    let Some(secret) = secret else {
        toast("埋め込む文書がありません", true);
        return;
    };
    let Some(mut img) = with(|s| s.cover.as_ref().and_then(|c| RgbImage::from_rgba(c.width, c.height, &c.rgba).ok()))
    else {
        toast("画像を選んでください", true);
        return;
    };

    busy(Some("PIN から鍵を作り、暗号化しています…"));
    dom::paint().await;
    let res = platform::random_bytes::<{ core::SALT_LEN }>()
        .and_then(|salt| core::embed(&mut img, &secret, &pin, salt).map_err(|e| e.to_string()));
    let rep = match res {
        Ok(r) => r,
        Err(e) => {
            busy(None);
            toast(&e, true);
            return;
        }
    };
    busy(Some("PNG 画像を書き出しています…"));
    dom::paint().await;
    let png = match core::encode_png(&img) {
        Ok(p) => p,
        Err(e) => {
            busy(None);
            toast(&e.to_string(), true);
            return;
        }
    };
    busy(None);

    let what = if secret.is_text() {
        format!("テキスト {} 文字", text_value().chars().count())
    } else {
        format!("「{}」({})", secret.name, human_bytes(secret.data.len()))
    };
    let info = format!(
        "{what} を埋め込みました · {}×{} · PNG {} · 画素の {:.2}% を ±{} 以内で変更",
        img.width,
        img.height,
        human_bytes(png.len()),
        rep.usage() * 100.0,
        1u8 << (rep.depth - 1)
    );
    let base = with(|s| stem(&s.cover_name).to_string());
    let name = if base.is_empty() { format!("image-{}.png", platform::timestamp()) } else { format!("{base}.png") };
    let url = platform::bytes_url(&png, "image/png");
    with(|s| {
        if let Some(o) = s.output.take() {
            platform::revoke_url(&o.url);
        }
        s.output = Some(Output { png, url, name, info });
    });
    input("pin1").set_value("");
    input("pin2").set_value("");
    go("done");
}

pub fn has_result() -> bool {
    with(|s| s.output.is_some())
}

pub fn render_done() {
    with(|s| {
        if let Some(o) = &s.output {
            let img: HtmlImageElement = el("done-img");
            img.set_src(&o.url);
            set_text("done-info", &o.info);
            let can_share = platform::make_file(&o.png, &o.name, "image/png")
                .map(|f| platform::can_share_file(&f))
                .unwrap_or(false);
            show("done-share", can_share);
        }
    });
}

// =====================================================================
// 読み取り
// =====================================================================

async fn load_stego(file: File) {
    busy(Some("画像を読み込んでいます…"));
    dom::paint().await;
    let res = imgio::read_blob(&file).await;
    busy(None);
    match res {
        Ok(bytes) => set_stego(bytes, &file.name(), &file.type_()),
        Err(e) => toast(&format!("画像を読み込めませんでした: {e}"), true),
    }
    update_extract();
}

fn set_stego(bytes: Vec<u8>, name: &str, mime: &str) {
    let url = platform::bytes_url(&bytes, if mime.is_empty() { "image/png" } else { mime });
    with(|s| {
        platform::revoke_url(&s.stego_url);
        s.stego = Some(bytes);
        s.stego_url = url;
        s.stego_name = name.to_string();
    });
}

pub fn update_extract() {
    let lossy = with(|s| {
        show("stego-box", s.stego.is_some());
        match &s.stego {
            Some(b) => {
                let img: HtmlImageElement = el("stego-preview");
                if img.src() != s.stego_url {
                    img.set_src(&s.stego_url);
                }
                set_text("stego-label", &s.stego_name);
                let lossy = core::is_lossy_format(b);
                let info = if lossy {
                    "⚠️ JPEG など非可逆形式の画像です。PNG のまま受け取った画像を選んでください".to_string()
                } else {
                    human_bytes(b.len())
                };
                set_text("stego-info", &info);
                lossy
            }
            None => {
                set_text("stego-label", "文書が埋め込まれた画像を選ぶ");
                false
            }
        }
    });
    let ready = with(|s| s.stego.is_some()) && !lossy && core::check_pin(&input("pin-x").value()).is_ok();
    button("extract-btn").set_disabled(!ready);
}

async fn do_extract() {
    let pin = input("pin-x").value();
    let Some(bytes) = with(|s| s.stego.clone()) else { return };
    busy(Some("読み取っています…"));
    dom::paint().await;
    let res = core::decode_image(&bytes).and_then(|img| core::extract(&img, &pin));
    busy(None);
    match res {
        Ok(secret) => {
            show("toast", false);
            input("pin-x").set_value("");
            with(|s| s.secret = Some(secret));
            go("secret");
        }
        Err(e) => {
            input("pin-x").set_value("");
            update_extract();
            toast(&e.to_string(), true);
            let _ = input("pin-x").focus();
        }
    }
}

// =====================================================================
// 読み取った文書
// =====================================================================

pub fn has_secret() -> bool {
    with(|s| s.secret.is_some())
}

fn file_name(s: &Secret) -> String {
    if !s.name.is_empty() {
        s.name.clone()
    } else if s.is_text() {
        format!("secret-{}.txt", platform::timestamp())
    } else {
        format!("secret-{}.bin", platform::timestamp())
    }
}

pub fn render_secret() {
    with(|s| {
        let Some(sec) = &s.secret else { return };
        let text = if sec.is_text() { sec.as_text() } else { None };
        show("out-text-panel", text.is_some());
        show("out-file-panel", text.is_none());
        match text {
            Some(t) => {
                set_text("secret-title", &format!("秘密の文書 (テキスト {} 文字)", t.chars().count()));
                let ta: HtmlTextAreaElement = el("out-text");
                ta.set_value(t);
            }
            None => {
                set_text("secret-title", "秘密の文書 (ファイル)");
                set_text("out-file-name", &file_name(sec));
                set_text("out-file-info", &format!("{} · {}", human_bytes(sec.data.len()), sec.mime));
                platform::revoke_url(&s.secret_url);
                s.secret_url = platform::bytes_url(&sec.data, &sec.mime);
                let is_img = sec.mime.starts_with("image/");
                show("out-img-wrap", is_img);
                let img: HtmlImageElement = el("out-img");
                if is_img {
                    img.set_src(&s.secret_url);
                }
                let can_share = platform::make_file(&sec.data, &file_name(sec), &sec.mime)
                    .map(|f| platform::can_share_file(&f))
                    .unwrap_or(false);
                show("out-share", can_share);
            }
        }
    });
}

fn save_secret() {
    with(|s| {
        let Some(sec) = &s.secret else { return };
        let mime = if sec.mime.is_empty() { "application/octet-stream" } else { &sec.mime };
        let url = platform::bytes_url(&sec.data, mime);
        platform::download_url(&url, &file_name(sec));
        // ダウンロードの開始を待ってから解放する
        dom::set_timeout(60_000, move || platform::revoke_url(&url));
    });
}

/// 読み取った文書をメモリと画面から消す。
pub fn clear_secret() {
    let had = with(|s| {
        platform::revoke_url(&s.secret_url);
        s.secret_url.clear();
        s.secret.take().map(|mut x| x.data.fill(0)).is_some()
    });
    if had {
        let ta: HtmlTextAreaElement = el("out-text");
        ta.set_value("");
        let img: HtmlImageElement = el("out-img");
        img.set_src("");
        let _ = img.dyn_ref::<HtmlElement>().map(|e| e.remove_attribute("src"));
    }
}
