//! Secret Image — WebAssembly フロントエンド (スマートフォン最適化)。
//!
//! HTML (web/index.html) は画面の骨組みだけを持ち、ロジックはすべて Rust で実装している。
//! 暗号化・埋め込み・読み取り・PNG の入出力は `secretimg-core`。

mod app;
mod dom;
mod imgio;
mod platform;

use dom::{doc, el, window};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

const VIEWS: [&str; 5] = ["home", "embed", "done", "extract", "secret"];

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();

    app::init();

    let backs = doc().query_selector_all("[data-go]").unwrap();
    for i in 0..backs.length() {
        let node: web_sys::Element = backs.item(i).unwrap().unchecked_into();
        let target = node.get_attribute("data-go").unwrap_or_else(|| "home".into());
        dom::on_target(&node, "click", move |_| go(&target));
    }
    dom::on_target(&window(), "hashchange", |_| show_view(&current_hash()));

    show_view(&current_hash());
}

fn current_hash() -> String {
    window().location().hash().unwrap_or_default().trim_start_matches('#').to_string()
}

/// 画面遷移 (ブラウザの戻るボタンでも戻れるよう hash を使う)。
pub(crate) fn go(view: &str) {
    if current_hash() == view {
        show_view(view);
    } else {
        let _ = window().location().set_hash(view);
    }
}

fn show_view(view: &str) {
    let mut view = if VIEWS.contains(&view) { view } else { "home" };
    // 状態の無い画面 (再読み込み直後など) はホームへ
    if (view == "done" && !app::has_result()) || (view == "secret" && !app::has_secret()) {
        view = "home";
    }
    for v in VIEWS {
        let e: web_sys::HtmlElement = el(&format!("view-{v}"));
        e.set_hidden(v != view);
    }
    // 読み取った文書は、その画面を離れたら消す
    if view != "secret" {
        app::clear_secret();
    }
    window().scroll_to_with_x_and_y(0.0, 0.0);
    match view {
        "embed" => app::update_embed(),
        "done" => app::render_done(),
        "extract" => app::update_extract(),
        "secret" => app::render_secret(),
        _ => {}
    }
}
