# secret-image — Secret Image

任意の画像 (写真など) に **秘密の文書** (テキスト または PDF・Word などのファイル) を埋め込みます。
埋め込み時に決めた **数字 4 桁の PIN** と、**このソフトウェア** が無ければ読み取れません。

- 見た目はほとんど変わらない **PNG 画像** として出力 (変更は画素値の ±1〜2、ごく一部のサンプルのみ)
- 文書は PIN から作った鍵で **暗号化** し、PIN ごとに異なる **画素の位置に散らばして** 記録
- **Pure Rust** 実装。[document-scanner](https://github.com/ykwyuta/document-scanner) と同じ技術スタック:
  コアはプラットフォーム非依存のクレート、スマートフォン向けは **WebAssembly** (wasm-bindgen + web-sys)、
  Cloudflare Workers に静的サイトとしてデプロイ、PWA / オフライン対応、**Linux 向け CLI**
- 画像・文書・PIN は端末の外に送信されません (すべて端末内の WebAssembly で処理)

## 使い方 (スマートフォン / ブラウザ)

| 機能 | 流れ | 出力 |
|---|---|---|
| **文書を埋め込む** | 画像を選ぶ → 文書 (テキスト入力 / ファイル選択) → PIN を 2 回入力 → 埋め込む | **PNG** 画像 (保存 / 共有) |
| **文書を読み取る** | 受け取った PNG 画像を選ぶ → PIN を入力 → 読み取る | テキスト (コピー / 保存) またはファイル (保存 / 共有) |

1. 画像は JPEG・PNG・HEIC など、ブラウザが表示できるものなら何でも使えます (スマートフォンではその場で撮影も可)。
   「出力する画像の大きさ」で長辺を縮小すると PNG ファイルが小さくなります (入る量も減ります)。
2. 容量のメーターで、文書が画像に入るかを確認できます。テキストなどは圧縮されるので、見かけより多く入ります。
3. 埋め込んだら「読み取れるか確かめる」でその場で確認できます。
4. PNG 画像を相手に送り、**PIN は別の手段で** 伝えます。
5. 読み取った文書は画面を閉じるとメモリから消去されます。

> **PNG のまま受け渡してください。** LINE・SNS・多くのチャットアプリは「写真」として送ると縮小・JPEG 変換するため、
> 読み取れなくなります。ファイルとして送る・メールに添付する・クラウドストレージで共有する、などの方法を使ってください。
> 画像の縮小・切り抜き・回転・編集でも読み取れなくなります (誤った内容が出ることはなく「読み取れません」になります)。

## 仕組み

```
埋め込み:
  文書 ─ 直列化 (名前・MIME・中身) ─ Deflate 圧縮 ─┐
  PIN (4 桁) + ソルト (16 B 乱数) ─ Argon2id ─ 鍵 ─┼─ ChaCha20-Poly1305 で暗号化 ─┐
                                                   └─ 埋め込み位置の置換 ──────────┼─ 画素の下位ビットへ (LSB マッチング) ─ PNG
読み取り:
  PNG ─ ソルトを読む ─ PIN + ソルト ─ Argon2id ─ 鍵 ─ 置換の順にヘッダを読む ─ 認証・復号 ─ 本文を読む ─ 認証・復号 ─ 展開 ─ 文書
```

画像の R・G・B の各値を「サンプル」と呼び、サンプルの下位ビットにデータを載せます (`secretimg_core::stego`)。

| 領域 | 位置 | 内容 |
|---|---|---|
| ソルト (16 B) | アプリ固有の置換で決まる 128 サンプル × 1 bit | 埋め込みごとの乱数 (平文。見ても無意味) |
| ヘッダ (26 B) | **鍵で決まる置換**の先頭 208 サンプル × 1 bit | 形式の版・深さ・本文の長さ (暗号化・認証つき) |
| 本文 | 続くサンプル × 1 or 2 bit | 文書を圧縮・暗号化したもの (認証つき) |

- **鍵導出**: Argon2id (メモリ 64 MiB・4 回・アプリ固有の secret (pepper) つき)。出力 64 B を暗号鍵と配置鍵に分けます
- **暗号化**: ChaCha20-Poly1305。ヘッダと本文を別々に認証するので、PIN が違えばヘッダの時点で検出できます。
  ソルトは毎回乱数なので鍵も毎回異なり、同じ文書・同じ PIN でも出力は毎回変わります
- **配置**: 鍵で決まる `[0, サンプル数)` 上の擬似乱数置換 (平衡 Feistel 網 + cycle-walking) の順に使います。
  置換表を作らないので 4000×4000 の画像でもメモリをほとんど使いません。PIN が違うと「どのサンプルを読むか」すら分かりません
- **LSB マッチング**: 下位ビットを書き換える (LSB 置換) のではなく、目的のビットになる最も近い値に ±1 (深さ 2 なら ±2 以内) で動かし、
  等距離の候補は乱数で選びます。LSB 置換に特有のヒストグラムの偏り (カイ二乗検定などで検出される) が出にくくなります
- **深さ**: 文書が 1 bit/サンプルで入るならそうし、入らないときだけ 2 bit/サンプルにします
- **容量**: 1 画素あたり最大 6 bit (= 0.75 B)。例: 1600×1200 で約 1.3 MB、4000×3000 で約 8.6 MB (圧縮・暗号化後)
- 透明な画素は白の背景に合成します (透明部分の色は画像ソフトで失われやすいため)
- 読み取りでは PNG を Rust でデコードします (ブラウザの Canvas 経由だとカラーマネジメントや指紋対策のノイズで画素値が変わることがあるため)

### 安全性について (必ずお読みください)

- PIN は 4 桁、つまり **1 万通り** しかありません。Argon2id で 1 回の試行を重くしていますが (PC で約 0.15 秒、スマートフォンで 0.5〜1 秒)、
  画像を入手した人がこの仕組みを理解して総当たりすれば、1 台の PC でも数十分程度で解読できます。
  「PIN を知らない人が気軽には読めない」ことを目的とした仕組みで、国家機密レベルの秘匿には向きません。
- ソースコードは公開されているので、「専用のソフトウェア」の手順自体は秘密ではありません。
  一般的なステガノグラフィの解析ツールや画像ビューアでは、文書の存在も中身も分からない、という意味です。
- 画像を受け取った人が PIN を知っていれば読めます。画像の受け渡し先と PIN の伝え方に注意してください。

## ディレクトリ構成

```
crates/
  secretimg-core/   コア (鍵導出・暗号化・配置・埋め込み / 読み取り・PNG 入出力)  ※ プラットフォーム非依存
  secretimg-web/    WebAssembly フロントエンド (wasm-bindgen, web-sys)
  secretimg-cli/    コマンドライン版 (clap)
web/                静的サイトの HTML/CSS 骨組み・PWA マニフェスト・Service Worker・アイコン
scripts/            ビルドスクリプト
wrangler.jsonc      Cloudflare (Workers 静的アセット) 設定
```

使用している主なクレート (すべて Pure Rust): `argon2`, `chacha20poly1305` (RustCrypto), `image` (PNG / WebP、CLI では JPEG なども),
`miniz_oxide` (Deflate), `wasm-bindgen`, `web-sys`, `clap`, `getrandom` (CLI の乱数)。
コアは乱数源を持たず、ソルトは呼び出し側 (ブラウザの `crypto.getRandomValues` / OS の乱数) が渡します。

## WebAssembly 版

### ビルド

```bash
npm run build        # = scripts/build-web.sh → dist/
```

Rust (rustup)・`wasm32-unknown-unknown` ターゲット・`wasm-bindgen-cli` (Cargo.lock と同じ版) が
無い場合はスクリプトが自動で導入します (`wasm-bindgen` はビルド済みバイナリを `.tools/` に取得)。
`wasm-opt` (binaryen) がインストールされていれば自動でサイズ最適化します。

### Cloudflare へのデプロイ (wrangler)

document-scanner と同じく、Cloudflare Workers の静的アセット配信 (`wrangler.jsonc` の `assets.directory = ./dist`) で公開します。

**手元から公開する場合**

```bash
npm install
npx wrangler login
npm run deploy       # ビルド後 wrangler deploy (dist/ を静的アセットとして公開)
```

**Git 連携 (Workers Builds) で自動公開する場合**

1. Cloudflare ダッシュボード → Workers & Pages → 作成 → 「Git リポジトリをインポート」で `secret-image` を選ぶ
2. ビルドコマンド `npm run build`、デプロイコマンド `npx wrangler deploy` を設定 (Worker 名は `wrangler.jsonc` の `secret-image`)
3. 本番ブランチに push するたびにビルド・公開されます

ローカル確認は `npm run dev` (wrangler dev)。`web/_headers` でキャッシュ・CSP などを設定しています。

### アプリアイコン

`web/icon.svg` が元データです (風景写真の中に鍵穴)。`icon-maskable.svg` は背景を全面に塗り、絵柄を中央 80% に収めたもの。
PNG (`icon-192.png`, `icon-512.png`, `icon-maskable-512.png`, `apple-touch-icon.png`, `favicon-32.png`) は SVG から書き出したものです。

## CLI 版

```bash
cargo build -p secretimg-cli --release      # target/release/secretimg

secretimg capacity photo.jpg                                    # 入る量を調べる
secretimg embed photo.jpg -o photo.png --text "秘密の文書"       # テキストを埋め込む (PIN を尋ねる)
echo "長い文書" | secretimg embed photo.jpg -o photo.png --text -  # 標準入力から
secretimg embed photo.jpg -o photo.png --file report.pdf -p 0420 # ファイルを埋め込む
secretimg extract photo.png                                     # 読み取る (テキストは標準出力へ)
secretimg extract photo.png -p 0420 -o report.pdf               # ファイルを保存
```

PIN は `-p/--pin`、環境変数 `SECRETIMG_PIN`、または対話入力で指定します (コマンド履歴に残したくない場合は対話入力)。
その他のオプション: `--max-side 2400` (縮小してから埋め込む), `--force` (上書き)。
Web 版と CLI 版で作った画像は互いに読み取れます。

GitHub Actions が x86_64 / aarch64 の静的バイナリ (musl) をビルドします (`v*` タグで Releases に添付)。

## テスト

```bash
cargo test -p secretimg-core --release
```

置換が全単射であること、LSB マッチングの誤差、テキスト / ファイル / 容量ぎりぎりのデータの往復、深さ 2 への切り替え、
PIN 違い・埋め込みなし・下位ビットの乱れ・切り抜きで読み取れない (誤った内容を返さない) こと、PNG の往復で画素値が変わらないことなどを検証しています。

## ライセンス

[GNU General Public License v3.0 or later](LICENSE) (GPL-3.0-or-later)

Copyright (C) 2026 secret-image contributors

このプログラムはフリーソフトウェアです。GNU 一般公衆利用許諾書 (バージョン 3、または任意で以降のバージョン) の
条件の下で再配布・改変できます。このプログラムは有用であることを願って配布されますが、**一切の保証はありません**。
詳しくは [LICENSE](LICENSE) を参照してください。

依存クレートはそれぞれのライセンス (MIT / Apache-2.0 など、GPLv3 と両立するもの) に従います。
