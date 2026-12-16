---
title: PQC 対応 — 鍵の継続と ML-DSA への移行（ISEKAI-link 側の実装計画）
status: draft
related: "#470, Identity 仕様 §4 / §8.12 / §15.1.0, Proxy 仕様 §8.6.5 / §8.6.6 / §13"
---

# PQC 対応 — 鍵の継続と ML-DSA への移行

Endpoint の鍵を **ECDSA P-256（ES256）から ML-DSA へ移す**には、鍵を**差し替えられる**
ことが要る。差し替えると「Endpoint ID は鍵から導出される」が成り立たなくなり、
今のピン留め（`isekai_p2p_core::attestation`）の根拠が消える。そこで仕様は、ピンを
Identity の登録簿ではなく、**Endpoint 自身が署名した回転の言明の連なり（鍵の履歴）**
に従わせることにした（Proxy 仕様 §8.6.6）。

この文書は、その **ISEKAI-link 側の実装**を、PR の大きさのフェーズ（P0〜P8）に
分けて計画する。

## 0. 根拠と読み方

| 呼び方 | 文書 | 版 |
| --- | --- | --- |
| **#470** | ISEKAI-link issue #470「Key continuity」 | 本文と Addendum |
| **Identity 仕様** | ISEKAI-identity `docs/p2p_connect_spec.md` | `origin/main` `94ccb2a`（添付の `p2p_connect_spec_9.md` と同一）|
| **Proxy 仕様** | ISEKAI-link-server `docs/p2p_connect_spec.md` | `origin/main` `7136bc6`（#354）|
| **identity#105** | ISEKAI-identity issue #105（Identity 側の鍵の継続） | OPEN。仕様の差分は作業ブランチ `feat/key-log` にあり、**未マージ** |

> **節番号の読み方。** 両仕様とも §8.x の番号を使い、内容は別である（Identity 仕様
> §8.6 は Public Listener、Proxy 仕様 §8.6 は Endpoint 証明書）。**この文書では必ず
> 「Identity 仕様 §…」「Proxy 仕様 §…」と書き、この文書自身の節は「本書 §…」と書く。**
> 番号だけのものは無い。

### 0.1 範囲

| 含む | 含まない |
| --- | --- |
| 鍵の履歴（回転の言明）の作成・保存・公開・検証・適用 | witness（第三者の受領記録）— Proxy 仕様 §8.6.6 が範囲外とした |
| 次の鍵のパスワード封印（方法 1）と、owner 端末での保管（方法 2）| 履歴の無い Endpoint を期限で止めること — 今は行わない（決定済み）|
| initiator の頭・固定の粘着・分岐の検出・複数運び手の併合 | **TLS の鍵交換の PQC 化**（X25519MLKEM768 など）— どちらの仕様にも無い。今の `tls_group` の表示（#448）はそのまま使える |
| QR による起点の強化 | Identity・Proxy のサーバ側実装 |
| Endpoint 鍵の ML-DSA 化（生成・署名・PoP・差し替え）| |

## 1. 何が変わるのか（要約）

| | 今 | この計画の後 |
| --- | --- | --- |
| Endpoint ID | 現在の鍵から毎回導出する | **初回の鍵から一度だけ導出し、保存する**（Identity 仕様 §4.2）|
| 鍵の型 | P-256 固定 | ES256 / ML-DSA-65 / ML-DSA-87 |
| ピンの鍵 | 言明の `jwk` から導出した ID が相手の ID と一致すること | **鍵の履歴の頭**（`jkt` で比べる）。頭が seq 0 なら今と同じ導出 |
| 言明が無いとき | 名前の検証だけで続ける | **一度固定した相手なら中止する**（粘着）|
| 相手の ID の出所 | camera 系はペアリング時の記録、portal 系は Proxy の `peer_endpoint` | **ペアリング時に保存した ID**（QR なら Proxy も信頼しない）|
| target の義務 | 証明書の発行時に言明を付ける | 加えて **seq 1 の発行（義務）**、次の鍵の封印、回転、履歴の公開 |

## 2. 現状のコード（調べた事実）

行番号は `7b41ddd`（#469）のもの。

- **鍵は P-256 固定。** `EndpointKey` は `p256::ecdsa::SigningKey` を 1 つ持つだけ
  （`rust/isekai-p2p-core/src/endpoint.rs:33`）で、保存は PKCS#8 PEM。署名
  （`sign_b64url`, `:112`）も検証（`verify_b64url`, `:135`）も P-256 だけを扱う。
- **ID は現在の鍵から導出している。** `EndpointKey::endpoint_id()`（`endpoint.rs:101`）を
  呼ぶ行は **54 行 / 19 ファイル**（`tests/` を除き、ファイル内の `#[cfg(test)]` は含む）。
  そのうち **差し替えで確実に壊れるのは比較の 2 か所**で、登録済み ID と鍵から導いた ID を
  突き合わせている（`rust/isekai-p2p/src/config.rs:409` と `:519`）。
- **thumbprint は EC のメンバしか組まない。** `jwk_thumbprint`（`endpoint.rs:178`）は
  `crv` / `kty` / `x` / `y` を `unwrap_or_default()` で読むので、AKP の JWK を渡すと
  **空文字から組んだ thumbprint を黙って返す**。Proxy 側の `isekai-util` にも同じ欠けがある
  （Proxy 仕様 §13「§5.2 ML-DSA の PoP 署名検証」）。
- **言明の検証は導出に依っている。** `attestation::verify` は `jwk` から ID を導出して
  `peer_endpoint` と比べる（`rust/isekai-p2p-core/src/attestation.rs:129`）。
- **固定するかどうかは、その接続の応答だけで決まる。** `AttestedPeer::from_connection` は
  言明が無ければ `NoStatement` を返して名前の検証だけで続ける
  （`rust/isekai-p2p/src/peer.rs:395`）。「一度固定した相手」の記録は無い。
- **相手の ID との突き合わせは camera 系にしか無い。** camera 系はペアリングした ID の
  集合を持ち、応答の `peer_endpoint` と照合する（`camera_core::paired::check`,
  `rust/camera-core/src/paired.rs:190`。呼ぶのは `camera-client` と `isekai-client-ffi:976`）。
  portal 系は応答の `peer_endpoint` でそのまま固定しており
  （`rust/portal-core/src/session.rs:780`）、同等の照合は見当たらない。
  `portal-client-ffi` は `expected_endpoint` を接続先の指定に使う（`:753`）。
- **Proxy・Identity のクライアントに履歴の口が無い。** `known_key_seq` / `video_key_log` /
  `POST /v1/peer/key-log` / Identity の差し替え API / `GET …/key-log` のどれも未実装。
- **非推奨の `GET /v1/peer/certificate` を呼ぶ関数が残っている**
  （`ProxyClient::get_certificate`, `rust/isekai-p2p-core/src/proxy.rs:2910`）。呼び出し元は
  同じファイルの試験だけ。言明の義務を負う Endpoint には Proxy が `400` を返すようになった。
- **言明は発行のたびに付けている**（`rust/isekai-p2p/src/endpoint_cert.rs:297`）。署名する鍵を
  「現在の鍵」から「頭の鍵」へ読み替えれば、更新時の義務（#470 Target 5）はほぼ満たす。
- **ペアリングの QR は `isekai://pair?code=<code>`**（`proxy.rs:1470`）。読み取り側の
  `pairing_code_in_uri` は `&` と `#` で切るので、`&ep=…` を足しても**今のスキャナは
  コードだけを読んで動く**。表示は `camera-server`（`main.rs:1278`）と
  `portal-server`（`main.rs:1598`）。
- **秘密の書き込みは揃っている。** `isekai_p2p::secret::write_secret`
  （`rust/isekai-p2p/src/secret.rs:29`）は 0600 で作ってから書き、原子的に置き換える。
  Proxy 仕様の `secure_fs` に当たる。**Windows では ACL を絞らない**（同ファイルの冒頭の注記）。
- **依存。**
  - `aws-lc-rs 1.19.0` は main workspace の lockfile にある（`rustls` 経由）。
    `signature::ML_DSA_65` / `ML_DSA_65_SIGNING` が**安定 API**で出ている（`unstable` 不要）。
  - `rust/portal-client-ffi/Cargo.lock`（Android）には **aws-lc-rs が無く ring だけ**。
  - `chacha20poly1305 0.10.1` は main の lockfile にだけある。`argon2` はどちらにも無い。
- **SDK の公開面に `EndpointKey` が出ている**（`rust/isekai-sdk/src/lib.rs:98`）。鍵の型が
  変われば `isekai-sdk` の面が変わる。

## 3. 決めること（着手前・着手中）

| # | 何を | 状況 | 提案 | 決める者 |
| --- | --- | --- | --- | --- |
| **D1** | Identity 仕様 §4.5 段階 2「SDK が起動時に ES256 の鍵を**自動で**差し替える」 | **Proxy 仕様 §8.6.6「無人での自動回転は、この方式では提供しない」と両立しない。** ES256 → ML-DSA も回転なので言明が要り、言明は次の鍵の保管（パスワード）を要する。seq 1 で直接 ML-DSA へ替えても、鍵を替えない seq 1 の後の seq 2 で替えても同じ | 段階 2 を「対話的な端末では起動時に差し替えを**促す**、無人の端末では owner の操作を待つ（方法 2）」と読み替え、Identity 仕様を改める | 仕様（Identity）|
| **D2** | Identity の差し替え API が言明をどう受け取るか | **決定・実装済み**（ISEKAI-identity #106 `2387420`、`v0.11.0-PRE`。2026-12-12 確認）。§8.12.1 の Challenge（`new_public_key` が現在の鍵なら鍵を替えない差し替えとして §4.4.5・§4.4.6・頻度の検査を飛ばす）→ §8.12.2 の差し替え（旧鍵の PoP、§4.4.3 の宣言に旧鍵・新鍵の署名、`rotation_statement` をバイト列のまま保存）。応答の `key_log: {seq, stored}`（`stored: false` は再送の成功）、`400 key-log-required` / `400 key-log-invalid` / `409 key-log-conflict`。鍵を替えない差し替えでは `previous_key` が載らない。公開の `GET /v1/endpoints/{id}/key-log`（無認証・全件・`no-store`）。上限は 32 件 × 32 KiB。seq 2 以降の `prev_*` は `null` でも拒否 | P4 で Identity への運搬を書く。テストベッドへの配備は P4 の確認のときに揃える | Identity |
| **D3** | 次の鍵の封印ファイルの形式 | 仕様が決めているのは Argon2id・AEAD・関連データ・0600 まで。**AEAD の算法、nonce、salt、パラメータの符号化、平文の表現、外枠は未定**。仕様は「別のビルドが開くので、解釈が分かれてはならない」と言う | 本書 §5.4 の案で決め、Proxy 仕様 §8.6.6「次の鍵の保管」へ書き戻す | ISEKAI-link（仕様へ還元）|
| **D4** | ML-DSA の実装 | aws-lc-rs は desktop の木に既にあり、仕様の前提（pure、`ctx` 空）とも合う。**Android の木には無い**（ring のみ）。iOS の `isekai-client-ffi` は main workspace の一員だが、iOS のビルドで aws-lc が実際に組まれているかは未確認 | P6 の最初に Android（arm64）と iOS で aws-lc-sys が組めるかを試す。通れば aws-lc-rs、通らなければ RustCrypto の `ml-dsa`（pure Rust）。**aws-lc-rs が seed（RFC 9964 の `priv`、32 B）からの鍵生成と seed の書き出しを公開しているかも確認する** — 封印の平文を seed にするかがこれで決まる | ISEKAI-link |
| **D5** | 相手 Endpoint からの直接の履歴受け取り（Proxy 仕様 §8.6.6「運ぶ者は信頼しない」の 3 つ目）| 運び方が未定（#470 も「not specified yet」）| P7 で別文書として設計する | ISEKAI-link |
| **D6** | 相手ごとの状態をどこに置くか | camera 系は `camera_core::paired`、portal 系は各アプリの設定の `expected_endpoint`（Android は `pairedFile`）| `isekai-p2p` に共通の `PeerStore` を置き、両方をそこへ移す（本書 P2）| ISEKAI-link |
| **D7** | 分岐（再ペアリングが要る）を `Outcome` のどこに写すか | 既存の腕は「呼び出し側に何ができるか」で切ってある | 新しい腕を足すか `Rejected` に寄せるかを P2 で決める。SDK の面に響く | ISEKAI-link |
| **D8** | 方法 2 で「owner の端末」をどれにするか | 無人の Endpoint（`portal-server` のサービス運用、Enrollment Key で登録したもの）に要る | まず desktop の `portal-client` から。モバイルは P8 | ISEKAI-link |

**決定（2026-12-11）:**

- **D1: 無人の端末では自動で差し替えない。** ES256 → ML-DSA を含むすべての回転は、無人の
  端末では owner の操作を待つ（方法 2、D8）。Proxy 仕様 §8.6.6 に合わせる側で、Identity 仕様
  §4.5 段階 2 の「起動時に自動で差し替える」は改める必要がある（ISEKAI-identity#107 で依頼済み）。
  対話的な端末の扱い（起動時に差し替えを促す）は上の提案のまま。
- **D3: 本書 §5.4 の案を採用する。** XChaCha20-Poly1305、Argon2id（v19、約 1 秒に較正）、
  型の付いた平文（`alg` を含む）、外枠に次の鍵の公開情報を置かない。Proxy 仕様 §8.6.6
  「次の鍵の保管」へ書き戻す。
- **D4: ML-DSA は aws-lc-rs で、できれば全プラットフォームを統一する。** P6 の最初に
  Android（arm64）と iOS で aws-lc-sys が組めるかを試し、組めないプラットフォームがあった
  ときだけ RustCrypto の `ml-dsa` を検討する。
  **P4c-1 で一部を確認した（2026-12-12）**: aws-lc-rs 1.19 は ML-DSA を `unstable` 機能なしで
  公開し、`PqdsaKeyPair::from_seed`（32 B の seed から決定的に生成）がある。封印の平文は
  seed にした。`portal-client-ffi` の木に aws-lc-rs / aws-lc-sys が入り、手元で
  `cargo ndk -t arm64-v8a -P 29 build --locked --release` が通った。機能は rustls と同じ
  `aws-lc-sys`・`prebuilt-nasm`（desktop の木では何も増えない）。iOS は CI で確かめる。

**決定（2026-12-12）:**

- **D6: 案 A。** `isekai-p2p` に共通の `PeerStore` を置く。既定の置き場所は `config_dir()`。
- **D7: 案 A。** 接続のエラーに型付きの理由（`PinRefused`）を足し、`Outcome` は変えない。
  `Outcome` は制御プレーンの応答の読み方で、手元の検証の結果はそこを通らない。
- P2b はデスクトップ（P2b-1）とモバイル（P2b-2）に分ける。

**サーバ側の待ち（決めることではなく、順序の制約）:**

- **ML-DSA を含む言明は Proxy が `400 key-log-invalid` で拒否する**（Proxy 仕様 §8.6.6、
  Proxy 仕様 §13）。Proxy の ML-DSA の PoP 検証と AKP の thumbprint は未実装。`POST /v1/peer/key-log`
  の本文の上限も当面 64 KiB（ML-DSA の検証とともに 256 KiB）。
  → **link-server 0.11.0-pre2（ISEKAI-link-server #358）で解消**: ML-DSA-65 / ML-DSA-87 の
  言明・attestation・PoP を検証し、key-log の本文の上限は **384 KiB**（32 件の履歴を
  一括で再送しても収まる。他の経路は 64 KiB のまま）。ML-DSA-44 は拒否。テストベッドの
  `897e548` で確認。
- **Identity の `cnf.jkt` と鍵の引き当て（Identity 仕様 §8.12.4）**: Identity 側は引き当てを
  実装済み（Identity 仕様 §4.5 段階 0 の行が「Identity 側は済」と書く。`94ccb2a`, #104）だが、
  Proxy 仕様 §13 はまだ「Identity 側の引き当て API はまだ無い」と書いている。`cnf.jkt` を
  実際に載せるのはまだ（Identity 仕様 §4.5 段階 0 の残り）。
- **出す順序は Proxy・Identity が先、ISEKAI-link が後**（Proxy 仕様 §8.6.6）。Proxy 側は
  **実装済み**（Proxy 仕様 §13）だが、**本番の Proxy は `video_key_log` をまだ返さない**
  （2026-12-12 確認）。P2 の initiator は欠けた欄を空の履歴として扱うので、先に出しても今と
  同じ導出のピンになる。**実際の Proxy との相互運用は、テストベッドで P4 と合わせて確かめる**
  （target が seq 1 を `POST /v1/peer/key-log` で出せるようになってから。それまでは運ぶ
  履歴が無く、確かめるものが無い）。

→ **EC だけの履歴（鍵を替えない seq 1 と、その検証・適用）は今すぐ作って試せる。
ML-DSA への回転は P6 で、サーバの待ちが解けてから。**

## 4. フェーズ

```text
P0 下準備 ──> P1 鍵と ID の分離 ──┬─> P2 initiator: 履歴・頭・粘着 ──> P5 Identity からの定期取得
                                  ├─> P3 QR の起点強化
                                  └─> P4 target: seq 1・封印・回転 ──> P6 ML-DSA
                                         P7 相手からの直接受け取り（P2 の後、設計から）
                                         P8 アプリの UI（P3 / P4 / P6 と並行）
```

各フェーズは単独でマージでき、**前のフェーズだけで出荷しても壊れない**ように切る。

### P0 下準備（サーバ待ちなし）

- `ProxyClient::get_certificate`（非推奨の `GET /v1/peer/certificate`）と、その試験を消す。
- **完全な Endpoint ID の検査。** トークンの `endpoint_id` クレームが `ep:` + 64 桁の 16 進で
  なければ、言明も履歴も公開しない（Proxy は `400 attestation-invalid` /
  `400 key-log-invalid` を返す。#470 Addendum 1）。その理由をログと状態に出す。
  Identity 仕様の例（`ep:f4d9c3`）は切り詰め表記なので、**実際に発行されているトークンの
  形を一度確かめる**。
  → **確認済み（Identity のソース, `94ccb2a`）**: クレートは登録済みの ID をそのまま載せる
  （`tokens.rs` の `endpoint.endpoint_id`）。登録は正規形（`ep:` + 小文字 64 桁）だけを
  受け付けるので、切り詰めた ID のトークンはこの規則より前に登録された行にだけ出る。
  このクライアントは常に正規形で登録している。実装: `endpoint::is_full_endpoint_id`、
  `identity::endpoint_id_claim`、`endpoint_cert::attestation_withheld`（切り詰めた ID なら
  言明を付けずに発行し、理由を返す）。
- **試験ベクトルを Proxy と共有する。** 回転の言明の 6 行、`next_digest`、封印の関連データ、
  AKP の thumbprint について、同じ入力から同じバイト列が出ることを両リポジトリの試験で
  固定する（どちらかが作って、もう一方へ持ち込む）。
  → **こちらで作成**: `rust/isekai-p2p-core/tests/vectors/key_continuity_v1.json`（Python の
  独立実装で計算）と `isekai_p2p_core::key_log`。Proxy の `key_log.rs`（`7136bc6`）には固定の
  バイト列の試験が無く、AKP の thumbprint も未実装なので、このファイルを持ち込んでもらう。
- D1〜D4・D6〜D8 を決める。→ **D1・D3・D4 は決定**（本書 §3）。残りは D2（identity#105 待ち）と D6〜D8。

### P1 鍵と ID の分離（挙動は変えない）

- `EndpointKey` に `alg` を持たせる（この段では `ES256` だけ）。`jkt()` を足す。
- `jwk_thumbprint` を `kty` で分岐させ、**知らない `kty` やメンバの欠けはエラーにする**
  （空文字で組まない）。
- **保存した Endpoint ID を持つ型**（仮称 `EndpointIdentity`: 保存した ID + 現在の鍵）を
  導入し、ID はファイルに保存する。無ければ初回起動で鍵から一度だけ導出して書く
  （= seq 0）。読みは後方互換、書きは一方向。
- `.endpoint_id()` の 54 行を 1 行ずつ仕分ける。**保存した ID を読むべき所**（名乗り・PoP・
  比較）は置き換え、**鍵から導出すべき所**（初回登録、seq 0 の検証）と試験は残す。
  `config.rs:409` / `:519` の比較は保存した ID と行う。
- **FFI とモバイル**: Android / iOS では鍵はホストアプリの保管庫にあり、PEM の文字列で FFI を
  渡る。`endpoint_id_of(pem)`（`portal-client-ffi/src/lib.rs:126`、
  `isekai-client-ffi/src/lib.rs:852`）は鍵から ID を導出しており、Kotlin / Swift はこれで
  自分を名乗っている（例: `android/camera/…/ViewerModel.kt:189`、
  `ios/IsekaiCameraClient/App/ViewerModel.swift:247` / `:501`）。**FFI は保存した ID を
  ホストアプリから受け取る**形にし、`endpoint_id_of` は「初回に保存する値を作る（seq 0）」
  専用と明記する。ID の保存先はホストアプリの保管庫（鍵と同じ場所）。
- 公開面が変わるので **`isekai-sdk` は 0.2.0** にする（`docs/p2p_sdk_design.md` §4.3 の
  独自の版の線）。
- 完了条件: 既存の鍵ファイルだけを持つ端末が、更新後に**同じ ID で**登録・接続できる。

→ **実装（desktop と Rust の層）**:

- `endpoint::EndpointKey` に `alg()`（`KeyAlg::Es256`）と `jkt()`。`endpoint_id()` は
  **`derive_endpoint_id()` に改名**し、「最初の鍵（seq 0）の ID を導出する」専用と明記した。
  名前を変えたのは、54 行の呼び出しを 1 行ずつ仕分けさせるため（旧名のままでは黙って通る）。
- `jwk_thumbprint` / `endpoint_id_from_jwk` は `Result<_, ThumbprintError>` を返す。`EC`
  （`crv` `kty` `x` `y`）と `AKP`（`alg` `kty` `pub`）を組み、知らない `kty` とメンバの欠けは
  エラー。共有ベクトルの AKP の thumbprint も、試験の手書きからクレートの関数に替えた。
  `attestation::verify` は読めない鍵を `AttestationError::UnreadableKey` で拒否する。
- **`endpoint::EndpointIdentity`**（保存した ID + 現在の鍵）。`first(key)` が seq 0 の導出を
  行う唯一の場所、`new(id, key)` は完全な ID だけを受け付ける。**Endpoint を名乗って署名する
  API はすべてこれを受け取る**: `pop::sign_request`、`attestation::attest`、`IdentityClient` の
  各メソッド、`ProxyClient::new`、`bind` の各関数。`P2pConfig::key` は
  **`P2pConfig::endpoint`** になった。
- 保存: `isekai_p2p::load_or_generate_endpoint(path)` が鍵の隣の `<path>.id` に ID を置く
  （`endpoint_id_path`）。ID の無い既存の鍵は導出して書く（= 完了条件。試験
  `a_key_without_a_stored_id_keeps_its_name`）。鍵が無いときに残っている `.id` は古い鍵の
  ものなので、新しい鍵の ID で置き換える。何も書かない読み込みは `load_endpoint`
  （`isekai-agent` が使う。`keygen` は鍵と一緒に `.id` も書く）。`portal-client --agent` は
  今までどおり鍵を作るだけで何も書かない。`load_or_generate_key` は削除。
- **鍵と保存した ID が食い違えば、今は起動を拒否する**（2 つのファイルが別の Endpoint の
  もの）。差し替えはまだ無いので、食い違いは取り違えでしかない。**P4 はこの検査を、
  鍵の履歴が ID と鍵を結んでいるときに緩める**（`isekai_p2p::config::endpoint_of`）。
- 言明（`attest`）と PoP の `X-Endpoint-Id` は保存した ID を使う。seq 0 では導出と同じ
  なので、今の `verify` とも Proxy とも互換。

→ **FFI とモバイルは別の PR（P1b）に分けた。** iOS のビルドがこの環境で確かめられず、
Kotlin / Swift の呼び出しを替える変更を Rust の変更と一緒に出したくないため。いまの
FFI は PEM から `EndpointIdentity::first` を作り、`endpoint_id_of` は seq 0 の導出だと
明記しただけで、ホストアプリへの影響は無い。**P1b を P4 のモバイル対応（P8）より前に
入れること**: ID を保存していない端末では鍵を差し替えられない。

→ **版**: `isekai-sdk` の面が変わった（`load_or_generate_key` →
`load_or_generate_endpoint` / `load_endpoint` / `endpoint_id_path`、`EndpointIdentity`、
`P2pConfig::endpoint`）。次のリリースで `isekai-sdk` を 0.2.0、ワークスペースを 0.11.0 にする
（版上げは RELEASING.md のとおりリリースの PR で）。

### P2 initiator: 履歴の適用・頭へのピン・固定の粘着（EC）

Proxy 側は実装済み（Proxy 仕様 §13）。本番への配備を確かめれば、サーバ待ちなしで出せる。
相手がまだ seq 1 を出していなければ、履歴は空で頭は seq 0 — **今と同じ導出のピンになる**
ので、先に出して困ることは無い。

- **`isekai_p2p_core::key_log`（新設、I/O なしの純関数）**
  - 言明の型。6 行の正規化は**署名側と検証側で 1 つの関数**にする（`attestation.rs` の
    `canonical_string` と同じ流儀）。
  - `next_digest = b64url(SHA-256("isekai-endpoint-next-key-v1\n" || thumbprint))`。
  - 根（Endpoint ID の導出）からの検証。seq 1 は `prev_signature` と `new_signature`、
    seq ≥ 2 は直前の `next_digest` との一致と `new_signature` だけ。
  - **拒否するもの**: seq ≥ 2 の `prev_jwk` / `prev_signature`（#470 Addendum 2。Proxy・
    Identity と同じ規則）、自分の `new_jwk` へコミットした `next_digest`、名乗りの `new_jkt`
    （必ず再計算する）、上限 32 件を超える履歴。
  - 適用: 頭（`seq`・鍵・`next_digest`）と、受け入れた各言明の SHA-256（最大 32 件）を
    更新する。頭以下の `seq` に違う言明 → **分岐**。頭より短い履歴は異常ではない。
  - 併合: 複数の履歴が**どの `seq` でも食い違わない**ときだけ最長を採る。
    **「検証の通る最長」を無条件に採らない**。
- **Proxy クライアント**: `POST /v1/peer/connect` に `known_key_seq`、応答の
  `video_key_log` を読む（`PeerConnection`）。
- **検証の置き換え**: `attestation::verify` の「導出した ID = 相手の ID」を、
  「`jwk` の `jkt` = 頭の鍵の `jkt`（頭が seq 0 なら今の導出）」に替える。
  **頭より古い鍵の言明は受け入れない。**
- **署名文字列に入れる ID も替える。** 今は `attest` が鍵から導出した ID を
  （`attestation.rs:83`）、`verify` が `jwk` から導出した `signer` を（`:137`）
  `canonical_string` に入れている。回転後は両方とも Endpoint ID と食い違うので、**どちらも
  保存した Endpoint ID**（target は自分の保存した ID、initiator はペアリング時の ID）を入れる。
  seq 0 では保存した ID = 導出した ID なので、P1 で `attest` 側だけ先に変えても今の `verify`
  と互換。回転済みの鍵の場合を共有試験ベクトル（P0）に入れる。
  更新していない initiator は回転した相手を `WrongEndpoint` で拒否する — 回転は P2 を
  入れたクライアントが行き渡ってから、と利用者向けに書く。
- **相手の ID はペアリング時に保存したもの**を使い、応答の `peer_endpoint` と食い違えば
  中止する。portal 系にもこの照合を入れる（本書 §2 の欠け）。
- **相手を名指さない接続。** portal 系は `expected_endpoint` が空なら `peer: None` で接続する
  （`portal-client-ffi/src/lib.rs:753`、`portal-client/src/main.rs:833`）。このとき応答の
  `peer_endpoint` を知らない相手として受け入れると、悪意の Proxy が別の Endpoint を返すだけで
  粘着を素通りできる。**`PeerStore` に粘着した相手がいれば名指しを必須にする**（1 件ならそれを
  名指す。複数なら利用者に選ばせる）。名指しなしの接続は、粘着した相手が 1 件も無いときだけ。
- **`PeerStore`（D6）**: 相手ごとに、ペアリング時の ID、頭、ダイジェスト、`sticky`。
  頭が進んだら**その場で永続化**する（握手を待たない）。`write_secret` で原子的に。
- **粘着**: 初めて固定に成功したら `sticky = true`。`sticky` の相手で言明が無い／通らない
  ときは中止する。**これは `require_something_to_check`（`peer.rs:450`）に入れず、別の関門に
  する。** あちらは `verify || pinned` なら通し（ホスト名の証明書が通るだけで足りる）、
  `ISEKAI_INSECURE_SKIP_VERIFY` でも通る。粘着の関門はどちらでも外れてはならない。
  旗の名を `sticky` にするのも、あちらの `pinned`（「この接続に言明が付いている」）と
  混ざらないため。
  **既存の利用者の相手は `sticky = false` から始める**（遡って固定済みにしない）。
- **分岐の表示**: 「相手の鍵が食い違っている。再ペアリングが必要」。`Outcome` への写し方は D7。
- 試験: モックの Proxy（`rust/isekai-p2p-core/tests/identity_flow.rs` と同じ axum の形）で、履歴なし・seq 1・
  seq 2・分岐（同じ seq に違う言明）・短い履歴・古い鍵の言明・剥がされた言明（粘着）・
  32 件超。

→ **P2 は 2 つの PR に分けた。**

- **P2a（実装済み）— 状態を持たない検証と適用。**
  - `isekai_p2p_core::key_log`:
    - `Statement`（Proxy と同じ形）。`Statement::sign` は P4 の署名側でもそのまま使う。
    - `Statement::digest`: **署名が覆うものだけ**（`seq`、seq 1 の `prev_jkt`、`new_jkt`、
      `next_digest`）の SHA-256。言明の JSON 全体を対象にすると、運び手が JWK にメンバを
      足すか ECDSA の署名をもう一方の有効な形に替えるだけで、検証の通るまま値が変わり、
      偽の分岐（= 再ペアリングの要求）を作れてしまう。
    - `KeyHistory`（ペアリング時の ID・頭・受け入れた言明のダイジェスト）と、その
      `apply`。上の拒否規則をすべて入れた（seq 2 以降の `prev_*`、自分の鍵への
      コミット、`d` を含む JWK、32 件超、頭の後ろの欠け、seq 0）。分岐は
      `KeyLogError::Fork`。頭より短い履歴は何も変えない。検証できない鍵型（ML-DSA）は
      署名の失敗ではなく、その理由で拒否する。
    - `merge`: どの `seq` でも食い違わないときだけ、**`seq` ごとの和集合**を採る（件数の
      多い写しを採ると、同じ言明を繰り返した写しが後の段を隠せる）。
  - `attestation::verify` は `&KeyHistory` を取る。頭が seq 0 なら今までどおり導出と
    比べ、それ以後は頭の鍵の `jkt` と比べる（古い鍵は `NotTheHeadKey`）。署名文字列には
    `KeyHistory` の Endpoint ID を入れる（P1 で `attest` 側も保存した ID に替えてあるので、
    seq 0 では今までと同じバイト列）。
  - `PeerConnection::video_key_log` は受け取ったままの JSON で持ち、`key_log()` で読む。
    `null` は空、読めない形はピンだけを失敗させる（接続応答全体を壊さない）。
    `AttestedPeer` は応答の履歴を根から適用し、**通らなければどの証明書も受け入れない**
    （呼び出し側は変えずに fail closed）。
  - **履歴の根の ID は、まだ Proxy が名指す `peer_endpoint`**（今までと同じ）。ペアリング時の
    ID との照合は P2b で入れる。
  - 状態を持たないので、`known_key_seq` は送らず（= 全部を受け取る）、毎回 seq 0 から
    たどる。これで回転した相手には今すぐ繋がり、守りは今より弱くならない。履歴を
    剥がされれば頭は seq 0 に戻り、導出のピン（今と同じ）になる。古い Proxy は
    `video_key_log` を返さないので、空として扱われる。
  - 言明の無い接続では履歴を見ない（固定するものが無い）。言明が無くても履歴を検証して
    頭を進めるのは、保存先ができる P2b から。
- **P2b — 状態と粘着。** さらに 2 つに分けた（2026-12-12 決定: D6・D7 とも案 A）。
  - **P2b-1（実装済み）— Rust とデスクトップ。**
    - **D6 = A**: `isekai_p2p::peer_store::PeerStore`。アプリごとに 1 つの JSON（`camera-peers.json`・`portal-peers.json`。名指しなしの
      接続を粘着した相手で絞るので、viewer のカメラを portal の候補にしない）に、
      相手ごとの `paired`・`sticky`・頭・ダイジェスト。`write_secret` で原子的に書き、
      頭は進んだときだけ（戻さない）。**読めないファイルは空ではなくエラー**（空は「何も
      粘着していない」状態なので、壊れたファイルを空と読むと守りが黙って外れる）。
      **ペアリングし直すと、その相手の記録（頭・ダイジェスト・`sticky`）を始めからにする**
      ので、分岐から抜ける道になる。壊れたファイルはペアリングの時だけ `.damaged` へ退けて
      作り直す。
      保存した頭からの再開は `KeyHistory::resume`（部品が噛み合わなければエラー）。
      置き場所は `config_dir()`（camera の旧 `paired-endpoints.json` と同じ）。旧ファイルは
      読み続け、書かない。
    - **D7 = A**: `isekai_p2p::peer::PinRefused`（`WrongPeer`・`NameThePeer`・`Fork`・
      `Stripped`・`BadHistory`・`Store`・`Certificate`）。`Outcome` は変えない。接続の
      `anyhow::Error` の中にあり、`PinRefused::find` で取り出す。再ペアリングで直るのは
      `Fork` だけ。
    - `check_peer(connection, store, expected)`: 名指した相手との照合、保存した履歴への
      適用（**言明が無くても**。ただし拒否するのは言明があるか `sticky` の相手のときだけ。
      どちらでもなければ名前での検証しかしないので、読めない履歴（未知の鍵型など）で
      止めず、ログに出して頭は動かさない）、進んだ頭の即時保存、頭へのピン、`sticky` の相手で言明が
      無ければ `Stripped`。`require_something_to_check` とは別の関門で、
      `ISEKAI_INSECURE_SKIP_VERIFY` でも外れない。`sticky` は**握手でピンが通ってから**
      立てる（偽の言明だけで相手を粘着させない）。
    - `name_the_peer`: 名指しなしで、**ペアリング済みかつ**粘着した相手が 1 件ならそれを
      名指し、複数なら `NameThePeer`（capability で固定しただけの相手を Grant の接続で
      名指すと、無い Grant を探しに行く）。portal の Grant の接続だけに使う（手渡しの
      capability は対象外）。名指しが無くても、**選んだリスナーの持ち主**と応答を照合する。
    - 組み込み: camera-client、portal-core（`connect` に `peers` 引数、`peer_store()`）、
      portal-client（`--pair` でペアリングを記録）。camera の `paired` は `PeerStore` へ。
      SDK は `check_peer`・`name_the_peer`・`PinRefused`・`PeerStore`・`PeerRecord` と
      `KeyHistory` などを再輸出。
    - **portal 系にも、ペアリング時の ID との照合が入った**（名指した相手と応答の
      `peer_endpoint` が違えば中止）。portal の FFI も `expected_endpoint` で照合する。
    - **FFI は状態を持たない**（`None`）: 置き場所をホストアプリから受け取るにはレコードの
      フィールドが要り、Kotlin・Swift に及ぶ。P2b-2 で。
    - **`known_key_seq` はまだ送らない。** 帯域の最適化で、正しさは依存しない（保存した頭に
      全履歴を当てても、持っている段はダイジェストで照合される）。送るには、接続のすべての
      経路に相手の ID を通す必要がある。**本番の Proxy は `video_key_log` をまだ返さない**
      ので、本番では空の履歴になる（今と同じ）。テストベッドでの確認は P4 で。
  - **P2b-2（次）— モバイル。** FFI に保存先を渡し、分岐などの表示を出す（P8 と合流）。

### P3 QR による起点の強化

- URI を `isekai://pair?code=<code>&ep=<ep:64hex>` にする。**ID は全体を載せる**（短い指紋は
  Proxy が前もって探せるので足りない。Proxy 仕様 §8.6.6「起点の強化」）。
- 解析は `(code, Option<endpoint_id>)` を返す。`ep` は完全形だけを受け付ける。
- 読み取った側は `POST /v1/peer/pair` の `owner_endpoint` と照合し、**食い違えば中止**。
  保存するのは**読み取った値**。
- 手入力のコードだけのペアリングは今までどおり（Proxy を一度だけ信頼する）。
- 表示側: `camera-server` と `portal-server`。読み取り側: 各クライアント（モバイルは P8）。

→ **P3（実装済み）— desktop と Rust。**

- `pairing_uri(code, endpoint_id)` は `isekai://pair?code=<code>&ep=<完全な ID>`。ID が完全形で
  なければ `ep` を載せない（読み取り側が拒否する QR になるため）。
- `PairingInput::parse` が `(code, Option<endpoint_id>)` を返す。`ep` は完全形だけ（小文字の
  16 進 64 桁）。**欠けた ID・空・2 つ以上は拒否する**（落として先へ進むと、改竄された QR が
  Proxy を信頼するペアリングになる）。他のパラメータは無視し、`ep` は順序を問わない。
- `PairingInput::check` と `PairedWithAnother`。照合は `PeerDirectory::pair` が行う（入力を
  そのまま受け取る形に変えた。先にコードだけ取り出すと ID が落ちる）。
  `Sdk::redeem` も同じ照合をし、`SdkError::PairedWithAnother`（`Outcome::Refused`）。
  欠けた ID は `SdkError::NotRedeemable`。
- **食い違ったとき、作られた Grant は initiator からは取り下げられない**（Proxy 仕様 §8.8.3:
  失効は owner だけ）。記録も接続もしない。残る Grant は、この端末からその Endpoint へ
  届く権利だけ。
- 表示側: `camera-server` の QR、`portal-server --pair` の ID と URI。案内するのは
  `portal-client --pair <コード> --peer <ID>`（URI の `&` は cmd.exe や引用符なしの貼り付けで
  コマンドを切り、照合なしのペアリングが黙って成功するため。URI は QR 用）。
  `--pair` と `--peer` を併せると、`--peer` が「このコードの持ち主でなければならない ID」に
  なる。完全形でない ID は送る前に拒否する。
- 読み取り側: `camera-client`、`portal-client`、`isekai-client-ffi` の `pair_with_code`
  （食い違いは `ClientError::WrongPeer`）、`portal-client-ffi`（`Sdk::redeem` 経由）。
- **モバイルの QR 読み取りはまだ ID を渡さない**: アプリの `pairingCodeInScan` がコードだけを
  返す。FFI に URI をそのまま渡すのは P8。

### P4 target: seq 1・次の鍵の封印・回転の状態機械（EC）

- **封印**（本書 §5.4 の形式）: Argon2id のパラメータを端末で約 1 秒に較正して記録する。
  AEAD の関連データは `isekai-endpoint-next-key-seal-v1` `\n` `<完全な ID>` `\n`
  `<seq（10 進、先頭 0 なし）>` をバイト単位で固定する。`write_secret`（0600）で書く。
  **端末の外への書き出しと読み込み**を用意する（SHOULD）。
- **回転の状態機械（永続）**:
  1. 次の鍵を生成して封印し、保存する
  2. **署名済みの言明を保存する**（生の JSON のバイト列で。本書 §5.5）
  3. それから公開する — Proxy の `POST /v1/peer/key-log`（`statements` と、新しい頭の鍵で
     署名した `attestation` を一緒に）、次に Identity（D2）
  4. **再送は保存したバイト列そのまま。** 署名し直さない（同じ seq に 2 つの言明 = 分岐）
  5. すべての運び手が受け付けるまで、状態・言明・新しい現在の鍵・次の鍵のファイルを保つ
- **運び手の応答の読み方**: Proxy の `200 {"appended": 0}` は再送の成功。
  `409 key-log-conflict` は分岐 — 自動で直そうとせず、人に知らせて止める。`404` など
  （運び手がまだ受け付けない）は保持して後で再送する。
- **鍵を替えない seq 1** は `attestation` を省略すれば Proxy がいまの言明を引き継ぐ。
- **seq 1 を出す時期**（Proxy 仕様 §8.6.6）: 対話的な端末は更新後の最初の起動。無人の端末は
  owner が最初に操作するとき（方法 2 は P8 / D8）。人がいる新規登録は登録と同時。
  **未発行の間は、未発行であることを状態として出し続ける**（警告。動作は止めない）。
- `next_digest` は次の **ML-DSA-65** 鍵へコミットする（P4c-1 から。当初は「P6 より前は EC の
  次の鍵へ」としていたが、それは行き止まりになる — 下の「P4c」）。
- **利用者に伝えること**（#470）: パスワードを失えば再ペアリング。乗っ取られている端末での
  回転は守れない（入力したパスワードが盗まれる）ので、端末を作り直してから書き出した
  ファイルで回転する。
- **`write_secret` に親ディレクトリの fsync を足す。** 今は一時ファイルを `sync_all` して
  `rename` するだけで（`isekai-p2p/src/secret.rs:29`）、`rename` 自体は電源断で消えうる。
  状態機械の順序の保証も、P6 の「耐久化してから呼ぶ」も、これが前提（Unix。Windows は
  `MoveFileEx` の `MOVEFILE_WRITE_THROUGH` を検討）。
- 前提: P0 の完全 ID の検査、P1。

**分け方（2026-12-12 決定）**: P4a ライブラリ、P4b デスクトップの target アプリ
（portal-server・camera-server）への組み込み、P4c 鍵を替える回転（seq 2 以降）。
P4 で seq 1 を出すのは target だけで、initiator の鍵の seq 1 は P6（ML-DSA への回転）で要る。
seq 1 は**明示の操作**（`--key-log init` と GUI のボタン）で出し、未発行の間は起動のたびに
警告する — 起動時にパスワードを求めると、サービスとして動く portal-server が止まるため。
CLI のパスワードは TTY からだけ読む（`rpassword`）。環境変数・ファイルからは受け取らない。
方法 2（owner の端末、D8）は P8。

### P4c 鍵を替える回転（2026-12-12 改訂）

**EC → EC の回転は作らない。** Identity 仕様 §4.4.6 は差し替え先に `ES256` を選ばせない
（`ES256` → `ES256` も不可。`ensure_rotatable` が `400 key-algorithm-not-allowed`）。例外は
鍵を替えない seq 1 だけである。言明の `next_digest` は後から変えられないので、**EC の次の鍵へ
コミットした履歴は Identity で鍵を替えられない** — その Endpoint の鍵を替えるには、新しい ID で
ペアリングし直すしかない。P4b までの seq 1 はそうなっていた（0.11.0 は未リリースで、
本番の Proxy も `video_key_log` を返さないので、影響はテストベッドと main を使った端末だけ）。

そこで（2026-12-12 決定、案 B ＋ C）:

- **P4c-1（0.11.0 のリリース前に必須）**: seq 1 の `next_digest` を ML-DSA-65 の次の鍵へ。
  `isekai-p2p-core::ml_dsa`（aws-lc-rs、seed から生成、AKP JWK）、`seal::NextKey`
  （`MlDsa65` / `Es256`。平文は `{"alg":"ML-DSA-65","seed":…}`、ES256 は読むだけ）。
  `check_next_key` は `CheckedNextKey` を返し、ES256 なら「この履歴は先へ進めない」と言う
  （portal-server の `--key-log check` は非 0 で終わる）。seq 1 は EC で署名し、ML-DSA は
  digest としてしか現れないので、ML-DSA を検証できない今の Proxy にも出せる（テストベッドで
  確かめる）。
- **P4c-2**: 鍵を替える回転の状態機械（本書 P6 の手順 1〜5、旧鍵の保持、`pop_accepted_until`、
  手順 5 の失敗状態、`key_history` での確認）を、鍵の型に依らない形で作りモックで試す。
  実際に回せるのは Proxy が ML-DSA を検証できるようになってから（P6 の前提）。
- **それまで鍵が漏れても回転では救えない**（A ＝ Identity の例外でも、Identity の変更待ちで
  同じ）。

P4c-2 は 2 つに分けた（2026-12-12 決定）。`<key>` ファイルの入れ替えと旧鍵の削除、
CLI・GUI の入口は P6 に回す（今の Proxy は ML-DSA を検証できず、入口を作っても必ず失敗する）。
無人の Endpoint が応答を取り逃したときは、`key_history` を読めない（§8.12.5 は Auth0 だけ）
ので「確認待ち」の状態で両方の鍵を保ち、owner の操作を待つ（P6b の後、#500 で、どちらの鍵で
トークンを更新できるかで確かめるように変えた）。

**P4c-2a で入れたもの**（`isekai-p2p-core`）:

- `endpoint::EndpointSigner`（`alg`・`public_jwk`・`jkt`・`sign_b64url`）。`EndpointKey`・
  `MlDsaKey`・`seal::NextKey` が実装する。`KeyAlg::MlDsa65`。`NextKey::alg` は `KeyAlg` を返す。
- `MlDsaKey::sign_b64url`（pure、`ctx` は空。署名のたびに seed から展開し、seed 以外に秘密を
  持たない）。`verify_b64url` は JWK の `kty` で振り分け、AKP の `ML-DSA-65` を検証する。
  **これで initiator の履歴の検証（`key_log::verifiable`）と attestation の検証が ML-DSA の頭を
  受け付ける** — 配った後で挙動が変わるのはここだけ。target が回り始める前に、受け取る側が
  検証できるようにしておく。
- `Statement::sign` の `new`、`IdentityClient::rotate` の `new` が `impl EndpointSigner` を取る
  （呼び出し側はそのまま）。起点（seq 1 の `origin`）と PoP は EC のまま。
- `attestation::attest_with`（任意の `EndpointSigner` と保存した ID で署名する。手順 5 が失敗した
  状態では、attestation は新しい鍵、PoP は旧鍵になる）。
- `EndpointDetail::key_history`（§8.12.5）と `current_key_thumbprint`。`RetiredKey` に `alg`・
  `retired_at`。

**P4c-2b で入れたもの**（`isekai-p2p::key_continuity::rotation`）:

- `<key>.rotation.json`（0600、`.gitignore` 済み）に、手順 1〜3 の結果を **1 つのファイルとして
  排他的に作って**残す: 開いた次の鍵（**平文**の seed。差し替えが通った後に失うと Endpoint を
  失うため）、次の次の鍵を同じパスワードで封印したもの、seq n+1 の言明のバイト列、状態。
  そこから履歴への追記と `<key>.next-key.json` の置き換えを行い、どちらも済んでいなければ次の
  呼び出しでやり直す（途中で落ちても直る）。
- `start_rotation(id, password, params)`（手順 1〜3。ネットワークに触れない）。拒むもの:
  未発行、Identity が履歴を恒久に拒んだ（ephemeral）、**Identity がまだ頭を受け取っていない**
  （`NotHeldYet`。Identity は seq n の上にしか seq n+1 を受けず、回転の言明が頭になると起動時の
  受け渡しは身を引くので、seq n が届く道が無くなる）、頭が EC の鍵にコミットしている、回転が
  既にある（1 度に 1 つ。完了したものも P6 で鍵を入れ替えるまで残る）、短いパスワード、
  違うパスワード。
- 回転ファイルを書くもの（`start_rotation` と `advance_rotation`）は、呼び出しの間ずっと
  `<key>.rotation.lock` の OS のファイルロック（`File::try_lock`。開いたファイルごとなので
  同じプロセス内の 2 つの呼び出しも排他になり、プロセスと一緒に外れる）を持つ。取れなければ
  `RotationBusy`。2 つが同時に `Published` を読むと両方が Identity に頼み、後の方が
  `Stuck` を先の方の `Rotated` に上書きしうるため。状態の書き込みは読んだときから変わって
  いないことも確かめる。ロックの下で、書き込みの途中で落ちたときの一時ファイル（平文の seed を
  含む）を消す。
- `advance_rotation(id, carriers, now)`（手順 4・5。呼ぶたびに続きから）。状態は
  `Signed` → `Published`（Proxy が配っている）→ `Rotated { discard_old_after }`、
  ほかに `Unconfirmed`（応答を取り逃し、`key_history` でまだ確かめられない）と
  `Stuck { why }`（手順 5 の恒久の拒否）。
  - Identity には Proxy が受け付けてから出す。1 回の呼び出しで Identity に差し替えを頼むのは
    1 度だけ。**頼む前に状態を `Unconfirmed` と書く** — 要求の途中や、Identity が切り替えてから
    記録するまでの間にプロセスが終わっても、次は頼み直さずに `key_history` で確かめる。
  - 応答の取り逃し（`RotateAnswer::Lost`）は、**送り直さず** `current_key`（§8.12.5）で確かめる。
    新しい鍵なら `Rotated`、古い鍵なら `Published` に戻して次の呼び出しで頼み直す。分からなければ
    `Unconfirmed` のまま両方の鍵を保つ。**答えを失ったその呼び出しで古い鍵と読めても、まだ
    `Published` に戻さない**（#500 のレビュー）。時間切れの要求が Identity でまだ通る途中かも
    しれず、戻して旧鍵の PoP で頼み直すと、その間に切り替わったら旧鍵が退役していて二度と通らない。
    次の呼び出しで読み直す。新しい鍵と読めたら、その場で `Rotated`。
  - `discard_old_after` は応答の `pop_accepted_until`（受け取った時点で RFC 3339 として読み、
    読めなければ今から `OLD_KEY_GRACE`）。`key_history` で確かめたときは今から
    `OLD_KEY_GRACE`（1 時間。トークンの寿命は最長 900 秒）。
  - 状態と受領済みの印の食い違い（その間で落ちたとき）は、次の呼び出しで状態に合わせて直す。
- `active_keys`: `Signed` まではどちらも今の鍵、`Published`・`Unconfirmed`・`Stuck` では
  attestation が新しい鍵で PoP は今の鍵、`Rotated` ではどちらも新しい鍵。
  `old_key_discardable(now)` は `Rotated` かつ `discard_old_after` を過ぎたときだけ真。
  `rotated_key` は新しい鍵を返す。
- 運び手は `RotationCarriers` トレイト（`publish` / `rotate` / `current_key`）で、試験は
  モック: Proxy 役は受け取った履歴を initiator と同じ規則で根から検証し、attestation の鍵が
  頭であることを確かめる。Identity 役は台本で答える。
- 起動時の受け渡し（`hand_to_carriers` / `hand_again`）は、頭が回転の言明なら何もしない
  （attestation 無しで Proxy に、回転としてでなく Identity に送ってしまうため）。
**ML-DSA-87 の検証を先に入れたもの**（P6 より前、2026-12-13）:

- Proxy は 0.11.0-pre2 で ML-DSA-87 の頭を受け付ける。一方、それまでの initiator は
  `key_log::verifiable` が 65 しか知らず、87 の頭を「検証できない鍵の型」として拒否した
  （テストベッド `897e548` の T8）。**固定（粘着）した相手が 87 に回転すると、古い
  initiator はその相手と繋がらなくなる。** だから 87 の検証は、87 を作る版（P6）より先に
  配る。
- `ml_dsa::verify_b64url` は `alg` で 65 / 87 を選び、公開鍵の長さ（1952 / 2592 B）も確かめる。
  `key_log::verifiable` と attestation の検証はこれを通る。`KeyAlg::MlDsa87` は型として
  加えたが、試験の外で 87 の鍵を作るものは無い。

- **P6 に残したもの**: 実際の運び手（Proxy の attestation には証明書のパラメータが要る。
  Identity は `rotate_challenge` → `rotate`、`get_endpoint` の `current_key_thumbprint`）、
  入口（CLI・GUI）、`<key>` の入れ替えと旧鍵の削除、回転ファイルの片付け、起動時に
  `advance_rotation` を呼ぶこと。

**P4a で入れたもの**:

- `isekai_p2p_core::seal` — §5.4 の封印と開封。`KdfParams::calibrate` は 64 MiB に固定し、
  1 パスを 1 回だけ測ってパス数を比例で決め、約 1 秒に合わせる。開くときは KDF のコストに上下限を設ける（19 MiB〜1 GiB、
  1〜64 パス）。関連データは `key_log::seal_associated_data` をそのまま使う。
  新しい依存は `argon2`（0.5、`alloc` のみ）と `zeroize`。`chacha20poly1305` は既に木にあった。
- `serde_json` の `raw_value` は、§5.5 の案（ワークスペースの `serde_json`）ではなく
  **`isekai-p2p-core` のマニフェストで**有効にした。使うクレートが求めれば、FFI の木と
  `cargo publish` の検証ビルドにも必ず届く。
- `ProxyClient::publish_key_log`（`POST /v1/peer/key-log`。`404`/`405` は `None` = 後で再送）。
  `IdentityClient::rotate_challenge` / `rotate`（§8.12.1 / §8.12.2、§4.4.3 の宣言を両方の鍵で
  署名）。どちらも言明を `RawValue` のまま本文に埋め込む。
- `isekai_p2p::config::hand_identity_statement` — 鍵を替えない差し替えとして seq 1 を
  Identity へ渡す。認証はトークンの更新と同じ（Auth0、または Enrollment Key）。応答の
  トークンを作るときに Identity が Gateway のリースを更新するので、**発行と同じ絞り
  （`requested_gateways` など）と TTL を送る**。送らないと全 Gateway へ広がる。
- `isekai_p2p::key_continuity::KeyContinuity` — 鍵の隣に `<key>.key-log.json`（言明の生の
  バイト列と、運び手ごとの受領済みの頭）と `<key>.next-key.json`（封印した次の鍵）を置く。
  `status`（未発行／発行済みと未受領の運び手）、`issue_first`（起点の鍵でなければ拒否。
  封印した鍵 → 言明の順で保存し、保存前に initiator と同じ規則で検証。**どちらのファイルも
  排他的に作り、置き換えない** — 履歴が無く封印した鍵だけがあるときは、公開済みの seq 1 を
  続けられる唯一の鍵かもしれないので拒否して人に判断させる。同時に発行する別プロセスとも
  混ざらない）、`hand_to_proxy` →
  `hand_to_identity`（受領済みなら送らない。`409 key-log-conflict` は `Handed::Fork`、運び手の頭が
  手元より先なら `Handed::Ahead`（誰かが次の鍵で回転した）で、どちらも受領済みにしない）、`check_next_key`（パスワードの確認）、`export_next_key`。
- `write_secret` / `create_secret` は `rename` の後に親ディレクトリを fsync する（Unix、
  失敗は debug ログのみ）。

**P4b で入れたもの**:

- `isekai-p2p` の共有部分: `KeyContinuity::hand_to_carriers`（未受領の運び手へ Proxy →
  Identity の順に渡す。Proxy 用の Endpoint Token は自分で取り、取れなければ
  `Handed::Failed`）、`Status` と `Handed` の `Display`、`Handed::needs_attention`
  （分岐と `Ahead`）、パスワードの下限 `MIN_PASSWORD_CHARS = 12`（文字数。`issue_first` が
  何も書く前に拒む）、`SEAL_TARGET = 1 秒`。
- portal-server: `--key-log status|init|check|export-next`（`export-next` は
  `--key-log-out` が要る。他の管理操作・`--allow` とは併用できない）。`status`・`check`・
  `export-next` は鍵の隣のファイルだけを読み、ネットワークに触れない。`init` は先に手元で
  seq 1 を出してから認証して渡すので、認証に失敗しても言明は残り、次の起動で送られる。
  鍵は生成しない（`load_endpoint`）。起動のたびに、未発行なら警告し、未受領の運び手が
  あれば渡す（サーバと並行に spawn し、邪魔をしない）。分岐と `Ahead` は error で記録する。
- camera-server: 開いたセッションの下に「Key history」の欄。状態、未発行なら
  パスワード 2 回と「Issue key history」、発行済みなら「Check password」と「Export」。
  パスワードの欄は操作が受け取った時点で空にし、欄の undo 履歴も捨てる（入力中に
  文字列が再確保された古い領域は消せないので、最善の努力）。封印（約 1 秒）は `spawn_blocking`。
  開くたびに状態を読み、未受領の運び手へ渡す。
- `.gitignore` に `*.pem.key-log.json`・`*.pem.next-key.json`・`*next-key.json`。
- 次の鍵の書き出しは**新しいファイルにだけ**書く（`create_secret`。既にあれば
  `ExportExists`）。書き出し先は人が打つので、Endpoint の鍵や履歴を指す打ち間違いで
  置き換えないため。
- `docs/portal.md`（「Issue its key history, once」）と `docs/camera.md` に利用者向けの説明。
- **テストベッドで確認済み**（2026-12-12、servers `0.11.0-pre`・identity `0.11.0-PRE`・
  main `45df16a`。ISEKAI-link-testbed の README「Key continuity」節）: 発行・確認・書き出し、
  Proxy と Identity への運搬と再送、鍵を替えない差し替えの narrowing と TTL、公開の
  `GET …/key-log`、initiator の初回と 2 回目の固定、履歴の無い target、`--pair` の ID 照合、
  古い Identity、分岐、運び手に届かないとき、壊れた署名。**camera（GUI）と Gateway の
  リースは未確認**（テストベッドにカメラと Gateway が無い）。
- **テストベッドで見つかって直したもの**:
  - ephemeral な Endpoint（`--issue-enrollment-key` の登録鍵で登録したもの）を Identity は
    差し替えない（`403 key-rotation-not-allowed`、Identity 仕様 §4.4.8）。`Failed` として
    起動のたびに送り直していた。`Handed::Refused` として head ごとに記録し（履歴ファイルの
    `refused`）、`hand_to_carriers` は送り直さない。`Status::Issued` に `refused_by`。原因を
    人が直したあとのために `KeyContinuity::hand_again`（拒否した運び手にも送る）を置き、
    portal-server の `--key-log send` と camera-server の *Send again*（拒否があるときだけ
    出る）から呼ぶ。
  - 12 文字未満のパスワードで、封印（約 1 秒）の後に拒否していた。`check_password` を
    切り出し、portal-server は 1 回目の入力の直後、camera-server は封印の前に確かめる。
- **テストベッドで見つかった、サーバー側の食い違い**: Proxy は言明を内容で比べて自前で
  直列化し直して保存・配信し、Identity はバイト列で比べて受け取ったまま保存・配信する。
  同じ内容を別のバイト列で再送すると Identity だけが `409`（分岐）になる。portal-server は
  常に serde の compact 形式で送り、Proxy の書き出しも同じなので今は食い違わない。
- **検討中**: `--pair` で ID の照合に失敗したとき、redeem は済んでいて Proxy に grant が
  残る（クライアントには何も保存しない）。

### P5 Identity からの定期取得と併合

- `GET /v1/endpoints/{id}/key-log`（無認証）を、**ペアリング時と定期（例: 1 日 1 回）**に
  取る。**接続の経路には置かない**（接続をオフラインでも可能に保ち、接続の時刻を Identity に
  知らせないため）。
- Proxy の `video_key_log` と P2 の併合関数で突き合わせ、食い違えば分岐として扱う。
- 前提: identity#105 のマージ。

**決めたこと（2026-12-13）**: P5a（ライブラリ）と P5b（呼び出す場所）に分ける。

- **照合する相手は paired か sticky の相手だけ。** どちらでもない相手は何も固定していないので、
  隠された言明に崩されるものが無い。
- **分岐は記録し、再ペアリングまで接続を拒否する**（`PeerRecord.forked_at`）。Proxy の応答で
  見つけた分岐も同じく記録する。記録しないと、もう一方の枝を配るのをやめた Proxy が分岐を
  消せてしまう。
  - **分岐と数えるのは、相手の鍵が署名した別の枝だけ**（レビューで追加）。保存した段と違う
    言明は、その前の段から検証し直し、通ったときだけ `Fork`。通らなければ `Invalid`。
    署名のない言明でも分岐になるなら、Identity を装える者や Proxy が、再ペアリングまで
    続く拒否を誰にでも起こせてしまう。
  - **記録するのは paired の相手だけ**（同）。capability で固定しただけの相手には
    再ペアリングという出口が無く、記録すると永久に拒否になる。その相手は、分岐を見せられて
    いる間の接続だけを拒否する（P5 以前と同じ）。
  - **記録は、読んだ時の履歴がまだ保存されているときだけ**（同）。照合の途中で再ペアリングが
    記録をやり直していたら、古い枝の分岐や頭を新しい記録に書かない（`save_history` /
    `mark_forked` は元にした `KeyHistory` を受け取る）。
- **定期の照合は長く動くプロセスの中で**、起動から数分のランダムな遅延の後と 24 時間ごと。
  ペアリングの直後と `--check-key-logs`（手動）でも照合する。一回きりの接続では取りに
  行かない。Android / iOS はモバイルの作業とまとめて後に回す。

**P5a で入れたもの**:

- `IdentityClient::key_log`（`GET /v1/endpoints/{id}/key-log`、資格を一切付けない）。空の
  一覧は答えであって誤りではない（Identity は知らない ID・失効・未公開を同じ空で返す）。
- `isekai_p2p::cross_check::check_with_identity` / `check_due`（`CHECK_EVERY` = 24 時間）。
  Identity の履歴を保存した履歴に重ね、結果を 4 つに分ける:

  | Identity の履歴 | 扱い |
  | --- | --- |
  | 保存した頭より先まであり、検証できる | 保存する（`MovedOn`）。Proxy が隠していれば次の接続で `NotTheHeadKey` |
  | 同じ、短い、空 | 何もしない（`Agrees`）。回転は Proxy に先に出すので、遅れは正常 |
  | 保存した段と違う言明で、相手の鍵が署名したもの | 分岐（`Forked`）。paired の相手なら記録し、再ペアリングまで接続を拒否 |
  | 検証できない・読めない | 何も保存しない（`Unusable`）。照合した時刻は記録する |

  取得の失敗（ネットワーク、`5xx`、レート制限）はエラーで、時刻を記録しないので次の機会に
  また期限が来ている。
- `PeerRecord` に `forked_at` と `identity_checked_at`（どちらも省略可能。P5 以前のファイルは
  そのまま読める）。`PeerStore::mark_forked`（最初の分岐を保つ）、`mark_identity_checked`、
  `due_for_identity_check`。`remember_pairing` は記録をやり直すので分岐も消える。
- `check_peer` は `forked_at` のある相手を、履歴を重ねる前に `PinRefused::Fork` で拒否する。

**P5b で入れたもの**:

- `cross_check::check_now`（ペアリングの直後）、`check_due_now`、`keep_checking`（長く動く
  プロセスのタイマー）。Identity へは設定どおりの transport（HTTPS か H3）で行く。
- `keep_checking` は起動から 2〜10 分のランダムな時点で最初に見て、その後は **1 時間ごとに
  期限の来た相手だけ**を照合する。各相手を照合するのは 24 時間に 1 回のまま。1 時間ごとに
  見るのは、失敗した相手を翌日ではなく 1 時間後に聞き直すため。
- 呼び出す場所:

  | | ペアリングの直後 | タイマー | 手動 |
  | --- | --- | --- | --- |
  | portal-client | `--pair` の後（`key history : …` を表示） | `--map` で動いている間 | `--check-key-logs`（期限に関係なく全員。分岐か失敗があれば終了コード 1） |
  | camera-client | ペアリングの後（ログ） | プライバシーポリシーに同意した後、アプリが動いている間 | なし |

- `--check-key-logs` は鍵もサインインも要らない（Identity へ資格なしで聞くだけで、Proxy には
  行かない）。ほかの操作との組み合わせは、`--login` も含めて名前を挙げて拒否する。
- Identity が 1 つの相手について答えるまで最大 20 秒（`ASK_TIMEOUT`）待つ。それを過ぎたら
  聞けなかった扱いで、期限が来たまま残る。HTTPS の transport には自前の時間切れが無く、
  答えない Identity がペアリング後の接続や定期の照合を止めてしまうため（レビューで追加）。
- モバイル（`isekai-client-ffi`、Android）はモバイルの作業とまとめて後に回す。

### P6 ML-DSA

- 鍵型 `ML-DSA-65`（既定）/ `ML-DSA-87`。JWK は RFC 9964 の AKP（`kty`・`alg`・`pub`、
  **公開鍵に `priv` を入れない**）。thumbprint は `alg`・`kty`・`pub` の 3 つ。署名は pure、
  `ctx` は空（Identity 仕様 §4.4.3）。ES256 は今のまま **DER**。**`ML-DSA-44` は作らない。**
- **登録時の `alg` の選択**: 配備の `ENDPOINT_KEY_ALGS` は今 `ES256` だけ（Identity 仕様 §4.1）。
  `400 key-algorithm-not-allowed` の `detail` が受理する集合を返すので、それに従って作り直す。
- **EC → ML-DSA の回転**（鍵を替える回転。P4 の状態機械の、鍵を替える場合）:
  1. 封印した次の鍵を開く（パスワード、人の操作）。これが新しい現在の鍵になる。
     **新しい現在の鍵を、平文の現在の鍵として耐久化する**（Identity 仕様 §8.12.2。
     差し替えが通ってから鍵を失うと、その Endpoint は恒久的に使えない）
  2. 次の次の鍵を生成して封印する
  3. 回転の言明（seq n、`new_signature` だけ）に署名し、バイト列のまま保存する
  4. Proxy の `POST /v1/peer/key-log` に、言明と**新しい鍵で署名した `attestation`** を一緒に
     出す（Proxy 仕様 §8.6.6。トークンはまだ旧鍵のものでよい —「どの鍵のトークンで呼んでも
     よい」）。Identity より**先**に出すと、言明が配られない窓が生まれない
  5. Identity 仕様 §8.12.1 / §8.12.2 の差し替え（旧鍵と新鍵の両署名、旧鍵の PoP、
     `rotation_statement`）
  - **応答を取り逃したら `key_history` で確かめる**（同じ要求の再送では分からない。Challenge は
    消費済み）。
  - **手順 5 が失敗した状態を状態機械の 1 状態として持つ。** 手順 4 で配った言明は取り消せず、
    initiator の頭はもう新しい鍵にある。一方 Identity が認めるのはまだ旧鍵だけ。この間は
    **`attestation` は新しい鍵、Identity・Proxy への PoP とトークンの取得は旧鍵**で行い、
    **旧鍵は期限なしで残す**。`409` / `409 key-already-used` / D2 の拒否は人に知らせて止め、
    応答の取り逃しは `key_history` で確かめてから再試行する。
  - 旧鍵を破棄してよいのは、**差し替えが確定してから**（応答または `key_history` で）
    `pop_accepted_until` を過ぎた後だけ。
  - 差し替え後の Endpoint Token は応答に入っているものを使う（Identity 仕様 §8.2.1 で取り
    直すと絞りが外れる。Identity 仕様 §4.4.7）。
- **ヘッダの大きさを自分のクライアントで試す**: `ML-DSA-87` の PoP は単一ヘッダで約 6.2 KB
  （Identity 仕様 §4.1.1）。Identity（h1 / h2 / h3）と Proxy（制御プレーンと、MASQUE の
  CONNECT-UDP の署名, `bind.rs` の `sign_connect_udp`）へ通ることを確かめる。
- 前提: D4、Proxy の ML-DSA の PoP 検証と AKP thumbprint（link-server 0.11.0-pre2 で済。
  key-log の本文は 384 KiB）、
  Identity の段階 0 の残り（`cnf.jkt`）。

**分け方（2026-12-14 決定）**: P6a（Endpoint 自身の鍵を ML-DSA にできるようにする。回転の
入口はまだ）→ P6b（本物の運び手、起動時の `advance_rotation`、`<key>` の入れ替えと旧鍵の削除、
portal-server の `--key-log rotate` と camera-server の入口）。ML-DSA-65 での新規登録、
initiator の鍵の回転、モバイル（D4）は P6 から外して後に回す。

**サーバ側の状況（2026-12-14 に確かめた）**: Identity（0.11.0-PRE2）は ML-DSA-65 / 87 の PoP を
検証し、ヘッダは h1 / h2 / h3 とも 32 KiB まで通る。鍵を替える回転（§8.12.1 / §8.12.2）も
実装済みだが、**差し替え先の `alg` が `ENDPOINT_KEY_ALGS` に無いと拒む**。既定も本番も
`ES256` だけなので、本番ではまだ回せない（テストベッドは `ES256,ML-DSA-65` を用意する）。
§8.12.5 は Auth0 だけ。Proxy（0.11.0-pre2）は ML-DSA の PoP（MASQUE CONNECT-UDP を含む）、
履歴、attestation を受け付ける。`POST /v1/peer/key-log` の attestation は**今の証明書の
hostname と SPKI** に新しい頭の鍵で署名したものなので、手順 4 は証明書を持って動いている
プロセスでしか出せない。

**P6a で入れたもの**:

- `endpoint::EndpointSigningKey`（`Ec` / `MlDsa`）。`EndpointIdentity` はどちらの鍵も持てる。
  PoP（Identity・Proxy の制御プレーン・MASQUE CONNECT-UDP）とトークンの取得は、どれも
  `EndpointIdentity::sign_b64url` を通るので、そのまま ML-DSA でも署名する。ML-DSA-65 の
  PoP のヘッダは約 4.4 KB。`EndpointIdentity` は `EndpointSigner` を実装する。
- **attestation の鍵を PoP の鍵と分けて持てる**（`with_attesting_key` / `attesting_key`）。
  `attestation::attest` は attesting key で署名する。
- 鍵ファイル: EC は今のまま PKCS#8 PEM、ML-DSA は `{"alg":"ML-DSA-65","seed":"…"}`
  （封印の平文と同じ形）。先頭の行で見分ける。**ML-DSA の鍵は ID ファイルが無ければ拒む**
  （回転した鍵から名前は導けない）。EC の鍵は今まで通り ID と一致しなければ拒む（EC へ回転する
  ことは無いので）。
- `KeyContinuity::with_active_keys`: 回転の段階に応じて、`Published`・`Unconfirmed`・`Stuck`
  では attestation を新しい鍵に、`Rotated` では両方を新しい鍵にする。**`load_endpoint` と
  `load_or_generate_endpoint` が必ずこれを通す**ので、鍵ファイルを読むどのプログラムも、
  回転の途中なら新しい頭で attestation に署名する。テストベッドで見つかった「頭が ML-DSA の
  Endpoint で portal-server が `400 attestation-invalid` で起動しない」は、回転のファイルが
  あればこれで直る。
- **使えない回転のファイルは、記録して止めない**（レビューで追加）。消した鍵の回転のファイルが
  新しい鍵の隣に残ったとき、途中で切れたとき、読めないときは、鍵ファイルどおりの鍵で続ける。
  止めると、それを調べる `--key-log status` まで含め、鍵を読むすべてが動かなくなる。
  鍵ファイルの鍵でできないことは、行う場所（Proxy の attestation、Identity の PoP）で拒まれる。
- **回転した鍵では登録し直さない**（同）。最初の鍵でない Endpoint は登録済みなので、`register`
  でもトークンだけを取る。登録すると、Identity はその鍵から ID を導き、別の Endpoint になる。

**P6b で入れたもの**:

- **回転は、起動時にセッションを立てる前に進める**（`key_continuity::carry_rotation_on`）。
  手順のどれもが、どの鍵で何に署名するかを変えるが、立ったセッションは鍵を最後まで持ち続ける。
  動いているセッションの下で進めると、Proxy が受け取らない鍵で attestation に署名したり、
  Identity が引退させた鍵で PoP に署名したりする。だから先に進め、残った鍵で Endpoint を
  読み直してから立てる。失敗は記録して止めない。portal-server と camera-server が呼ぶ。
- 本物の運び手 `LiveCarriers`:
  - 手順 4 の attestation は、**Proxy が今持っている証明書**（`certificate_parameters` の
    `certificate`）について新しい鍵で作る。それがこの端末の証明書の鍵のものなら付ける。
    無いか期限切れなら付けない（生きた証明書が無ければ省略してよい、と Proxy の仕様にある。
    セッションの証明書は新しい鍵の attestation で取る）。**別の鍵のもの**（この端末の証明書の
    鍵が失われた）なら渡さない。新しい鍵に、手元に無い鍵を保証させない。その起動のセッションが
    手元の鍵で証明書を取り、次の起動で進む。
  - 手順 5 は §8.12.1 / §8.12.2。**何を送ったかで答えを読む**: 回転そのものを送る前の失敗と
    `4xx`（仕様は鍵の切り替えより前に答える）は切り替わっていない。送った後の無応答・`5xx`・
    別の鍵を名乗る答えは `Lost` で、鍵の履歴で確かめる。二度と通らないもの（フォーク、
    `ephemeral`、失効、`key-already-used` など）は `Refused`。`key-algorithm-not-allowed`
    （ML-DSA をまだ受けない Identity）は次の起動で聞き直す。
  - 送った後の `2xx` で中身が読めないもの（クライアントは状態付きのエラーにする）も `Lost`
    （レビューで追加）。`4xx` だけが「切り替わっていない」。
  - 証明書を出さない Proxy（`certificate_parameters` が無い）には、attestation 無しで渡す
    （同）。渡さないと `Signed` のまま進まず、次の回転も始められない。
  - §8.12.5 は Auth0 だけ。Enrollment Key の Endpoint は答えを失うと `Unconfirmed` のまま
    進まなかった。**所有者が `--enroll` 無しでサインインして `portal-server --key-log send`
    すると、鍵の履歴だけを読んで決着させる**（`settle_unconfirmed`。回転は送らない。同）。
    その間の起動は旧鍵で更新して `401` で止まった（#500。下の「#500 で直したもの」）。
  - **回転の答えのトークンは捨てる**。起動はいつも `cfg.narrowing` で自分のトークンを取る。
- **鍵の入れ替え**（`put_rotated_key_in_place`）: `discard_old_after` を過ぎてから、ID ファイルを
  先に（無ければ書く。別の ID なら拒む）、次に新しい鍵を鍵ファイルへ原子的に書き（旧鍵は
  上書きで消える）、回転のファイルを消す。鍵ファイルが旧鍵でも新鍵でもなければ何もしない。
  新鍵を書いた後に落ちても、次の呼び出しが新鍵を見つけて終える。これで次の回転を始められる。
- 入口: `portal-server --key-log rotate`（手順 1〜3 だけ。何も送らない）と、camera-server の
  「Rotate key」。`--key-log status` は鍵の種類と回転の段階も出す。
- **テストベッドで確かめた（2026-12-14、main d5c3bd4、Identity `ENDPOINT_KEY_ALGS=ES256,ML-DSA-65`）**:
  手順 4 の 3 通り（証明書あり・無し・証明書の鍵を失った）、`ES256` だけの Identity での
  `key-algorithm-not-allowed` と待機、切り替え後の ML-DSA の PoP（Proxy・relay）、
  `pop_accepted_until` 前後の再起動と鍵の入れ替え、2 回目の回転での `429`、
  Enrollment Key（`ephemeral: false`）での切り替え。initiator は ML-DSA-65 の頭に固定した。
  **見つかった不具合は #497 だけ**: `--enroll` の Endpoint は回転した後に起動できなかった
  （登録の経路と同じく、最初の鍵でなければ enrol を飛ばして更新する、で直した。#498）。
- **テストベッドで確かめた（2026-12-14、main 72230f3）**: #498 の後、`--enroll` の Endpoint は
  回転の後の起動・鍵の入れ替えの後とも `ready`。`429` で断られた回転は 1 時間後に通った。
  Identity の答えを途中で落とす中継で、Auth0 の Endpoint は同じ起動で鍵の履歴を読んで決着した。
  **`--enroll` の Endpoint は、Identity が切り替えたのに旧鍵で更新して `401
  pop-signature-invalid` で起動しなかった**（#500）。所有者の `--key-log send` の後は起動した。
  camera-server はまだ試していない。
- **#500 で直したもの**: Enrollment Key の Endpoint は、鍵の履歴の代わりに**どちらの鍵で
  トークンを更新できるか**で確かめる（`config::key_that_renews`）。更新（§8.2.2 / §8.2.3）は
  Identity が今の鍵とするものの PoP しか受けない（`pop_accepted_until` は旧鍵に結びついた
  発行済みトークンの話で、新しい更新ではない）ので、新しい鍵で通れば切り替わった、旧鍵で
  通れば切り替わっていない（答えを失ったその起動では、上のとおり次の起動まで決めない）。新しい鍵を先に試す（答えを失うのはたいてい、通った回転の返事を
  失ったとき）。どちらも通らなければ分からないまま（`Failed`）で、次の起動で試す。拒否の
  理由は読まない（`pop-signature-invalid` は持っていない鍵以外にも返る）。
  `RotationCarriers::current_key` は新しい鍵を受け取る。
- **外の道具で回した Endpoint**（回転のファイルが無いのに、Proxy の頭が ML-DSA）は、
  `400 attestation-invalid` で起動しない。鍵ファイルを新しい鍵にすれば起動する。この端末には
  新しい鍵が無いので自動では直せない。**証明書の発行でこの拒否を受けたら、署名した鍵
  （`alg` と thumbprint）と直し方（鍵ファイルに新しい鍵、横に ID ファイル）をエラーに書く**
  （`CertificateError::AttestationRefused`。分類は Proxy の答えのまま）。

**P6c initiator の鍵の回転（portal-client。2026-12-14）**:

- **target と同じ部品・同じ順序で回す。** 鍵の履歴、封印した次の鍵、状態機械、Proxy →
  Identity の順は向きに依らない。initiator の履歴も **Proxy へ渡す**（`POST /v1/peer/key-log`
  は認証のみで、target に限らない。Proxy 仕様 §8.6.6）。後で target が initiator をピン留め
  するとき、履歴を受け取る経路は Proxy が接続のときに渡す形（`video_key_log` の逆向き）が
  自然で、Proxy を飛ばす作りは作り直しになる。
- **証明書鍵は省略できる引数にした**（`carry_rotation_on(cfg, key, Option<&Path>)`、
  `LiveCarriers::new(cfg, Option<String>)`）。initiator は証明書を持たない（Proxy が発行する
  のは target のリスナーの証明書だけ。§8.6.2）ので省略し、履歴は attestation 無しで渡る。
  省略したのに Proxy が有効な証明書を持っていれば、何も渡さず `Failed`（新しい鍵は持って
  いない鍵を保証しない）。initiator 専用の関数は作らない: クライアント証明書が入ったら、
  その鍵を渡すだけで target と同じ経路になる。
- **`--key-log` を portal-core（`key_log`）へ移し、portal-server と portal-client で共有した。**
  portal-client は `--key-log` を単独で走らせ、使わない引数は名前を挙げて断る。`--agent`
  は断る（鍵は使い捨てで書かれず、履歴が無い）。
- **portal-client の「次の起動」は、接続する実行**（`--agent` 以外で、設定を作った直後）。
  回転を進める。転送する実行（`--map`）は横で履歴を渡し、**seq 1 が未発行の間は毎回 1 行で
  案内する**（ペアリングだけの実行は渡している途中で終わり、終了も待たされるので渡さない）。
- **同じ鍵の複数のプロセス**（クライアントはサービスごとに起動しうる）: `carry_rotation_on` は
  回転のファイルの横のロック（`<key>.rotation.json.lock`）を持ってから進める。同時に起動した
  2 つが両方 Identity へ回転を送ると、後のほうは退いた鍵での署名になり拒否と読まれるため。
  既に動いている実行は古い鍵のままで、Identity が切り替えた後は更新できず止まる（再起動）。
- `--key-log init` / `send` を `--enroll` で走らせたときも enrolment の枠を返す（portal-server も）。
- `key_log` は portal-core の `key-log` 機能の後ろに置いた（モバイルの FFI が端末の
  パスワード読み取りを取り込まないように）。今は initiator の
  鍵を検査する者がいないが、履歴が守るのは seq 1 を出した時点から後だけなので、target が
  initiator をピン留めし始める前に出しておく必要がある。
- camera-client（GUI）: 鍵の履歴の画面を camera-ui（`key_log::KeyLogPanel`）へ移し、
  camera-server と共有した。画面は押されたもの（`Action`）を返すだけで、設定はアプリが渡す
  （発行と再送だけが要る）。camera-client の「次の起動」は接続: 接続の前に
  `carry_rotation_on(cfg, key, None)`。開いたままの制御プレーンは開いた鍵の thumbprint を
  覚え、使う鍵と違えばどのタスクが取っても開き直す（回転より前に始まった一覧の取得が古い鍵で
  開き直すのを防ぐ。レビューで変更）。画面のボタンは鍵を読むだけで作らない（同）。
  接続できたら横で履歴を渡す（未発行ならログに 1 行）。履歴の画面は *Connect* の下の
  折りたたみ。
- モバイルは後（P8）。

**ML-DSA-65 での新規登録（Identity 仕様 §4.5 段階 1。2026-12-15）**:

- **今は選べるようにし、既定は ES256 のまま（決定）。** 本番の Identity は `ES256` しか受けず
  （既定を変えると新規登録がすべて `key-algorithm-not-allowed` になる）、0.10.9 までの
  クライアントは ML-DSA の鍵を検証できない（検証は P6a から）。「検証は生成より先に配る」。
  **既定を ML-DSA-65 に変えるのは別の PR**: 本番の Identity・Proxy が受け、0.11.0 が行き
  渡ってから。camera アプリの GUI の選択もそのとき（今回は CLI だけ）。
- 「最初の鍵は EC」の前提を外した: `EndpointIdentity::first` は EC と ML-DSA の両方を取り、
  `is_first_key` は鍵の thumbprint から導いた ID と比べる（登録するか更新だけかの分かれ目。
  #498）。seq 1 の起点（`prev_jwk`）も ML-DSA でよい（`Statement::sign` の `origin` は
  `&dyn EndpointSigner`）。仕様は起点を EC に限っていない（例が EC なだけ）。**Proxy と
  Identity の実装が ML-DSA の起点を受けるかはテストベッドで確かめる。**
- `load_or_generate_endpoint_with(path, KeyAlg)`。**ML-DSA の鍵は ID ファイル無しでは作らない**
  （書けなければ鍵を消して失敗）。ID ファイルの無い ML-DSA の鍵は、**横に鍵の履歴も回転の
  ファイルも無ければ最初の鍵として読む**（回転には両方が要り、履歴は残る）。同時に起動して
  鍵を作り損ねた側や、鍵と ID の間で止まった起動が、これで自分で直る（レビューで変更）。
  履歴があれば読まず、エラーに「最初の鍵なら ID はこれ」と出す。
- portal-server / portal-client の `--key-alg es256|ml-dsa-65`（`portal_core::endpoint_key`）。
  新しい鍵にだけ効き、別の種類の**最初の鍵**が既にあれば断る（回転は `--key-log`）。回転で
  移った鍵は同じ Endpoint なので照らさない（`--key-alg es256` のままのサービスが回転の後も
  起動する。レビューで変更）。作った後に照らすので、同時に起動した別のプロセスが別の種類で
  作った鍵も断る。断るときの案内は向きで変える（#508）: ES256 → ML-DSA-65 は回転を勧め、
  ML-DSA-65 → ES256 は戻る道が無い（次の鍵はいつも ML-DSA-65 で封印され、Identity は ES256 へ
  回転しない）ので、ES256 の鍵は新しい Endpoint だと言う。前は両方向で回転を勧めていた。
- **テストベッドで確かめた（2026-12-15、main 724a1bf、Identity `ENDPOINT_KEY_ALGS=ES256,ML-DSA-65`）**:
  - `--key-alg ml-dsa-65` の portal-server（M1）は登録して `ready`。鍵ファイルは
    `{"alg":"ML-DSA-65",…}` で `.id` がある。Identity の `key_alg` も ML-DSA-65。
  - **ML-DSA の起点の seq 1 を Proxy と Identity の両方が受け取った**（`prev_jwk` と `new_jwk` が
    どちらも AKP ML-DSA-65）。
  - portal-client: ES256 の CE は seq 1 の前に M1 の ML-DSA-65 の鍵へ seq 0 で固定し、後で
    seq 1 へ進んだ。`--key-alg ml-dsa-65` の CM は ML-DSA-65 で登録し、ペアリングで seq 1 を
    受け取り、自分の `--key-log init` も通った。どちらも転送し、直接経路へ移った。
  - 見つかったのは #508 だけ（`--key-alg es256` を ML-DSA-65 の鍵に向けたときの案内が、届かない
    回転を勧めていた。コードを読んで判明し、回転は試していない）。panic は無し。`--agent` の鍵にも
  効く。`--key-log` と一緒には使えない。ML-DSA-87 は作らない。SDK（`isekai-sdk`）には
  まだ出していない（独自の版の線なので、出すときに版を上げる）。
- **テストベッドで確かめた（2026-12-14、main c57bc6f）**:
  - portal-client（C1、回転済みの Auth0 target R12 へ接続）: `--key-log init`（登録前は
    渡せず保存、登録後の `send` で両方が seq 1 を受け取った）→ 接続 → `rotate` → 次の接続で
    同じ実行のうちに Proxy が seq 2 を受け取り、Identity の `keys/rotate` は 1 回、ML-DSA-65 で
    接続 → `pop_accepted_until`（15 分）後の実行で鍵ファイルが ML-DSA-65 に入れ替わり、回転の
    ファイルが消えた → その後も接続。
  - 同じ鍵の portal-client 2 つを 3 ms 差で起動（C2）: 片方がロックを約 0.3 秒待ち、相手の
    進めた状態を読んで「done」。何も送らず、Identity の `keys/rotate` は 1 回。どちらも転送した。
  - #503 の文言: 外の道具で回した T9 は、署名した鍵（ES256 と thumbprint。鍵ファイルの
    公開鍵から別に計算した値と一致）と直し方を出して止まった。
  - **試していないこと**: T9 を案内どおり（頭の鍵を鍵ファイルへ）直すこと、自分の回転の
    途中で attestation を拒否されたときの文言（意図して起こしにくい）、camera-server の回転。
  - ログ: 接続のたびの `H3_NO_ERROR`（WARN、以前から）。回転の頃から動いていた
    portal-client を止めたときの `msquic still had live handles after 5s`（WARN）は、
    テストベッドの以前の記録にもあり、今回の変更によるものではないと見ている（原因は未確認）。
    panic は無し。

**initiator のピン留め（将来）に向けて、仕様で決まっていないこと**（P6c の外）:

- クライアント証明書を誰がどう発行するか。今の Proxy が発行するのは target の映像用
  リスナーの証明書だけ（§8.6.2）。
- attestation が何に対する署名か。今は `hostname` と SPKI に対する署名で、クライアント
  証明書には hostname が無い。何を名前にするか（Endpoint ID など）。
- target が initiator の鍵の履歴をどこで受け取るか（Proxy の接続の応答か、P7 の直接受け取りか）。
- `--agent` の使い捨て Endpoint は履歴を持たないので、ピン留めの対象にならない。その接続を
  どう扱うか（Grant の側で区別するなど）。

### P7 相手 Endpoint からの直接受け取り

P2P 接続の成立後にアプリケーション層で履歴を受け渡す（Proxy 仕様 §8.6.6、SHOULD）。
運び方が未定（D5）なので、まず設計文書を書く。P2 の併合関数をそのまま使う。

### P8 アプリの UI

desktop（`portal-client` / `camera-*`）、Android（LMChat / Companion）、iOS:
パスワードの入力（seq 1 と回転のときだけ）、seq 1 未発行の表示、再ペアリングの案内、
封印ファイルの書き出し、QR の読み取り（P3）。方法 2 の owner 端末（D8）。
P3・P4・P6 と並行して進める。

**分け方（2026-12-15 決定）**: P8a（保存と照合の土台）→ P8b（起動中のアプリでの Identity との
定期照合、分岐したときの再ペアリングの案内）→ P8c（モバイル自身の鍵の履歴: パスワード、seq 1、
封印ファイルの書き出し、回転。保存した Endpoint ID（P1b）もここで）。保存先は**アプリ専用の
ディレクトリ**、iOS は**各 PR で Android と一緒に**変える（決定）。ML-DSA での新規登録をアプリで
選べるようにするのは、既定を変えるときにまとめる。

**保存先は既にあった**: Android の 2 つのアプリ（`IsekaiApplication` / `PortalApplication`）は
`XDG_CONFIG_HOME` を `filesDir` に向けており、iOS の `config_dir()` は
`Library/Application Support`。どちらもデスクトップと同じ `config_dir()` で届くので、FFI に
保存先を渡すフィールドは要らない（Kotlin・Swift の FFI の面は変わらない）。足りなかったのは
使う側だった。

**P8a で入れたもの**:

- **camera の FFI（`isekai-client-ffi::connect`）**: `AttestedPeer::from_connection`（保存なし）を
  `camera_core::check_peer` と `paired::store()`（`camera-peers.json`）に替えた。
  `camera-client` と同じく、相手の鍵の履歴を適用・保存し、固定済みの相手が言明なしで来れば
  断る。断りは `ClientError::WrongPeer`（再試行では直らず、再ペアリングが出口、という既存の
  意味に合う。アプリはこれを再試行しない）。**ただし記録が読めないとき（`PinRefused::Store`）は
  `Connect`**: 相手のことではなく、再ペアリングでも直らない。capability で使う人を、できない
  再ペアリングへ送らない（レビューで変更）。前は接続ごとに何も残らなかった。
- **camera の FFI（`pair_with_code`）**: ペアリングを記録した後、Identity から履歴を取る
  （`paired::cross_check`）。一覧の再取得と並行に行い、ペアリングは遅い方だけを待つ。
- **portal の FFI（`connect`）**: `portal_core::session::peer_store()`（`portal-peers.json`）を
  渡す（前は `None`）。照合での断りは新しい **`PortalError::PairAgain`**（記録が読めないときは
  `Connect`）。アプリは再試行をやめる: チャット画面は `GiveUp` で「サーバとペアリングし直して」と
  出し、`ShareService` は `Stuck` にして `paired_endpoint` が書き直される（再ペアリング）まで
  待つ。前は他の失敗と同じく、間隔を空けて永遠に繋ぎ直していた（レビューで追加。P8b から前倒し）。
- **アプリが前にしたペアリングを数える**: これまでの portal のアプリのペアリングは Kotlin の
  `paired_endpoint` にしか無い。`connect` は `expected_endpoint` の相手に**記録がまったく無い
  ときだけ**ペアリングとして記録する（`adopt_earlier_pairing`）。「paired」の記録が無いと、
  分岐を記録できず照合の対象にもならない。記録が既にあれば触らない（`remember_pairing` は
  記録をやり直すので、ピンや分岐を消してしまう）。（レビューで追加）
- **portal の FFI（`pair_with_code`）**: ペアリングを記録し、Identity から履歴を取る。
  `portal-client --pair` と同じ処理を `portal_core::session::remember_pairing` にまとめ、
  両方から呼ぶ。どちらの失敗もペアリングを止めない。
- **QR**: Android（`QrScanScreen`）と iOS（`QRScannerView`）が、読み取ったコードではなく
  **読み取った内容そのもの**（`isekai://pair?code=…&ep=…`）を `pairWithCode` に渡す。P3 の
  `ep` との照合がモバイルでも効く。`pairingCodeInScan` は「自分たちの QR か」の判定だけに使う。

**P8b で入れたもの**:

- **アプリが前面に来るたびに照合する**: デスクトップは一日中動くプロセスの中で
  `keep_checking` を回すが、アプリにはその置き場所が無い。そこで FFI に一回きりの
  **`check_key_histories`** を足した（camera は `ClientConfig`、portal は Identity の URL を取る）。
  照合するのは**最後の照合から 1 日（`CHECK_EVERY`）以上たった相手だけ**なので、ほとんどの呼び出しは
  何も送らない。照合で分かったこと（進んだ頭、分岐）はコアが保存し、分岐した相手への次の接続は
  断られる。
- 返すのは相手ごとの `KeyHistoryCheck { endpoint, pair_again, detail }`。`pair_again` は
  **分岐が記録されたときだけ**（`CrossCheck::needs_pairing_again`。ペアリングしていない相手の
  分岐は記録されず、何も断らない）。
- **記録された分岐は毎回返す**（`cross_check::round_for_an_app`、`PeerStore::forked_peers`）。
  分岐した相手は二度と照合の対象にならないので、照合の結果だけだと分岐は一度しか伝わらない。
  その一度を、アプリは失いうる（答えの前に画面が消えた、状態の欄が上書きされた）。記録から
  読み直すので、再ペアリングするまで前面に来るたびに伝わる（レビューで変更）。
- **1 回の照合は 60 秒まで**（`APP_ROUND_DEADLINE`）。相手 1 つは既に 20 秒
  （`ASK_TIMEOUT`）で切れるが、相手が多いと合計に上限が無かった。間に合わなかった相手は
  次に回る（レビューで追加）。
- 呼ぶ場所: Android の camera（`ViewerScreen` の `ON_RESUME`）と portal（`PortalScreen` の
  `ON_RESUME`）。どちらも同意の画面の後ろにある。iOS は起動時（`prepare`）と前面に来たとき
  （`willEnterForeground`）。起動時の `.task` は同意の画面が出ていても走るので、
  `PrivacyConsentStore.hasAgreed()` で確かめてから呼ぶ。
- `pair_again` の相手があれば、状態の欄に「<名前> とペアリングし直して」と理由を出す。
  `ShareService`（バックグラウンドの共有）からは呼ばない: 分岐した相手への接続は
  `PairAgain` で止まり、再ペアリングを待つ（P8a）。

**P8c の分け方（2026-12-15 決定）**: 鍵は**アプリ専用ディレクトリのファイルに移す**。P8c-1（鍵の
ファイルと保存した ID、前の鍵の引き継ぎ、パスワードでの seq 1 の発行、封印ファイルの書き出し、
Proxy への受け渡し）→ P8c-2（回転とその状態の表示）。

**P8c-1 で入れたもの**:

- **鍵はコアが持つファイルになった**: camera は `config_dir()/viewer-endpoint.pem`、portal は
  `config_dir()/portal-endpoint.pem`。デスクトップと同じく、ID（`.id`）・鍵の履歴・封印した次の鍵が
  隣に並ぶ。前は Kotlin・Swift が PEM を持ち（Android camera は `SecureStore`、portal は
  `filesDir/endpoint_key.pem`、iOS は Keychain）、FFI の呼び出しごとに渡していた。それでは ID を
  保存できず（P1b）、履歴も置けない。FFI の `endpoint_key_pem` 引数と
  `generate_endpoint_key_pem` / `endpoint_id_of` は無くなった。
- **`open_endpoint(legacy_pem)`**: アプリは起動時と鍵を使う操作の前に必ず呼ぶ。ファイルが無ければ、
  前の鍵（`legacy_pem`）を移す（`isekai_p2p::adopt_endpoint_key`。同じ Endpoint のまま）か、
  無ければ新しく作る。答えは `OpenedEndpoint { endpoint_id, made }`（`made` は登録が要る新しい
  Endpoint。portal の `register` はこれで決める）。**移した後、アプリは前の写しを消す**: 回転の後は
  退いた鍵で、もう一度移すと署名できない Endpoint が戻ってしまう。ファイルが既にあれば
  `legacy_pem` は無視するので、何度呼んでも安全。
- **鍵を作るのは `open_endpoint` だけ**: 他の FFI 関数（接続、ペアリング、履歴）は鍵を読むだけで、
  無ければ「開いていない」と断る（`load_endpoint`）。他でも作っていたら、前の鍵を一時的に
  読めなかったとき（最初のロック解除前の Keychain など）に新しい Endpoint ができ、次の起動では
  ファイルがあるので前の鍵が捨てられる（レビューで変更）。
- **引き継ぐとき、無い鍵の隣に残ったもの（ID、履歴など）は先に消す**: 残った ID は別の鍵のもので、
  引き継いだ鍵と組み合わせると毎回断られ、しかも鍵はもうあるので引き継ぎは二度と試されない
  （レビューで追加）。
- **iOS ではバックアップに載せない**: Keychain の項目は `ThisDeviceOnly` だったが、Application
  Support は既定で iCloud とコンピュータのバックアップに入る。アプリはディレクトリごと
  `isExcludedFromBackup` にする。Android は `data_extraction_rules.xml` で既に全部を除外している
  （レビューで追加）。
- **portal で鍵を開けなかったら画面に出す**: 「Try again」と「Start as a new Endpoint」を出し、
  開くまでペアリングさせない（レビューで追加）。**両方の portal アプリで**（#530）: 最初は Companion
  の画面にしか無く、LocalLine では ID が空のまま Pair が押せず、理由も抜け道も出なかった。今は
  共通の部品で、LocalLine では接続パネルが「Endpoint key could not be opened」になり、その下に出る。
  「Start as a new Endpoint」は鍵ファイルと履歴を消すので、先に確かめる（camera の Reset と同じ、#522）。
- **鍵の履歴のパネルも両方の portal アプリに**（#530）: P8c は両方を対象にしている。Companion は画面に、
  LocalLine は画面がチャットなので ⋮ メニューの「Key history」からダイアログで出す。
- **`forget_endpoint()`**: 「Reset Endpoint key」。鍵・ID・履歴・封印ファイル・回転の記録を消す
  （`isekai_p2p::forget_endpoint`）。
- **鍵の履歴の操作**（`isekai_p2p::key_continuity::app`。両 FFI が同じものを呼ぶ）:
  `key_history`（状態。トークンがあれば、まだ受け取っていない運び手に先に渡す）、
  `issue_key_history(password, again)`（2 回の入力が違えば断る。強さを確かめ、seq 1 を発行し、
  次の鍵を封印する。約 1 秒かかるように調整）、`check_key_history_password`、
  `export_sealed_next_key(dest)`、`send_key_history_again`（断った運び手にも送り直す）。
  パスワードは FFI の中で `Zeroizing` に包む。
- **鍵のファイルを読むのは、ネットワークを使わない断りの後**: portal の `pair_with_code` /
  `connect` の既存テストは、ネットワークに出る前に断られることを確かめる。その手前で鍵を読むと、
  テストが開発機の設定ディレクトリに鍵を作ってしまう。
- **アプリの画面**: Android の camera・portal、iOS の camera に「Key history」の欄。状態、未発行なら
  パスワード 2 つと「Issue」、発行済みなら「Check password」と封印ファイルの保存（Android は
  システムのファイル選択、iOS は共有シート）、運び手が断ったら「Send again」。履歴は起動時・
  発行後・接続できたとき（portal はサインインしたとき）に読み直し、そのとき受け渡しも行う。
  オフラインで発行した履歴は、次にサインインして読み直したときに渡る。

## 5. 設計の要点

### 5.1 ID と鍵を分ける

Endpoint ID は**初回の鍵の thumbprint から一度だけ**作り、以後は保存した値が正
（Identity 仕様 §4.2）。**ID を見て `alg` を推測しない**（既存の Endpoint は P-256 由来の ID の
まま ML-DSA へ移る）。鍵から ID を導出するのは、**初回の登録と、履歴の根（seq 0）を検証するときだけ**に
なる。

### 5.2 2 つの鍵（Proxy 仕様 §8.6.6）

| | 決める者 | 使う所 |
| --- | --- | --- |
| **認可の鍵** | Identity の登録簿 | トークンの PoP |
| **ピンの鍵** | 鍵の履歴（誰の言葉でもない）| initiator の固定 |

正しく回転すれば両者は一致する。ずれるのは Identity が言明なしに鍵を替えた（回復か攻撃）
ときで、そのときピンは従わない。**クライアントはピンを登録簿から引いてはならない。**

### 5.3 initiator の手順（Proxy 仕様 §8.6.5 の手順 1 を置き換える）

1. `known_key_seq` = 頭の seq を付けて `POST /v1/peer/connect`
2. `video_key_log` を頭から適用。1 つでも通らなければ中止。分岐なら再ペアリングを求める
3. 進んだ頭を永続化（握手を待たない）
4. `video_attestation.jwk` が頭の鍵（`jkt`）。seq 0 なら導出が相手の ID と一致
5. 署名、`hostname` と `expires_at`、握手での SPKI（今と同じ）
6. 固定済みの相手で 4〜5 が成り立たなければ中止（粘着）

### 5.4 封印ファイルの形式（D3: 採用）

```json
{
  "v": 1,
  "endpoint_id": "ep:<64 hex>",
  "seq": 1,
  "kdf": { "alg": "argon2id", "version": 19, "m_kib": 65536, "t": 3, "p": 1, "salt": "<b64url 16 B>" },
  "aead": "xchacha20poly1305",
  "nonce": "<b64url 24 B>",
  "ciphertext": "<b64url>"
}
```

- 関連データは仕様の文字列をバイト単位で組む。`endpoint_id` と `seq` は**関連データを組み直す
  ための写し**で、書き換えれば AEAD が検出する。
- 平文は**型の付いた鍵の素材**: `{"alg": "ES256", "pkcs8": "<b64url DER>"}` か
  `{"alg": "ML-DSA-65" | "ML-DSA-87", "seed": "<b64url 32 B>"}`。ML-DSA の seed（RFC 9964 の
  `priv`）は 65 と 87 で同じ 32 B なので、**`alg` が無いと開いた側が展開の仕方を決められない**。
  `alg` は次の鍵について明かす情報なので外枠ではなく平文に置く。seed にできるかは D4 の確認次第。
- **外枠に次の鍵の公開情報（公開鍵・thumbprint）を置かない。** 次の鍵は使われるまで
  誰の目にも触れないことが事前コミットの意味である。開いたあとで `next_digest` を
  組み直して照合する。
- `m_kib` / `t` / `p` は例。端末で約 1 秒に較正して記録する（モバイルのメモリには下限を設ける）。
- `xchacha20poly1305` は `chacha20poly1305` クレート（main の木にある）の XChaCha20-Poly1305。
  24 B の nonce を乱数で取れるので、nonce の管理が要らない。

### 5.5 言明はバイト列のまま持つ

Proxy も Identity も「同じバイト列の再送は成功、違えば分岐」で判定する。**署名済みの言明は
生の JSON として保存し、要求には再直列化せずに埋め込む**（`serde_json::value::RawValue`）。
**`raw_value` 機能はどのマニフェストも有効にしていない。** 今は `axum`（`isekai-p2p-core` の
dev-dependency）を通じて試験のときだけ有効になっており、`cargo publish` の検証ビルド・
`Publishable`・`portal-client-ffi` の木では無効。P2 で `rust/Cargo.toml` と
`rust/portal-client-ffi/Cargo.toml` の `serde_json` に `features = ["raw_value"]` を足す。
`Value` を経由すると、キーの順序や数値・文字列のエスケープが変わりうる。

## 6. 試験

- **純関数（`key_log`・封印の関連データ・thumbprint）**: Proxy と共有した試験ベクトル（P0）。
  分岐の全パターン（同じ seq の別言明、頭より前の別言明、別系統の延長）、seq ≥ 2 の
  `prev_*`、自己コミット、32 件、名乗りの `new_jkt`。
- **状態機械**: 各段で落ちる（プロセスを殺す）→ 再起動 → 同じバイト列で再送されることと、
  分岐を作らないこと。`write_secret` の原子性と耐久性（P4 で足すディレクトリの fsync）に依る。
  P6 の手順 5 が失敗した状態からの再起動と再試行も試す。
- **モックのサーバ**: Proxy の `key-log`（`200 appended:0` / `409` / `404`）、`connect` の
  `known_key_seq` / `video_key_log`、Identity の差し替えと `GET …/key-log`。
- **本物のサーバ**: 本番の Identity / Proxy で試すときは **実験専用のユーザー**で行う
  （本番で使っているアカウントで seq 1 や回転を出すと、取り消せない履歴が残る）。
- **ML-DSA**（P6）: ヘッダの大きさ（h1 / h2 / h3、MASQUE CONNECT-UDP）、Android と iOS の
  ビルド。
- **互換性**: 鍵ファイルだけを持つ古い端末の更新、言明を出さない古い target との接続
  （粘着が始まっていない相手は名前の検証で続く）。

## 7. リリースと互換性

- `isekai-p2p-core` の公開 API が変わる（`EndpointKey`、`attestation::verify`、
  `PeerConnection`）。0.x の semver では minor が破壊的変更なので、**workspace の版は
  0.11.0** に上げる（`RELEASING.md` の手順どおり）。**`isekai-sdk` は 0.2.0**。
- 層をまたぐ変更が続くので、リリースまでの間 `Publishable` が上位のクレートを
  「兄弟の公開版が古い」として skip し続けるのは想定どおり（#449）。
- **ディスク上の形式**（保存した ID、`PeerStore`、回転の状態、封印ファイル）はどれも版を
  持たせ、読みは後方互換、書きは一方向にする。古いビルドに戻すと読めない場合があることを
  リリースノートに書く。
- **粘着は遡及しない**: 更新した initiator は、相手ごとに初めて固定に成功した時点から粘着する。
- **検証は生成より先に配る**: initiator が読めない鍵の型に相手が回転すると、粘着した
  initiator はその相手を失う。新しい鍵の型は、まず検証だけを入れた版を配り、行き渡って
  から作る側（回転）を出す。ML-DSA-87 はこの順で入れた（§4 P4c）。

## 8. リスク

| リスク | 起きると | 抑え方 |
| --- | --- | --- |
| 分岐の誤検出 | 粘着と合わさって相手と繋がらなくなる | `key_log` を純関数にして網羅試験、Proxy とベクトルを共有 |
| 署名済みの言明を保存する前に落ちる | 公開した `next_digest` の鍵がどこにも無い | 「封印 → 言明の保存 → 公開」の順を状態機械で強制 |
| 再送で署名し直す | 同じ seq に 2 つの言明 = 分岐、initiator が拒否 | バイト列のまま再送（本書 §5.5）を型で強制する |
| 言明は配ったが Identity の差し替えが失敗 | 旧鍵を捨てると Identity に認証できなくなる | 手順 5 の失敗を状態として持ち、確定まで旧鍵を期限なしで保つ（P6）|
| 電源断で `rename` が消える | 耐久化したはずの新しい鍵が無い | `write_secret` で親ディレクトリも fsync（P4）|
| パスワードの紛失 | 継続が途切れる（再ペアリング）| 仕様が許容した失敗。UI で書き出しを促す |
| Argon2id の 1 秒がモバイルで重い・メモリ不足 | seq 1 を出せない | 端末で較正、メモリの下限を決める |
| Windows で 0600 が効かない | 封印ファイルが他ユーザーに読める | 暗号で守られている（強さはパスワード次第）。既知の限界として書く |
| aws-lc が Android / iOS で組めない | ML-DSA が出せない | D4 で早めに試す。pure Rust の代替 |
| 新しい鍵を書き出す前に Identity の差し替えが通る | Endpoint が恒久的に使えない | 耐久化してから呼ぶ、`key_history` で確かめる（P6）|

## 9. 対応表

| 要求 | フェーズ |
| --- | --- |
| #470 Target 1 — seq 1 は義務、時期、未発行の表示、ML-DSA へのコミット（SHOULD）| P4（ML-DSA へのコミットは P6 以降）|
| #470 Target 2 — 次の鍵のパスワード封印、Argon2id、AEAD、0600、書き出し、方法 2 | P4・P8（D3・D8）|
| #470 Target 3 — 回転の順序、バイト列のままの再送、全運び手まで保持 | P4 |
| #470 Target 4 — 回転と同時に言明を公開 | P4 |
| #470 Target 5 — 発行・更新のたびに言明 | P1（頭の鍵で署名）・P0（非推奨 GET の削除）|
| #470 Initiator 1 — 相手ごとの状態、ペアリング時の ID | P2（D6）|
| #470 Initiator 2 — `known_key_seq`、適用、分岐、即時の永続化 | P2 |
| #470 Initiator 3 — 頭へのピン、古い鍵の拒否 | P2 |
| #470 Initiator 4 — 粘着 | P2 |
| #470 Initiator 5 — 複数の運び手、Identity の定期取得、相手からの直接 | P2（併合）・P5・P7 |
| #470 Initiator 6 — QR ペアリング | P3・P8 |
| #470 Addendum 1 — 完全な ID のトークンでだけ公開 | P0 |
| #470 Addendum 2 — seq ≥ 2 に `prev_*` を付けない／受け入れない | P2（検証）・P4（作成）|
| Proxy 仕様 §13 の ISEKAI-link の項（頭と固定済みの記録、履歴の適用と分岐、粘着、Identity からの定期取得、次の鍵の生成と別保管、言明の作成、QR、暗号化保存と書き出し、owner 端末での保管、seq 1 と未発行の表示、言明の保存とバイト列のままの再送）| P2・P3・P4・P5・P8 |
| Identity 仕様 §4.5 段階 1（新規登録で ML-DSA-65）| P6 |
| Identity 仕様 §4.5 段階 2（ES256 の自動差し替え）| **D1 で読み替えが要る** |
