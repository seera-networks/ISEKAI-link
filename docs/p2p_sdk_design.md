# SDK の設計 — 7 群から面を決める

- status: 設計（§9 Q1 の答え）。**判断は 20 すべて決定済み**。
  **§7 の段は 1 / 2a / 2b / 2b′ / 2c / 3a / 3b / 4a / 4b / 5a / 5b / 6a / 6b
  —— すべて実装済み**
- version: 0.36
- 対象: `cbc6577`（`main`, v0.10.2）
- 前提:
  - `docs/p2p_sdk_surface_from_portal.md` §7 — **必要な面の 7 群**。本文書の入力
  - `docs/p2p_sdk_api_review.md` §9 — 決めるべき 7 問（Q1–Q7）
  - `docs/p2p_sdk_error_type.md` — **Q2 は実装済み**（`isekai_p2p_core::outcome`）。
    本文書はそれを前提に置き、再設計しない

## 0. この文書が決めること、決めないこと

**決めること**: 7 群それぞれを SDK の面に出すか、出すならどの形で出すか。
Q1（面の広さ）への答えを、群ごとの素案シグネチャとして置く。

**決めないこと**: もう無い。D14 が決まった（**B**、0.10 で実装）ので、
本文書の判断は尽きている（§6）。残りは作業である（§7）。

**0.5 で決まったこと**: D10 = A、D11 = A（どちらも推奨どおり）。
確定の過程で、**D10 の前提が 0.4 で書いたものより良いことが分かった**（§3.3）:
`ListenerSession` の 2 つはアプリ向けの競合する名前ではなく、**クレート自身の
シグナリングループが request/reply で使う配管**だった（`listener.rs:1416`, `:1419`）。
`portal-server` は生のクライアントを直叩きしており（`portal-server/src/main.rs:1240`,
`:1466`）、この 2 つは呼んでいない。畳む／残すの話ですらない。

**0.2 で決まったこと**: D1 = C、D2 = B、D3 = A（0.1 の推奨どおり）。
この 3 つは他の全部のシグネチャを決めるので先に確定させた（§2）。
確定の結果 **D9 が生まれ、D8 の選択肢が割れた**。

**0.3 で決まったこと**: D4 = A、D5 = A（確認が先）、D6 = A、D7 = C、
D8 = C1、D9 = A。いずれも推奨どおり。
確定の過程で**書き出すべきことが 3 つ**出た:

| | 何が出たか | どこ |
| --- | --- | --- |
| 1 | **D8 = C1 と D9 = A が噛み合っていなかった。** 「msquic を閉じるのはプロセスの持ち主」と「低位は facade に出さない」を素直に読むと、facade だけを使うアプリは終了処理ができない。D9 の「低位」の範囲をデータパスと bind の内部に限定し、`shutdown` / `drain` は約束する面に置くことにした | §3.7, §5 |
| 2 | **D6 は `portal-client-ffi` のシグネチャを変える。** 固定値 2 つが引数になるので、FFI の載せ替えと同時に出す（先に出すと FFI だけ 2 度変わる） | §3.5, §7 |
| 3 | **D7 は分類を 1 つ増やす。** 締め切り超過は下層に材料が無い唯一の失敗なので、下層を触らず SDK 側の読みとして足す | §3.7 |

**0.4 でレビューが正したこと**: 0.3 までの主張のうち、ツリーと食い違っていたもの。
決定（A/B/C の選択）は 1 つも覆らなかったが、**中身が 9 点動いた**。

| | 正したこと | どこ |
| --- | --- | --- |
| 1 | **締め切りの読みは既にある。** `Unreachable::Deadline { waited }`（`outcome.rs:110`）が「Nothing produces this yet」付きで存在し、締め切り超過は 8 種の **#8**。要るのは分類ではなく**作る側** | §3.7 |
| 2 | **8 メソッドに `list_grants` / `revoke_grant` は入らない。** 既に `ListenerSession` に包まれている（`listener.rs:678`, `:684`）。この 2 つにアクセサを足すのは素通しではない → **D10** | §3.3 |
| 3 | **`Made` は upsert の答えではない。** `(Grant, Made)` の 3 アーム enum で、`existed_before` は `Made::Existing` を意図的に非権威として扱う（#350 が避けた枯れの罠） | §3.3 |
| 4 | **D4 の継ぎ目は 2 つある。** `Auth0TokenSource` と `AssertionSource` の**両方が trait**。片方だけ出すと、もう片方の資格情報で自前のトークン源が入らない | §3.1 |
| 5 | **D6 の 2 つは `connect` の引数ではない。** どちらも `P2pConfig` のフィールドで、登録・enroll・トークン発行で消費される＝接続より前。出す場所は `Sdk::open` | §3.5 |
| 6 | **§3.4 の理由が事実ではなかった。** FFI 2 本は ticket も Provisioning Key も引き換えない。3 分岐は `portal-client` の 1 箇所だけ。残る理由は弱く、判断を立て直した → **D11** | §3.4 |
| 7 | **点検の三状態を潰していた。** `list_relays` の `Ok(None)`（近さで選ばない）と空一覧（登録無し）は別物で、`portal-client` は別の文を出す | §3.6 |
| 8 | **D9 の例が間違っていた。** `DatapathHook` に本番の利用者はいない（example とテストだけ）。`camera-core` が低位に留まる理由は QUIC 面 | §5 |
| 9 | **semver の道筋が書かれていなかった。** facade だけ `version.workspace` を使わない例外が要り、git-rev と submodule path 依存のため **crates.io には出せない** | §4.3 |

小さい訂正も同時に入れた: 4 概念の 4 つ目は「切る」（「ローカルポートを得て切る」ではない）、
点検の引用順、`paths()` / `observed()` は同期でよい理由（D3 は網に触るものの話）、
§7-5 は `portal-client-ffi` が自分のワークスペースと lock を持つこと。

**0.6 で実装が正したこと**: 素案 1 点 —— `Sdk::open` は `P2pConfig` 1 つを取り、
`async` でも `Result` でもない（§3.1）。

**0.7 — semver が形を決めた 3 点**（段 1 のレビューで出た）。D2 = B が「facade が
約束する」と決めた以上、**後から足せないものを先に置く**必要がある:

- `Deadlines` は `#[non_exhaustive]`。段 2 以降が 3 つ目の締め切りを足したとき、
  構造体リテラルを書いた利用者が壊れる＝major を強いられるのを避ける。
  外からは `Deadlines::default().with_redeem(..)` で組む。
- `close` は `bool` を返す。「時間内に終わったか」は呼び出し側の判断で、
  `shutdown` / `drain` が `bool` を返すのと同じ理由である（終わらなかった drain は
  リレーのリースを予約したまま残す）。戻り値を後から足すのも破壊的変更になる。
- `tokio` は dev-dependency だけ。facade のビルドにランタイムは要らないので、
  利用者が facade 経由でランタイムを引き込むことはない。

**CI の穴も段 1 で塞いだ**: 新クレートを建てるジョブが無く、`isekai-p2p` の
再輸出が変わっても気付けない状態だった（CI の cargo 呼び出しは全部 `-p` 指定）。
`migration-spike.yml` のテストに `-p isekai-sdk` を足し、両トリガーの
`paths:` に `rust/isekai-sdk/**` を入れた（closure チェックは通る —— facade の
依存は `isekai-p2p` の部分集合）。

**0.10 — D14 = B が実装で見つけたもの**。`issue_endpoint_token` は
`Result<EndpointToken, TokenError>` になった（`isekai-p2p/src/token.rs`）。腕は 3 つ
で、素案の 2 つに**局所的な矛盾**が加わった —— 同じ `Credential` が別の鍵の登録を
既に使っている場合で、これは `anyhow::bail!` が 2 箇所にあった。読みは
`TokenError::outcome()`（`Identity` は `Outcome::of_identity`、`Credential` は
`Reauthenticate`、`Mismatched` は `Rejected`）。

**そして 2b が 1 箇所取りこぼしていた**。`enrollment::issue` は
`.map_err(explain_membership_refusal)?` を残していて、この関数が返すのは
`anyhow::Error`、`IdentityError::Transport` は `#[from] anyhow::Error` —— つまり
**`403` が「Transport」の腕に入り、ネットワーク障害（`Unreachable`）として
読まれていた**。2b が型を変えた時点で静かにそうなった（本体は 1 行も動かして
いないのに、意味が動いた）。助言は**印字する側**（`portal-client`）で付け直し、
`explain_membership_refusal` は「報告側で呼ぶもの」と文書化した。
`a_wrapped_refusal_loses_its_status` が罠を固定している。

**`{:#}` の罠は型を足すたびに付いてくる**（#386 と同じもの）: `TokenError` の
`Display` はこの層が足す 1 文だけなので、サーバの答え（状態・本文・原因）は
`anyhow::Error` 経由でしか出ない。更新ループの 3 つの報告と
`token_flow` のテストはそう直した。

**既決として扱うもの**（再提案しない）:

| 事項 | どこで決着したか |
| --- | --- |
| エラーの型（Q2） | `Outcome` / `Reading` として実装（#345, #347, #349） |
| upsert と台帳の所在 | `isekai_p2p::grants` へ（#350）。方針調停は app のまま |
| 一覧行の binding 種別 | `Bound` / `bound_to`（#352） |
| `ttl` の名前付け | #356 |
| 計測の駆動 | 自動。駆動の面は要らない（surface §5） |

残っている小さな未決は 1 つだけ: **revoke 系 3 ルートの `Reading` が食い違っている**
（surface §4.3, §10-1）。§3.3 で扱う。

## 1. 入力の要約 — 7 群と、本文書の扱い

| # | 群 | 現状の所在 | 不足しているもの | 本文書の扱い |
| --- | --- | --- | --- | --- |
| 1 | 身元 | `isekai-p2p`（`Credential`, `P2pConfig`, `issue_endpoint_token`） | — | **入口にする**（§3.1） |
| 2 | 自分の棚卸し | `isekai-p2p`（`endpoints`, `membership`, `enrollment`） | FFI に出ていない | **群ごとのアクセサ**（§3.2） |
| 3 | アクセスを与える | 再輸出された `ProxyClient` の 8 メソッド | 意味論は入った。残りは `Reading` 1 件 | **アクセサ＋既存の意味論**（§3.3） |
| 4 | アクセスを受け取る | `isekai-p2p`（3 つの redeem） | 入口が 3 つに割れている | **1 つ足す**（§3.4） |
| 5 | 繋ぐ | `isekai-p2p`（2 つの Session） | 転送は app。ポート面は FFI だけが持つ | **2 段で出す**（§3.5） |
| 6 | 点検 | `relay_rtt`, `legs()`, `observed_address()` | 低位すぎる | **要約を足す**（§3.6） |
| 7 | 寿命と締め切り | 終了は `drain`/`shutdown_msquic`。締め切りは FFI だけ | 下に面が無い | **ハンドルに持たせる**（§3.7） |

## 2. 先に決めた 3 つ — 決定済み（0.2）

この 3 つは他の全部のシグネチャを決めてしまうので先に確定させた。
選択肢の表は**なぜそれを選ばなかったか**の記録として残す。

### D1 — ハンドルの所有（Q4）

msquic の registration はプロセス全体に 1 つ
（`static REGISTRATION`、`isekai-p2p-core/src/transport.rs:441`）で、
今は「1 プロセスに 2 つ独立したスタック」が作れない（api_review §5.1）。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 現状維持。関数とセッション型を並べ、状態はプロセス全体 | 変更ゼロ | 面に入口が無い。テストが直列化する |
| B | `Sdk` ハンドルに全部閉じる。registration もハンドルごと | 1 プロセス複数インスタンス | msquic 側の作り直しが必要。今の利用者に要求が無い |
| C | ハンドルを入口にするが、registration は内部で共有のまま | 入口が 1 つになる。FFI 2 本が同居できる | 複数インスタンスは「独立」ではない |

**決定: C。** B を求めている利用者が今いない（portal も camera も 1 プロセス 1 スタック）
一方、入口が無いことは 7 群すべてのシグネチャに効く。C なら
`Sdk::open(credential, config)` が第一引数を吸収し、B へ上げる道も塞がない。

**この決定が確定させたもの**: 7 群すべての第一引数は `Sdk` ハンドル。
§3 の素案はすべてこの形になっている。

**この決定が作った制約**: ハンドルは複数あり得るのに registration は 1 つなので、
**`close()` が 1 つのハンドルのために msquic を閉じてはいけない**。
D8（§3.7）の選択肢はこれを前提に読む必要がある。「独立したインスタンス」ではない、
というのは面の説明にも書く — `Sdk` を 2 つ持っても設定は 2 つだが下は 1 つである。

### D2 — 2 クレートをどう見せるか

今は `isekai-p2p`（編成）と `isekai-p2p-core`（部品）が両方公開で、
`isekai_p2p::agent` が core を三段目で再輸出している（`lib.rs:71`）。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 現状維持 | 変更ゼロ | 外から見て面が 2 つある。`agent` は名前が内容と合っていない |
| B | facade クレート 1 本（`isekai-sdk`）を足し、2 クレートは内部扱い | semver を引ける（D7）。面が 1 つ | クレートが 1 つ増える |
| C | `isekai-p2p` を facade にし、core は `isekai_p2p::low` に改名して出す | クレートは増えない | 編成と facade が同じクレートに混ざる |

**決定: B。** 理由は semver（§4.3）と同じで、**外に出す面と内部の面に別の寿命を
与えたい**。`agent` という名前は「agent モード」と無関係なのに core の窓になっていて、
置き換えの機会でもある。

**この決定が確定させたもの**:

- **新しいクレート 1 本**（仮に `isekai-sdk`）。中身は再輸出と、§3 で「足す」と
  書いたものだけ。`isekai-p2p` と `isekai-p2p-core` からコードは動かさない。
- **semver を約束するのは facade だけ**（§4.3）。内部 2 クレートはワークスペース版の
  まま（今は v0.10.2）で、約束の対象外である。
- **`isekai_p2p::agent` は残す**。repo 内の利用者（`portal-core`, `camera-core`）は
  今これを通して core を見ており、facade へ載せ替えるまでは窓が要る。
  載せ替えが済んだ時点で畳めるかどうかは、そのときの参照数で決まる。

**この決定が作った問い**: 低位の面を facade が再輸出するか — **D9**（§5）。

### D3 — 非同期の形

| | 選択肢 | |
| --- | --- | --- |
| A | async Rust のまま。FFI 側で blocking に被せる（今の 2 本がやっている） | **決定** |
| B | SDK 自体を blocking にし、内部でランタイムを持つ | |

**決定: A。** Rust 利用者（`portal-core`, `camera-core`）は async のまま使っていて、
blocking にすると両方が損をする。FFI の blocking は既に 2 本で書かれている。

**この決定が確定させたもの**: facade のメソッドは `async fn`。
ランタイムは利用側のもので、SDK は作らない（api_review §5.1 の「tokio 必須」は
前提として残り、面にも書く）。

## 3. 群ごとの面

素案のシグネチャは**形を見るためのもの**で、名前は確定ではない。
第一引数が `Sdk` ハンドルであること（D1 = C）と、`async fn` であること（D3 = A）、
置き場所が facade クレートであること（D2 = B）は確定している。

### 3.1 身元 — 入口

```rust
let sdk = Sdk::open(P2pConfig { credential, key, device_name, narrowing, .. });
```

`Credential` と `P2pConfig` は既にある。サインインの扱いだけ判断が要る。

**0.6 で素案を正した**（実装で分かった 1 点）: 0.5 までは
`Sdk::open(Credential::auth0(..), P2pConfig { .. }).await?` と書いていたが、
**`P2pConfig` は `credential` をフィールドに持つ**（`isekai-p2p/src/config.rs:31`）。
資格情報を二重に渡す形だった。そして `open` は**網に触らない**ので
`async` でも `Result` でもない —— 最初の呼び出しがスタックを開き、
到達できない設定もそこで報告される。呼び出し側がまだ再試行するものを
持っていない時点で失敗を返しても何もできない。

これは D6 = A の置き場所の裏付けにもなっている: `device_name` と `narrowing` は
`open` が受け取る同じ `P2pConfig` のフィールドである。

**D4 — サインインを SDK が駆動するか**

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | トークン源を受け取るだけ（`AssertionSource` / `Auth0TokenSource`、今の形） | UI が面に入らない | device-code の 3 状態を各利用者が書く |
| B | SDK が device-code を駆動し、状態を通知で出す | 利用者が書く量が減る | 面に UI の都合が入る。`--login` が 10 分待つ経路を SDK が持つ |

**決定: A。** `portal-client` の `--login` は人がブラウザを開く前提で、
そこは app の領分である。ただし §4.2 の通知を使って **B を後から足せる**ようにしておく。

**この決定が確定させたもの**: facade は **2 つの trait を両方出す**。
`Auth0TokenSource`（`isekai-p2p/src/auth.rs:25`）が §3.1 の素案
`Credential::auth0(..)` の継ぎ目で、`AssertionSource`（同 `:52`）が無人
ワークロード（`Credential::Enrollment`）側の継ぎ目である。**どちらも trait** で、
具体の実装は `StaticAuth0Token`（同 `:355`）。片方だけ出すと、出さなかった側の
資格情報で自分のトークン源を持ち込めない —— A を選んだ意味が半分消える。

### 3.2 自分の棚卸し — 群ごとのアクセサ

```rust
sdk.endpoints().list().await?;          // endpoints::list
sdk.endpoints().revoke(id, reason).await?;
sdk.enrollment_keys().issue(spec).await?;
sdk.me().await?;                        // membership::me
```

面は全部ある。足すのは**グルーピングだけ**で、意味論は足さない
（surface §4.3 の「素通しは足さない」をここでも守る）。
462 の公開アイテムを 1 つの名前空間に並べないための措置である。

**D10 — `list_grants` / `revoke_grant` はどちらの名前で出すか**

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | facade のアクセサを唯一の名前にし、`ListenerSession` の 2 つは repo 内の利用者が載せ替わるまで残す | 読みが 1 つ（`Outcome`）に揃う | 載せ替えまで 2 つの名前が同居する |
| B | `ListenerSession` の 2 つをそのまま面にし、アクセサには出さない | 名前は増えない | `grants()` が create と list で非対称になる。`anyhow` の読みが面に出る |

**決定: A。** `ListenerSession` 版は `anyhow::Result` を返していて、
`Outcome` を前提にした SDK の読みとは合わない（`error_type.md` が
「読みと原因は両方要る」と書いた形になっていない）。

**前提が 0.4 より素直だった**（0.5 で確認）: `ListenerSession` の 2 つは
**アプリ向けの競合する名前ではない**。クレート自身のシグナリングループが
request/reply で呼ぶ配管で（`isekai-p2p/src/listener.rs:1416`, `:1419`）、
`camera-server` はコマンドチャネル越しにそこへ届いている
（`camera-server/src/main.rs:872`, `:1356`）。一方 `portal-server` は
生のクライアントを直叩きしていて（`portal-server/src/main.rs:1240`, `:1466`）、
この 2 つは呼んでいない。

したがって A は「2 つの名前のうち片方を選ぶ」ではなく、**facade のアクセサは
`ProxyClient` を直接呼び、`anyhow` を継がない**という一行に落ちる。
`ListenerSession` の 2 つはそのまま配管として残る。

**upsert の答えを `Made` で出してはいけない。** `create_grant` が返すのは
`(Grant, Made)` で、`Made` は `Fresh` / `Existing` / `Unknown` の
3 アーム（`proxy.rs:582`）。upsert の判定は `grants::existed_before`
（`isekai-p2p/src/grants.rs:67`）であり、その doc が **`Made::Existing` は
権威ではない**と明記している —— プロキシが新規作成にも `200` を返すなら、
自分が作った Grant まで `theirs` に入って誰も更新せず、短い TTL で枯れる。
facade が `Made` を upsert の答えとして見せると、#350 が避けたその罠が戻る。
出すのは `existed_before` / `already_existed` の読みである。

### 3.3 アクセスを与える — 同じ 8 メソッドを群に分ける

surface §4 が数えた 8 つは、**`isekai-p2p` に面が無い**ものである:
`create_grant` / `create_ticket` / `create_provisioning_key`、
`list_tickets` / `list_provisioning_keys` / `provisioning_redemptions`、
`revoke_ticket` / `revoke_provisioning_key`（`proxy.rs:1965`–`:2189`）。

**`list_grants` と `revoke_grant` はこの 8 つに入らない。** 既に
`ListenerSession` に包まれていて（`isekai-p2p/src/listener.rs:678`, `:684`）、
戻りは `anyhow::Result` である。したがってこの 2 つにアクセサを足すのは
**素通しのグルーピングではなく、読みの違う 2 つ目の名前を増やす**ことになる
（surface §4.3 がまさに警戒した形）。→ **D10**。

```rust
sdk.grants().create(spec).await?;       // (Grant, Made) — Made は 3 アームの enum
sdk.grants().list().await?;
sdk.tickets().revoke(id).await?;
sdk.provisioning_keys().redemptions(id).await?;
```

**D5 — revoke の `Reading` を揃えるか**

3 つの revoke が `409` の読みで食い違っている（surface §4.3）。
`Reading` を揃えないと、SDK の利用者は「取り消し済み」と「取り消せなかった」を
ルートごとに違う規則で読むことになる。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 揃えてから出す | 利用者が 1 つの規則で読める | 到達可能性が未確認のまま揃えると、起きていない取り消しを報告する側に倒れ得る |
| B | 現状のまま出し、ルート差を文書化する | 嘘をつかない | 面としては不揃い |

**決定: A、ただし先に到達可能性の確認。** `error_type.md` §0-4 が同じ罠を踏んでいる
（`not_found` と `conflict` を分けた理由がそれ）。確認できないルートは B に落とす。

**この決定が課した順序と制約**:

1. まず 3 ルートの `409` が**到達可能か**を確かめる。到達不能なら、そのルートの
   `Reading` は何を書いても観測されないので、揃えるのは自由である。
2. 到達可能で意味が違うなら、**揃える向きは厳しい側**。`409` を「もう済んだ」と
   読む方へ寄せると、`portal-server` が**起きていない取り消しを台帳から落とす**
   （`error_type.md` §0-5 がまさにそれを防いだ箇所）。
3. 確認できないルートは B（差を文書化）に落とし、揃った分だけ面に出す。

### 3.4 アクセスを受け取る — 入口を 1 つ足す

今は `pair_with_code` / `redeem_ticket` / `redeem_provisioning_key` の 3 つで、
利用者は文字列を見て**どれを呼ぶか自分で決めている**。判別の材料は既に面にある:
`secret_prefix`（`proxy.rs:1292`）と 4 つの接頭辞（`TICKET_PREFIX`,
`TICKET_TRANSFER_PREFIX`, `PROVISIONING_KEY_PREFIX`, `ENROLLMENT_KEY_PREFIX`）。

**0.3 が書いていた理由は事実ではなかった**（0.4 で訂正）。「判別規則が app 側に
2 つ複製されている」と書いたが、**FFI 2 本はどちらも ticket も Provisioning Key も
引き換えない** —— `pair_with_code` だけで、やっているのはペアリングコードの
正規化である（`portal-client-ffi/src/lib.rs:205`,
`isekai-client-ffi/src/lib.rs:727`）。3 分岐が実在するのは 1 箇所、
`portal-client/src/main.rs:743`, `:1258`（`what_it_is`）だけである。

残る理由は弱い: **面に dispatch が無い**こと —— 材料は公開されているのに、
「この文字列を引き換える」1 本が無いので、SDK の利用者は `what_it_is` 相当を
自分で書く。足すなら **Enrollment Key を弾く**必要もある（引き換えられない
ものが 4 つ目の接頭辞として存在する）。→ **D11**。

```rust
sdk.redeem(input).await?;   // 既存 3 つは残す
```

**D11 — `redeem` 1 本を足すか**

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 足す（3 つは残す）。Enrollment Key は弾く | QR の 1 本を扱う経路が面にある。`what_it_is` 相当を各自が書かなくて済む | 5 つ目の名前。重複の除去にはならない（複製は無かった） |
| B | 足さない。`secret_prefix` で各自が分ける | 面が増えない | 分岐が利用者ごとに増える。弾くべき 4 つ目を各自が思い出す必要がある |

**決定: A。** 理由は 0.3 が書いたものより弱いが、`portal-client` が実際に
`secret_prefix` + `what_it_is` を書いている以上、**2 人目の利用者も同じものを書く**。
ただし「重複を消す」ではなく「dispatch を面に置く」と理由を言い直す。

**この決定が確定させたもの**:

- **弾き方も面の一部。** Enrollment Key は 4 つ目の接頭辞として実在し、
  引き換えられない。`redeem` はそれを**何だったか言って断る**必要がある
  （`portal-client` の `what_it_is` が今やっている仕事、`main.rs:1258`）。
  「不正な文字列」と区別できないと、利用者は enroll 側に回す判断ができない。
- **読みは `Outcome` に乗せる。** 弾くのは失敗だが*再試行で直らない*ので、
  `Reading` の `fixable`（直して出し直せる）側に置く —— 待っても変わらない
  `Busy` ではない。`error_type.md` §0-3 が 2 つの指示を 1 本のリストで
  言えないと書いた、まさにその区別である。

### 3.5 繋ぐ — 2 段で出す

FFI 2 本が収斂した 4 概念は「**鍵を作る / 相手と繋がる / ローカルポートを得る /
切る**」で（api_review §3.3）、3 つ目と 4 つ目がこの群にあたる。一方 `camera-core` は QUIC のストリームとデータグラムを
直接使う。どちらも実在する利用で、同じ面では収まらない。

```rust
// 段 1: ポート面（FFI 2 本が欲しがる形）
let fwd = sdk.connect(peer).forward_to(local_addr).await?;   // 掛け側
let srv = sdk.listen().map(capability, local_addr).await?;   // 受け側
// 段 2: QUIC 面（camera-core が使う形）
let session = sdk.connect(peer).session().await?;            // InitiatorSession
```

**D6 — `Narrowing` と `device_name` を面に出すか**

`portal-client-ffi` は `narrowing: Default::default()`（上限のまま）と
`device_name: "portal-client-android"` を固定している
（`portal-client-ffi/src/lib.rs:141`, `:144`）。これは面が無いのではなく、
**FFI が通していない**だけ（surface §6）。

| | 選択肢 | |
| --- | --- | --- |
| A | 利用者が与えられるようにする | **決定**。固定値はアプリの決定であって SDK の既定ではない |
| B | 既定のまま隠す | |

**どこに出すか（0.4 で訂正）**: `connect` の引数ではない。両方とも `P2pConfig` の
フィールドで、**接続より前**に消費される —— `device_name` は登録と enroll
（`isekai-p2p/src/config.rs:367`, `:588`）、`narrowing` はトークン発行
（同 `:318`, `:419`）。§3.1 が `P2pConfig` を `Sdk::open` に渡しているので、
**出す場所はそこ**で足りる。`connect` ごとの引数にすると、呼び出しごとに
トークンを再発行する話になってしまう。

**段取り**: `portal-client-ffi` の固定値 2 つは `build_p2p_config`
（`portal-client-ffi/src/lib.rs:141`, `:144`）にあり、これは `pair_with_code`
（`:191`）と `connect`（`:448`）の**両方**に効く。したがって動くのは
`connect` のシグネチャ 1 本ではなく FFI の設定の形で、§7 の載せ替えと
**同時に**出す。先に出すと FFI だけが 2 度変わる。

### 3.6 点検 — 要約を足し、低位は `low` に残す（§10-3 への答え）

portal が実際に使っているのは `relay_rtt::measure` /
`list_relays` / `measure` / `observe_families`
（`portal-client/src/main.rs:1133`, `:1147`, `:1157` — この順）。
返るのは `RelayRttSample` と `FamilyObservation` で、どちらも測定器の語彙である。

```rust
sdk.inspect().relays().await?;   // Option<Vec<RelayView>> — None は「近さで選ばない」
sdk.inspect().paths()?;          // Paths { carrying: PathView, reserve: Vec<PathView> }
sdk.inspect().observed()?;       // ObservedAddresses（既存の型）
```

**三状態を潰さないこと**（0.4 で訂正）: `list_relays` は
`Ok(None)`（このプロキシは近さでリレーを選ばない）と**空の一覧**（登録リレーが無い）を
区別し、`portal-client` はそれぞれ別の文を出す（`main.rs:1133`–`:1144`）。
要約が `Vec` 1 本だとこの区別が消えるので、`Option<Vec<_>>` のまま出す。

**同期で読めるものは同期**（D3 との整合）: D3 = A が言う `async fn` は
**網に触るもの**である。`paths()` と `observed()` は手元の状態を読むだけなので
同期でよく、`relays()` は測るので `async`。

**この文書の決定: 要約を足し、低位の型は消さない。** `ProbeOptions` の調整は面に残す
（surface §5 が「要るのは読む面と `ProbeOptions`」と書いている）。
`legs()` や `FamilyProbe` は `low` 側に置き、要約で足りない利用者だけが降りる。

`PathView` は v0.10.2 で入った `path_preference` の状態
（運んでいる 1 本と予備）をそのまま読めばよく、新しい概念は要らない。

### 3.7 寿命と締め切り — ハンドルに持たせる

**D7 — 締め切りの所在（Q3）**

下に面が一つも無く、FFI が各自で被せている:
`APP_PAIR_DEADLINE` = 30 s、`APP_CONNECT_DEADLINE` = 60 s
（`portal-client-ffi/src/lib.rs:165`, `:268`）。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 利用側が被せる（現状） | SDK が時間の判断をしない | 面に現れないので、新しい利用者は締め切り無しで書く |
| B | 全メソッドが `deadline` 引数を取る | 明示的 | 引数が全部に増える |
| C | ハンドルが既定を持ち、呼び出しごとに上書きできる | 既定が面に現れ、上書きもできる | 既定値を決めなければならない |

**決定: C。既定は FFI の 2 値をそのまま出発点にする** —— 唯一「人が待つ時間」から
決められた実測値であり、作り直す理由が無い。

**この決定が確定させたもの**:

- `Sdk::open` が既定を受け取る（`Deadlines { pair: 30s, connect: 60s, .. }`）。
- 締め切りがかかるのは**要求と応答**であって、セッションの寿命ではない。
  待受けや通知の購読に締め切りは無く、終わらせ方は `close()`（D8）と
  キャンセルである。ここを混ぜると「接続が 60 秒で切れる SDK」になる。
- 締め切り超過は `Outcome` に材料が無い唯一の失敗（surface §9）なので、
  **読みは既にある**: `Unreachable::Deadline { waited }`
  （`isekai-p2p-core/src/outcome.rs:110`）。その doc が「**Nothing produces this
  yet**」と書いているとおり、足りないのは分類ではなく**それを作る側**である。
  締め切りは `error_classification.md` の 8 種の **#8** で（同 §5 の表、材料「なし」）、
  9 つ目を足す話ではない。facade が自分の締め切りで `Deadline` を作る。

**D8 — 終了順序（api_review §5.2）**

`drain_msquic` は成否にかかわらず registration をリークし、
`shutdown_msquic` は排出できたときだけ閉じる（`transport.rs:467`, `:500`）。
正しい順序は今、利用側の責任である。

**D1 = C が制約を 1 つ足した。** ハンドルは複数あり得るのに registration は
プロセスに 1 つなので、`close()` が `shutdown_msquic` をそのまま呼ぶと
**他のハンドルの下を抜く**。選択肢はその前提で読む。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 文書化するだけ（現状） | 変更ゼロ | 正しい順序が面に現れない |
| B | `Drop` でやる | 呼び忘れが無い | **不可**。async で待てない |
| C1 | `sdk.close(timeout).await` はこのハンドルのセッションだけ閉じる。msquic は閉じない | 複数ハンドルで安全 | プロセス終了時に別途 `shutdown_msquic` が要る（今と同じ） |
| C2 | `close()` が最後のハンドルのときだけ `shutdown_msquic` を呼ぶ（参照計数） | 呼び出し側が順序を知らなくて済む | 参照計数が facade の責務になる。`drain` の「リークして去る」経路と噛み合わせが要る |

**決定: C1。** `drain_msquic` は成否にかかわらず registration をリークする設計で
（プロセスを去る経路のため）、その判断は**プロセスの持ち主のもの**である。
facade が参照計数で代行すると、ライブラリが「プロセスを終える」判断に入り込む。
C2 は「SDK が 1 つしか無い」前提のアプリには便利だが、それは D1 = B を選んだ世界の
利便性で、ここでは買わない。

**この決定と D9 = A の整合（見落としかけた点）**: C1 は「msquic を閉じるのは
プロセスの持ち主」と言っているのに、D9 = A は「低位の面は facade に出さない」と
言っている。`shutdown_msquic` / `drain_msquic` は今 `isekai_p2p::agent` 経由でしか
届かないので、**両方を素直に読むと facade だけを使うアプリは終了処理ができない**。

したがって **D9 の「低位」はデータパスと bind の内部を指し、プロセスの寿命は
含まない**。`isekai_sdk::{shutdown, drain}` は約束する面の側に置く —— 利用者が
守るべき契約（api_review §5.2）であって、覗き込む配管ではない。

### 3.8 段 2 に埋まっていた 2 つの判断

§7 段 2 は「素通しのグルーピングだけなので機械的に進む」と書いてあり、
発行側（§3.3）についてはそのとおりだった。棚卸し側（§3.2）と、
どちらにも必要な**資格の受け渡し**に、判断が 2 つ残っていた。

**D12 — 棚卸し側の読みをどうするか**

発行側は `ProxyClient` 直叩きで `Result<_, ProxyError>` になり、D10 = A の
「`anyhow` を継がない」がそのまま通る。棚卸し側は下が `anyhow::Result` を返す
（`isekai-p2p/src/endpoints.rs:43`, `:54`, `:74`、`enrollment` と `membership` も同様）。
素通しで包むと、**D10 = A でまさに避けた「`anyhow` の読みが面に出る」状態**が
棚卸し側に入り、面の中で読みが 2 種類になる。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 下に合わせて `anyhow::Result` を出す | 実装ゼロ | 面の約束に「この失敗は分類できない」が入る。あとで変えると破壊的変更 |
| B | facade が `IdentityClient` を直接呼ぶ | 読みが揃う | **今は不可能** —— `IdentityClient` も `HttpsTransport` も `isekai-p2p` から再輸出されていない。出すには facade のために下の面を広げることになり、facade を作った理由と逆 |
| C | `isekai-p2p` の棚卸し 3 モジュールを型付きの失敗に変え、facade はそれを通す | 読みが揃い、**今の利用者（`portal-server` / `portal-client`）も分類できるようになる** | 段 2 より大きい。アプリの呼び出し側を動かす |

**決定: C、ただし段 2 とは別の段で（実装済み）。** `error_classification.md` が「材料は下にあり、
失われているのは上の 2 層」と書いたその上の層がここで、`IdentityError` は既に
型として存在する（`agent` で再輸出済み）。A は semver を約束するクレートに
**「分類できない」を焼き込む**ので、段 1 のレビューで 3 つ直したのと同じ罠である。

したがって段 2 は**発行側だけ**にし（読みは既に正しい）、棚卸し側は C を入れた後に
続ける。これは §7 の順の組み替えであって、新しい作業ではない。

**D13 — Endpoint トークンを誰がいつ取るか**

発行側のアクセサは `ProxyClient` を要し、それには Endpoint トークンが要る
（`proxy_client(&cfg, endpoint_token)`）。今の利用者は全員 **コマンドごとに
1 回発行**している（`portal-server/src/main.rs:723`, `:1461`,
`portal-client/src/main.rs:1130`）。CLI は一発実行なのでそれで足りる。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | 呼び出しごとに発行（CLI と同じ） | 状態を持たない。常に新鮮 | 発行側の呼び出し 1 回ごとに Identity API への往復。一覧を定期更新する UI がそれを叩き続ける |
| B | ハンドルが持ち、期限が近づいたら取り直す | 往復はトークンの寿命ごとに 1 回 | facade が状態と方針を持つ。`Sdk` は `Clone` なので共有（`Arc<Mutex<_>>`）になる |
| C | 呼び出し側がトークンを渡す | 方針が面に出ない | SDK が吸収すべきものを呼び出し側に返す |

**決定: B。** 余裕値には先例があり、発明しなくてよい:
`auth0.rs:57` の `REFRESH_MARGIN = 60s` と `is_stale()`（`now + margin >= expires_at`）が
Auth0 トークンに対して同じ判断をしている。`EndpointToken` は `expires_in` を
持っているので、同じ形がそのまま書ける。A は CLI が一発実行だから成立している
形で、SDK は一発実行ではない。

共有になることは `close` の doc が既に言っている（クローンは所有物を共有する）ので、
面の説明と矛盾しない。

### 3.9 2b が実際に見つけたもの、と残った 1 つ

**2b は 8 シグネチャの入れ替えで済んだ。** `endpoints` / `enrollment` /
`membership` の 8 関数を `anyhow::Result<T>` から `Result<T, IdentityError>` に
変え、本体は 1 行も動かしていない —— `IdentityError::Transport` が
`#[from] anyhow::Error` なので、`MasqueH3Transport::connect(..)?` の `?` も
そのまま通る。

**壊れた呼び出し側は 1 箇所、しかもそれが D12 = C の価値そのものだった。**
`portal-core/src/agent.rs:279` の `not_found` は `anyhow::Error` を受け取り、
`chain()` を歩いて `IdentityError` に downcast してから
`Outcome::of_identity` を読んでいた。型が通るようになったので、鎖を歩く部分が
消えて述語が読みそのものになった。**他のアプリ呼び出し側は 1 行も変えていない**
（`IdentityError` は `std::error::Error` なので `?` と `with_context` がそのまま
効く）。

**D14 — トークン発行の読みをどうするか**

発行側のアクセサ（§3.3）は `ProxyClient` を要し、それには Endpoint トークンが
要る（D13 = B）。ところが `issue_endpoint_token` は今も `anyhow::Result` で、
**しかもその失敗には Identity API のものではないものが混ざっている** ——
「現在の Auth0 トークンが取れなかった」（`config.rs` の `issue`）。
`IdentityError` に押し込むと `Transport` の腕に入り、ネットワークの失敗として
読まれる。それは「資格情報を取り直せ」という指示を捨てる誤読である。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | `anyhow` のまま。facade のアクセサがそれを返す | 実装ゼロ | D10 / D12 で避けた `anyhow` が、よりによって**入口**に出る |
| B | `issue_endpoint_token` に型付きの失敗を与える（`Identity(IdentityError)` ＋ 資格情報の腕）。読みは `Outcome` | 面の読みが 1 種類に揃う。`portal-*` も分類できる | `isekai-p2p` に小さな型が 1 つ増える |
| C | facade が自分のエラー型を作って畳む | 下を触らない | facade が意味論を持つ＝「素通しだけ」を破る。約束する面に新しい語彙が増える |

**決定 B**（0.10 で実装）。D12 = C と同じ理屈（失われている場所で直す）であり、
**`Outcome` に足した腕は無い**: `Reauthenticate { explain }` が既にあり
（`outcome.rs` の `Outcome`）、「資格情報を取り直せ」はまさにその腕である。
読みの関数は `isekai-p2p` 側に置いた（core は `isekai-p2p` の型を知らないので、
`Outcome::of_*` には入れられない）。

**実装が足した 3 つ目の腕。** 素案は 2 腕（`Identity` ＋ 資格情報）だったが、
`config.rs` には `anyhow::bail!` が 2 箇所あった —— 同じ `Credential` が別の鍵の
登録を既に使っている場合で、これは**サーバに何も訊いていない**局所的な矛盾である。
`Mismatched` として分け、読みは `Rejected`（「要求が成り立たなかった。状態は
動いていない」＝鍵ごとに `Credential` を与えれば直る）にした。`Refused` では
ない: 「認可が断った」とは、規則が引かれたという主張だからである。

**`Reauthenticate` は資格情報の失敗すべてに付く。** `Auth0TokenSource` /
`AssertionSource` は `anyhow::Error` で答える trait なので、「更新を断られた」と
「認可サーバが答えなかった」は同じ形で届く。2 つの誤読のうち安全なのはこちら
である —— どちらでも動けるのは source を持っている側だけで、本当に「入り直せ」
である場合、app の source は既に自分のサインイン状態を印している
（`auth0::RefreshingAuth0Token`）。`Unreachable` と読めば、終わったセッションに
待ち続けろと言うことになる。

**消えたのは鎖歩きである。** `already_registered` は `downcast_ref` を捨てて腕を
見るだけになり（D12 が `portal-core` でしたのと同じ）、`is_permanent` は
`error.outcome()` が `Refused` かを見るだけになった。資格情報の腕は意図的に
「恒久」ではない（source が次の周で渡せることがある）。

**ただし core に 1 つメソッドが増えた（レビューが出した）。** `of_identity` は
`explain` を**サーバの答えだけ**から作る。だから助言（どの鍵か、どの
Enrollment Key のファイルか、ゲスト期間が終わったのか）を付けた `Identity` の腕を
`outcome()` に通すと、**その助言が落ちていた** —— `Credential` と `Mismatched` は
自分の言葉を `Outcome` に載せるので、面として非対称でもあった。
`Outcome::with_context(said)` を core に足して両方を保つ（順序は `anyhow` の
context と同じく外側が先）。`Unreachable::Deadline` は言葉を持たないので素通し
する —— 答えを読む関数はどちらも `Transport` しか作らないので、到達しない。

**`{:#}` の罠は 3 件目に出た。** `portal-client-ffi/src/lib.rs` の
`PortalError::Pair(format!("{e:#}"))` —— **別ワークスペースなのでビルドは通り、
言葉だけが消える**。Android で `register: true` の組み立てが `403` や `429` を
受けたとき、Kotlin 側に届くのは `"could not issue an Endpoint Token"` だけに
なっていた。型付きのエラーを入れるたびにこの罠が付いてくるので、
**鎖が欲しければ `anyhow::Error::from(e)` を通す**という規則を、その呼び出し側の
コメントにも書いた（同じファイルの他の `{e:#}` は `anyhow::Result` が相手なので
正しい、という判別も併せて）。

### 3.10 段 2a を書いて立った判断 — アクセサ 1 本が 2 層を跨ぐ

**D15 — 発行側アクセサの失敗の型**

`sdk.tickets().list()` は 2 つの理由で失敗する: Endpoint トークンが取れない
（`TokenError`）と、プロキシが断った／届かない（`ProxyError`）。`proxy_client`
は接続構築で `anyhow::Result` を返すので、ここも素通しにすると facade が
`anyhow` を継ぐ。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| A | `ProxyError` 1 本に畳む（トークン失敗を `Transport` 腕へ） | 型が 1 つ | **D14 が取り除いた誤読そのもの**。「資格情報を取り直せ」が `Unreachable` になる |
| B | `SdkError { Token, Proxy { source, reading } }` ＋ `outcome()` | 両方の型が保たれ、読みは `Outcome` 1 種類 | facade に型が 1 つ（`#[non_exhaustive]` 必須） |
| C | 不透明な構造体＋アクセサ | semver に最も強い | 利用者が `match` できない |

**決定 B**（0.11 で実装）。D14 が C を却下した理由は「facade が**畳む**＝意味論を
持つ」ことであり、B は畳まず「どちらの層が落ちたか」を言うだけである。

**`Reading` はルートの隣に置いた**（同じ判断の派生）。`Outcome::of_proxy` は
ルートごとの `Reading` を要するが、それを facade に書くと facade が意味を持つ。
7 本ぶんを `isekai_p2p_core::proxy::reading` に公開定数として置き、各メソッドの
doc から指した —— surface §4.3 が数えた「同じ `409` が呼び出し側ごとに 3 通りに
読まれている」の根治でもある。

**段 2a のレビューが見つけたもの**（9 件、すべて実体があった）:

- **キャッシュしたクライアントは恒久的に死ぬことがある。** MASQUE チャネルは
  tower の `Buffer` で、worker は内側の最初の `poll_ready` エラーを
  「以後のリクエストも同じエラーで失敗させるために」保存して受信口を閉じる
  （tower 0.5.3 `buffer/worker.rs`）。クライアントの構築は何にも届かないので、
  **最初の呼び出しがプロキシ不在と重なったハンドルは、プロキシが戻った後も
  プロセスが終わるまで同じ古いメッセージで `Unreachable` を返し続けた**
  —— キャッシュは `Arc` 共有なのでクローン全部が、である。`Transport` を見たら
  キャッシュを捨てる。
- **`401` でも捨て、さらに 1 回だけ再試行する。** 時計のずれ、呼び出しの間の
  サスペンド、床（`RENEW_MIN`）より短い TTL —— マージンが予測しない理由で
  トークンが拒まれ得る。利用者はこのハンドルのトークンを作れないので、
  `Reauthenticate`（「資格情報を取り直せ」）と答えるのはキャッシュの帳簿が
  助言として漏れ出すことになる。新しいトークンで 1 回だけやり直し、それも
  拒まれたらその拒否は Endpoint 自身のものとしてそのまま報告する。
- **`close` は持ち物を離さなければならなくなった。** 段 1 の `close` は
  「今は何も持っていない」ので `true` を返すだけだったが、ハンドルは MASQUE
  トンネル（＝生きた msquic ハンドル）を持つようになった。`shutdown_msquic` は
  生ハンドルがあると `RegistrationClose` を飛ばして `false` を返すので、
  文書化された順序（ハンドルを閉じてからスタックを落とす）が成り立たなくなって
  いた。
- **トークンの「まだ使える」に `RENEW_MIN` の床を当ててはいけない。**
  `renew_delay` の床は更新ループが空回りしないためのもので、「このトークンは
  まだ有効か」への答えではない。`token_ttl` が短い（＝呼び出し側が設定できる、
  サーバが切り下げる）場合、期限切れのトークンを 30 秒間「新鮮」と扱っていた。
  トークン自身の寿命を上限に clamp する。
- **群は値渡しにする。** `Grants<'a>(&'a Sdk)` に `&self` のメソッドを置くと、
  返る future が一時オブジェクトを借用するので
  `let f = sdk.grants().list();` が `E0716` になり、`ids.iter().map(..)` の
  素直な並行化も書けなかった（実際に再現して確認）。

**実装が教えた 3 点**:

- **`404` は status では読めない**（0.12 で訂正）。0.11 は
  `provisioning_redemptions` の `404` を `Missing::Vanished` と書いたが、これは
  `Reading::gone_kinds` 自身のドキュメントが警告している誤りだった ——
  problem+json でない `404`（中間装置のページ、ベースパス誤り、そのルートを
  持たないプロキシ）は `Problem { status: 404, problem: None }` として届くので、
  status で読むと「その鍵は無い」と答えてしまう。slug で読むのが正しいが、この
  ルートが実際にどの slug を返すかは観測されていないので書かない（D5 と同じ
  理屈）。結果として **7 本の読みは今はすべて同じ**。それでも定数を 7 本置くのは、
  ルートごとに名前が付いていれば最初に食い違うルートだけが動くからである
  （最初に食い違うのは revoke 3 本）。`create_grant` の upsert は **`200` で
  「既にあった」を返す**（`Made::Existing`）ので、`409` に意味は無い。
- **トランスポート失敗の原因鎖は `ProxyError` からは辿れない。**
  `ProxyError::Transport` は `anyhow::Error` を持つが source として印していない
  （`IdentityError::Transport` は `#[from]` で印している）。だから
  `of_proxy` が `{inner:#}` を `explain` に焼いており、**その言葉は
  `outcome()` 側にある**。`SdkError` の `Error::source` のドキュメントがこれを
  明記している。
- **キャッシュは `renew_delay` を共有する**（D13 = B）。`auth0.rs` の
  `REFRESH_MARGIN` を写すのではなく、既にテストのある
  `isekai_p2p::config::renew_delay` を公開して使う —— マージンが 2 つに
  分かれて片方だけ調整される事故を避ける。`ProxyClient` は `Clone` で
  `set_endpoint_token` が `Arc<RwLock<_>>` 越しなので、**トンネルを張り替えずに
  トークンだけ差し替わる**（セッションが走っているリレー脚を落とさない）。
  ロックは `std::sync::Mutex` で、**await 中は保持しない** —— facade の依存を
  1 クレートに保つため（`tokio` は dev のみ）。冷えたハンドルに 2 つの呼び出しが
  同時に来ると両方がトークンを取り得るが、後の 1 つが共有クライアントの上で
  差し替えるだけなので、1 往復の損で済み不整合は起きない。

### 3.11 段 2c — 面に出た「2 種類の呼び出し」

**同じハンドルに、認証の違う 2 系統が並んだ。** 発行側（§3.3）はプロキシに対して
**この Endpoint として**話し、ハンドルが持つ Endpoint トークンを使う。棚卸し側
（§3.2）は Identity に対して**アカウントの持ち主として**話し、`Credential` から
毎回 Auth0 アクセストークンを取る（`current_auth0_token` —— 捕まえておかない
理由はその doc にある: 長い job が最後に revoke する時点で、開始時のトークンは
切れている）。

**だから `Enrollment Key` のハンドルは棚卸し側を呼べない。** これは「失敗した
呼び出し」ではなく「呼べない構成」なので、`SdkError::Credential` が**何も送らずに**
そう言う。読みは `Reauthenticate`（新しい資格情報が要る）で、`source` を取れな
かった場合も同じ腕である。

`SdkError` は `#[non_exhaustive]` なので、腕を 2 つ足すのは破壊的変更ではない:
`Identity { source, reading }` と `Credential { explain, said }`。

**`anyhow` は公開面に出さない。** `Credential` の腕が持つのは型ではなく**言葉**
（`said: Option<String>`）である —— 資格情報の 2 つの seam は `anyhow::Error` で
答える trait（D4 = A）で、facade がそれを署名に書けば D10 / D12 が外した依存が
戻る。構築時に `{:#}` で鎖を焼き込む（`of_proxy` が transport の原因を `explain`
に焼くのと同じ先例）。

**助言は `with_context` で読みに載せた。** `of_identity` は `explain` をサーバの
答えだけから作るので、ゲスト期間の「終わった／取り消された／ゲストにはできない」
の 3 文（`isekai-p2p` の `membership_advice`）は落ちる —— D14 のレビューが 1 階
下で見つけたのと同じ穴で、同じ道具（#387 で core に足した
`Outcome::with_context`）で閉じた。テストはサーバの日付も一緒に残ることを見て
いる。

**`portal-core` の revoke の読みは動かさない。** あれは `not_found:
Missing::Done`、つまり `404` を「もう無い」と読むが、それは「自分の登録は着地
したか」という**呼び出し側固有の問い**に、直前に自分が登録したという局所知識で
答えているものである。facade 側の 8 本は `Reading::gone_kinds` の論拠に従って
`404` を `Unremarkable` にした —— problem+json でない `404` は配備の誤りでも来る
し、Identity がこれらのルートで slug を返すのを観測していない。

### 3.12 D5 の実行 — 3 本の revoke は、知っていることが違った

**D5 = A が課した順序**（§3.3）は「まず `409` が到達可能かを確かめる」だった。
repo 内の証拠だけで答えが出た —— プロキシ仕様はこの repo に無いので、分かるのは
**コードとコメントが記録していること**だけである。それで足りた。

| ルート | 不在について分かっていること | 典拠 |
| --- | --- | --- |
| `DELETE /v1/peer/grants/{id}` (§8.8.3) | **到達可能で、名前が付いている**: `grant-not-found` | `portal-server` の `is_already_gone` とそのテスト。「自分の TTL で枯れた grant は消すものが無い」 |
| `DELETE /v1/peer/tickets/{id}` (§8.12.6) | **到達しない**: 「An unknown id also answers `204`」 | `revoke_ticket` 自身の doc |
| `DELETE /v1/peer/provisioning-keys/{id}` (§8.13.7) | **何も記録が無い** | —— |

**プロキシは不在を資源ごとの slug で名乗る**（`connection-not-found`、
`listener-not-found`、`grant-not-found` の 3 本が別々のルートから観測されて
いる）。だが `ticket-not-found` / `provisioning-key-not-found` は repo の
どこにも無い —— テストにもモックにも呼び出し側にも。**命名の規則から推測は
できるが、それを定数に書けば推測が事実の権威を持つ**（0.11 の `404` の誤りが
まさにそれだった）。

**だから「揃える」の答えは 3 本同じ読みではなかった**:

- `GRANT_REVOKE` は **slug で**読む（status では読まない。本体なし `404` は
  ベースパス誤りでも来る）。`portal-server` が独自に同じ読みに到達していたので、
  **その定数を消して共有定数を読ませた**。

  **ただし汎用 slug は落とした**（レビューが見つけた）。`portal-server` の
  述語は `not-found` も受けていたが、これは初出（#221）からの**防御的な**
  並記で、このルートがそれを返す記録は無い。そして `read` は `gone_kinds` を
  **status より先に**見るので、`type` が `not-found` で終わる problem 文書を
  出すゲートウェイ（持っていないルートに対して）があれば、**どの status でも
  「もう無い」と読まれ**、`settle_grants` が全部まだ立っている Grant を台帳から
  落とす —— 本体なし `404` の議論が防いでいるものの、静かな側である。
  specific な slug だけにした（0.15 注: `provisioning-key-not-found` という
  文字列は 2b′ のテストに否定例として出てくる —— **それを返すルートの記録**は
  無い、が正確な言い方である）。観測されたら**その観測を記録して**足せばよく、
  この向きで間違えた場合の代価は**声が大きい**（枯れた Grant の delete が
  失敗してそう言う）。`isekai_p2p::grants` が倒れるべき向きである。

  **しかも `portal-server` 自身が同じ答えを 2 通りに読んでいた**（レビューが
  見つけた）: serve 経路の `settle_grants` は共有読みで「もう無い」を成功として
  扱うのに、`--revoke <id>` の CLI は `?` で落として非ゼロ終了していた ——
  自分の TTL で枯れた grant を消そうとした運用者が、**求めた状態になっている
  のに失敗を受け取る**形である。両方が同じ定数を読むようにした。surface §4.3 が
  数えた食い違いは、これで原因ごと消える。
- `TICKET_REVOKE` は**言うことが無い**。`204` が返るので不在は届かない。
  §4.3 が挙げた「`--revoke-ticket` が `404` を `?` で落とす」問題は、
  **そもそも起き得なかった**（§4.3 自身が「到達可能性は確かめられていない」と
  留保していた箇所である）。
- `KEY_REVOKE` も**黙る**。知らないからである。そしてこの revoke は
  **鍵が作った Grant も消す**ので、「もう無い」と誤って報告する代償が 3 本の中で
  最も高い。存在しなかった id は普通の失敗として届く。

**実装中に 1 つ学んだ**: `gone_kinds` は**意図的に status 非依存**である
（`read` が kind リストを status より先に見る —— 呼び出し側が slug を名指しする
のは「この答えは status の通常の意味ではない」と言うことだから）。`403` に
その slug が乗っていても「もう無い」と読む。テストがその挙動を理由つきで
固定している。

### 3.13 段 3a が見つけたもの

**`PROXY_AUDIENCE` が 2 箇所に書かれていた。** `portal-core/src/grant.rs` と
`portal-client/src/main.rs` が同じ `"isekai-proxy"` をそれぞれ持っていた ——
**サーバと一致していなければならない定数**の複製は、最もまずい種類の複製である。
facade も要るので 3 つ目を作るのではなく、ルートの隣
（`isekai_p2p_core::proxy`）に 1 つ置いて 3 箇所がそれを読む形にした。

**`Credential` に対になるアクセサが要った。** `current_auth0_token`（人として
話す側）はあったが、workload identity の source を取る対が無かった。
`assertion_source()` を足した —— 「この構成は何を提示できるか」に答えるものが
2 つ揃い、呼び出し側が腕を見る必要がなくなる。

**引き換えの読みは status で足りていた。** 既知の kind は全部 status が同じことを
言っている: `403 ticket-invalid` / `403 provisioning-key-invalid` は 4 つの理由を
意図的に 1 つに畳んだ refusal（`Refused`）、`429 provisioning-slots-exhausted` は
`Retry-After` 付きの待ち、`503 provisioning-unavailable` も待ち。だから
3 本とも `PLAIN` で、**何を知っているかを doc に書いた**（知らないから黙るのでは
なく、status が既に言っているから足さない）。

**D5 の記述を 1 つ精密にした**: 0.14 は「`ticket-not-found` /
`provisioning-key-not-found` は repo のどこにも無い」と書いたが、**2b′ のテストが
否定例としてその文字列を使っている**。正しくは「**それを返すルートの記録が無い**
—— 出現するのは読まないことを固定するテストの中だけ」である。

### 3.14 段 3a のレビューが正したもの

**10 件、うち 2 件は読みが逆だった。**

**`TICKET_REDEEM` に `fixable_kinds` が必要だった。** 0.15 は「status が既に
言っているから `PLAIN`」と書いたが、**このルートこそ `fixable_kinds` が存在する
理由**だった —— `Reading::fixable_kinds` の doc と `outcome.rs` の
`a_fixable_kind_is_rejected_not_refused` が、まさにこのルートとこの kind を例に
使っている: `protocol-not-allowed` と `grant-quota-exceeded` は
**チケットを使わずに残す**ので、`Refused` と読めば呼び出し側は使えるチケットを
捨て、待ちと読めば同じ要求を永久に送り続ける。`Rejected`（直して出し直す）に
した。

**`KEY_REDEEM` も同じ型の誤り。** `403 provisioning-binding-invalid` は
ルート自身の doc が「**意図的に他と別**。256 bit の秘密を提示するのは当て推量
ではないので、この答えは**鍵は本物で CI が誤設定**（ブランチ違い、リポジトリ
違い、audience 欠け）を意味する」と書いている。`Refused` に畳むと運用者は
**漏洩と打ち間違いを区別できない** —— プロキシが別の slug を割いた理由そのもの。

**dispatch が正規化前の文字列を見ていた（実測で確認）。** `secret_prefix` は
`starts_with` をそのまま見るので、`" enr1_…"`（先頭空白）も、**この面の doc が
謳う QR の転送リンク**（秘密が `#` の後に来る）も「接頭辞なし」と答え、
ペアリング分岐に落ちて `code` フィールドで POST されていた ——
`portal-client` が名指しで拒んでいる漏れである（秘密は誤ったルートを
通った時点で既に通っている）。`pvk1_…\n` も生のまま送っていた。
**判断の前に正規化する**（trim ＋ `#` の後ろを取る）ようにした。

**締め切りが適用されていなかった。** `Deadlines::redeem` は「ペアリングコード /
チケット / Provisioning Key の引き換え」と自分で書いていて、**計測された
30 秒**を持つ唯一の数である。`with_redeem` が何も変えないなら、その doc と
D7 = C が嘘になる。適用した —— そして `Unreachable::Deadline` の
**最初の生産者**になった（その腕の doc は「まだ何も作らない」と書いていた）。
`tokio` を facade の本依存にしないため、タイムアウトは
`isekai_p2p::with_deadline` が貸す（tokio が既にある側に置く）。

**workload identity の seam が無かった。** `oidc` 束縛の Provisioning Key は
**ジョブ**を証明するもので、Endpoint がどう認証するかとは独立である
（`portal-client` は `--oidc` を資格情報と別に持つ）。facade には口が無く、
Auth0 のハンドルでは `assertion: null` を送って断られるだけだった。
`Sdk::with_assertions` を足した（`redeem` の署名は後から変えられないので、
ハンドル側の seam にした）。

**チケットの宛先規則を 1 箇所にした。** `isekai_p2p_core::proxy::ticket_is_for`
—— `portal-client` の `check_ticket` と facade が同じ答えを出す必要があり、
PROXY_AUDIENCE と同じ理屈である。文（運用者に見せる言葉）は各呼び出し側に残す。

残り 4 件は doc とコメントの誤り: `PAIRING_REDEEM` が存在しないパスを名乗って
いた（実際は `/v1/peer/pair`）、`Some(_)` のコメントが「5 つ目の接頭辞は
コンパイルエラーになる」と書いていた（ワイルドカードなのでならない）、挿入した
腕が**前のコメントを奪っていた**（`SdkError::Credential` のための文が
`NotRedeemable` の上に乗っていた）、`redeem` の doc が Provisioning Key の
Grant が 1 時間上限で**再引き換えが維持手段**であることに触れていなかった。

### 3.15 段 3b — 要約が足したのは「結合の規則」だけ

**`RelayView` は測定器の語彙ではない。** `RelayCandidate`（どのリレーか）と
`RelayRttSample`（いくらか）は別々に届き、**`dp_id` で突き合わせる**のは
呼び出し側が毎回書いていた結合である。要約が足すのはその規則であって、新しい
概念ではない:

- **答えなかったリレーは `None`** —— 一覧の穴ではない（`measure` は届いた
  リレーについてしか答えないので、サンプルが無い＝分からない）。
- **`rtt_ms` 自身も `Option`** なので、「サンプルが無い」と「サンプルはあるが
  数が無い」は**同じ答えとして届く**必要がある。遅延で並べる利用者に
  「分からない」の形を 2 つ持たせないため。
- **順序はプロキシのもの** —— 運用者が読む順である。
- プロキシが名乗らなかった id のサンプルは**報告対象に無い**ので落とす。

**家族観測（`observe_families`）は低位に残した**（§3.6 の決定どおり）。
`portal-client` が一緒に出しているのは「既に全リレーに dial している
コマンドなら 2 回増えるだけ」という理由で、要約の呼び出し 1 本に
その代価を黙って付けるのは別の話である。

**`ProbeOptions` は面に残した**（§3.6）。既定は listener のもの（3 回・
1 台 3 秒・全体 10 秒）で、電車の中の電話と server では「長すぎる」の意味が
違う。`relays()` が既定、`relays_with(opts)` が調整版。

**締め切りは要らない —— ただし予算は呼び出し全体を縛る**（0.18 でレビューが
正した）。測定は `ProbeOptions::budget` で縛られているが、**その前の
「どのリレーがあるか」の読みには何の制限も無い**（制御プレーンの transport は
request timeout を持たないので、QUIC の 30 秒アイドルだけが上限）。
`relay_rtt::measure_for_connect` は**同じ 2 つの呼び出し**に対して
`budget / 2` を読みに、残り半分を測定に充てており、「予算は人への約束だ」と
書いている。要約もそうした（読みの時間切れは `SdkError::Deadline`）。
D16 = A と矛盾しないのは、この数が**既に計測済みで下にある**からである。

**`probes: 0` は従わずに 1 に上げる。** ゼロだと測定は何も計測せず、
`relay_rtt` は「何も返ってこなかった」として**全リレーを unreachable と
報告する** —— 網ではなく引数から出てきた判定である。他の 2 つ（`per_relay`、
`budget`）は呼び出し側のもので、短すぎる `per_relay` は「測ったが何も
掴めなかった」＝ `Unreachable` で正しい。

**そして要約自身が三状態を潰していた**（同じレビュー）。`RelayRttSample` の doc は
「`rtt_ms: None` は**測って届かなかった**、エントリを省くのは**測っていない** ——
これを間違えると暗くなったリレーが選ばれ続ける」と書いており、`portal-client` も
`N ms` / `unreachable` / `not measured` の 3 判定を出している。`Option<u32>` に
畳むと、**予算に間に合わなかった遠いリレーと死んだリレーが同じ形で届く** ——
「遅い接続を説明する」ために呼ぶ面で、最もまずい取り違えである。
`RelayRtt`（`Measured` / `Unreachable` / `NotMeasured`）にし、順位付けだけを
したい利用者には `millis()` を 1 本置いた（潰すのは**意図的に**できる）。

### 3.16 D17 — ポート面は facade に載らない（段 4 で前提が崩れた）

**§3.5 の前提は事実ではなかった。** 「FFI 2 本が収斂した 4 概念」の 3 つ目を
「ローカルポートを得る」として、ポート面を facade に移す段を置いていたが、
実装に入って 2 つ分かった:

- `portal_core::client::forward` は **portal 自身のワイヤ protocol** を使う
  （`crate::frame::{read_status, write_open, Open, Status}` —— QUIC ストリーム上で
  サービス名を名乗る `Open`/`Status` ハンドシェイク）。
- **カメラ側の FFI にポートの概念は無い**。`isekai-client-ffi` の面は
  `connect` / `disconnect` / `path_status` / `migrate` / `pair_with_code` /
  `list_cameras` で、`forward` も `frame` も持たない。camera は QUIC の
  ストリームとデータグラムを直接使う。

つまり **2 本はポート面で収斂していない**（3 つ目は portal が「ローカルポート」、
camera が「映像セッション」）。ポート面を載せれば **SDK が portal の protocol を
約束する**ことになる。

| | 選択肢 | 得るもの | 失うもの |
| --- | --- | --- | --- |
| **A** | **セッションで止める**。protocol は各アプリに残す | 約束する面が所有するものの大きさに一致（D2 = B / D9 = A と同じ理屈）。2 本が**実際に**共有しているのはセッション | §3.5 の `forward_to` / `map` は降りない |
| B | SDK が portal の framing を自分の protocol として採用 | 素案どおりの面 | SDK がワイヤ protocol を約束。camera は使わない protocol を抱える |
| C | ポート面を別クレートに置く | 両方が所有分だけ約束 | クレートが増え、portal の入口が 2 つ |

**決定 A。**

**段 4a が実装したもの**: `sdk.connect(peer)` は 6 変種（`connect` /
`_with_options` / `_with_token` / `_with_token_and_options` / `_with_grant` /
`_with_grant_and_token`）を 1 つの builder に束ね、**ハンドルが既に持っている
トークンを使う**（`ProxyClient::endpoint_token` から読む）ので connect が
トークン発行を 1 往復増やさない。既定は**試されている経路のもの**（脚は
loopback、候補は空＝リレーのみ、`unconnected: true` —— 移行が依存する唯一の
`RelayOptions` フィールド）。返るのは `InitiatorSession` **そのもの**で、
包まない（D9 = A。包めば同期を取り続ける 2 つ目の名前が増えるだけ）。

**接続の失敗を型付きにした（`ConnectError`）。** `connect_over` の失敗点は
`attach` の 1 つだけで、`attach` の失敗は 3 形 —— プロキシの答え（既に
`ProxyError`）、relay info を持たない答え、立たなかったリレー脚。
`Token` / `Proxy` / `Malformed` / `Relay` の 4 腕にし、読みは
`ConnectError::outcome()`。壊れた呼び出し側は**ワークスペース全体で 1 箇所**
（`camera-client` の match の腕）だった。

**`Malformed` を `Relay` と分けた理由**: relay info の無い答えは「要求は
成り立ったが答えが使えない」であって、再試行しても同じ allocator に当たる。
refusal と読むと**持っているアクセスを諦める**ことになる。

**読みで 1 つ自分の誤りを捕まえた**: `CONNECTING` の最初の版は
`token_self_replacing: true` だった。このフラグは `401` と `403` の**両方**を
待ちにするので（`outcome::read`）、更新されるトークンを言い訳にすると
**断られた Grant も「後で来い」と読む**ことになる。false が正しい ——
更新タスクはセッションが立ってから始まり、この呼び出しが提示するトークンは
直前に発行したものである。読みは D15 どおり**ルートの隣**
（`proxy::reading::PEER_CONNECT`）に置いた。

**段 4a のレビューが正したもの（8 件）**:

- **`Deadlines::connect` が誰にも読まれていなかった。** `redeem` は対応する数を
  適用しているのに `session()` は適用せず、**計測済みの 60 秒を持つフィールドが
  黙って無視**されていた。下に request timeout は無く、リレー脚の readiness は
  無制限に待つ（`bind.rs` の `ready_rx.await`）ので、ストリームを受けて答えない
  リレーに対して呼び出しがプロセスの寿命だけ開いたままになる。適用した
  （D16 = A は「計測されていない数を発明しない」であって、計測済みの数を
  捨てる話ではない）。
- **connect 経路が `call` の規律を回避していた。** 401 の 1 回再試行と
  キャッシュ無効化は `call` が持っているのに、`session()` は `control()` を
  直接呼んで `Minted` を捨てていた —— ハンドルが取り直せるトークンについて
  「資格情報を取り直せ」と答える形である。同じ 2 規則を connect にも適用した
  （`forget_if_spent_by_connect` は**プロキシの腕だけ**を見る: リレー脚は
  トークンを見せられていないし、使えない答えは通ったクライアントから来ている）。
- **接続ごとに 2 本目の制御プレーン接続を開いていた。** `control()` が
  キャッシュしたクライアントをトークンの読み取りにしか使わず、
  `connect_with_grant_and_token` が内部で `MasqueH3Transport::connect` を
  やり直していた。`connect_over` が private だったのが理由なので、
  `InitiatorSession::connect_with_grant_over` を公開し、ハンドルの
  クライアントをそのまま使う（PR 本文の「往復を増やさない」はトークンには
  当たっていたが接続には当たっていなかった）。
- **`relay_options` の落とし穴。** `RelayOptions` は `Default` を derive して
  いて `unconnected: false` なので、`..Default::default()` で登録だけ渡すと
  **移行が静かに不可能になる**（エラーは出ない）。アプリが実際に要るのは
  registration なので、それだけの setter を足した。
- **`Relay` 腕の読みが refusal も `Unreachable` にしていた**（§3.22 で解消）。
  `open_connect_relay` が `anyhow` を返していたので、`relay-ticket-required`
  （`--relay-require-ticket` のプロキシがチケット無しの脚を断る）、PoP 拒否、
  信用できない `masque_uri`、ローカル bind 失敗が「届かなかった」と同じ形で
  来ていた。**`Malformed` を分けたのと同じ理屈がここにも当たる**。
- **`#[error("{source}")]` ＋ `#[source]` は anyhow 下で 2 回出る**（#386 の罠）。
  `transparent` にした。テストで 1 回だけ出ることを固定し、同時に
  **`ProxyError::Transport` の原因は鎖から辿れない**（source として印されて
  いない）ことも固定した —— 原因は `outcome()` 側にある。
- **カメラ FFI の 1 箇所が鎖を落としていた**（`{e:#}` を型付きエラーに）。
  camera-client の同型は直していたのに、こちらを見落としていた。
- **存在しない slug を comment で名指ししていた**（`peer-listener-not-found`）。
  この codebase が知っているのは `listener-not-found` で、それは public listener
  のルートのもの。**別ルートのものを流用すると仮定するのは `gone_kinds` の doc が
  戒めている推測**なので、名指しをやめた。

**段 4b — 1 つの型が両側を覆った。** 受け側の失敗は `create` が 2 形
（トランスポート構築とプロキシの create）、`bind` が 2 形（チケットとリレー脚）
—— **掛け側と同じ顔ぶれ**である。だから `ConnectError` を **`SessionError`**
に改名して共有し（モジュールの doc が最初から「セッションが立たなかった理由」と
書いていた）、各腕が「どちらの経路が出し得るか」を言う形にした。`Malformed`
だけは掛け側専用である（connect の答えはダイヤルすべきリレーを名乗るが、
listener の `create` には対応するものが無い）。

**受け側は自分の制御プレーン接続を開く**（掛け側と違う）。これは見落としでは
なく形である: listener はその接続を**セッションの寿命ぶん**持つ（`bind` /
`issue_capability` / `poll_signaling` / 更新が全部その上で走る）のに対し、
connect は一瞬借りるだけである。ハンドルが貸すのは**トークン**で、そこが
節約に値する Identity の往復である。

**4b のレビューが正したもの（7 件）。最大のものは「貸したトークン」だった。**

**キャッシュしたトークンを listener に貸してはいけない。** ハンドルのキャッシュは
**残り 60 秒**のトークンを配り得る（`good_for` のマージンがそれ）。一方
listener の更新タスクは**まず眠る** —— しかも寿命が分からないときの間隔
（240 秒）で。つまり cached トークンの尻尾で立った listener は、**数分間
期限切れのトークンを持ち**、その間 `bind`（視聴者を入れる呼び出し）も
`issue_capability` も `poll_signaling` も `401` を返す。「往復を 1 つ節約した」
つもりが、listener が働かない窓を作っていた。**新しく発行する**ようにした
（1 listener につき 1 往復であって、1 呼び出しにつきではない）。これで
ハンドルの制御プレーン接続を「文字列を借りるため」に開く必要もなくなった。

**そして同じ穴が `isekai-p2p` に元からあった。** `create_with_options` は
`issue_endpoint_token` を呼びながら `.endpoint_token` だけ取り、**`expires_in` を
捨てて** `spawn_token_renewal(.., None)` を呼んでいた —— 短い `token_ttl` では
最初の更新の前に期限が切れる。4 つの入口が共有する `create_inner` に
`expires_in` を通し、発行する変種は実数を渡す（トークンを渡される 2 つの入口は
`None` のままで、その前提を doc に書いた）。

**`Reading` を腕に載せた。** `SessionError::Proxy` は connect の読みを
ハードコードしていたので、listener の refusal が**別ルートの読み**で読まれて
いた（今はどちらも `PLAIN` なので無害 —— つまり**無料で作れて見えない**誤り
だった）。

**`thiserror` はフィールド名 `source` を鎖に繋ぐ** —— `#[error("{source}")]` と
書いても、である。言葉を足さない腕に鎖を通すと anyhow が同じ文を 2 回出すので
（実測した）、フィールド名を `answer` にした。`ProxyError` は自分の原因を
印していないので、下に辿るものは元から無い。

**トランスポート構築の鎖を言葉に焼いた。** `ProxyError::Transport` の `Display`
は内側 anyhow の 1 行だけなので、`camera-core::server` と
`portal-core::session`（どちらも `{:#}` で出す）が
`relative URL without a base` を失っていた。構築時に `{e:#}` で畳む。

**`ListenerSession` だけ出しても駆動できなかった**（`AcceptPolicy` /
`SignalingState` / `SignalingEvent` / `LegDirectory` が無い）。棚卸しの record と
同じ規則（「答えに出る型は名指しできなければならない」）を適用した。

**`bind` は `anyhow::Result` だった**ので `SessionError::Relay` は受け側から
到達しなかった。doc がそう書いていなかったので明記し、**§3.22 で型付けして
受け側からも到達するようにした**。

**`listen()` に締め切りは掛けない**（D16 = A）。`Deadlines` の 2 数は
「引き換え」と「接続」で、どちらも FFI が「人が待つ時間」から計測した。
listener を立てるのは 3 つ目の量で誰も計測しておらず、ここで発明するのは
D16 = A が避けたことである。

**§3.6 の `paths()` / `observed()` について**: `observed()` に当たるものは
セッションが既に持っている（`observed_address()`）。`paths()` は下に読み手が
無いので、要るときに下から作る。どちらも**ハンドルではなくセッションのもの**
（ハンドルは複数のセッションを持ち得る）で、§3.6 の素案はそこを取り違えていた。

### 3.17 段 5a — 載せ替えが測ってみて分かったこと

**`portal-client-ffi` の実依存は 7 項目だけだった。** `isekai_p2p::peer::dial` と
`CONNECT_DEADLINE` は**doc の言及**で、コードは
`agent::{pairing_code_from_input, EndpointKey}` / `auth::Auth0TokenSource` /
`auth0::{Auth0Config, Auth0Tokens, RefreshingAuth0Token}` / `{P2pConfig,
PeerDirectory}` / `redacted_debug!` / `Credential::auth0` /
`issue_endpoint_token` を使っていた。

**facade に足りなかったのは Auth0 ソースの 3 点**（＋ `redacted_debug!`）。
D4 = A は「両方の seam を trait で出す」だったが、**人をサインインさせる app は
実装も要る** —— `StaticAuth0Token` は「誰かが別で更新しているトークン」用で、
更新するソースが無いと「refreshing を使うなら 2 本目の依存」になり、D2 = B の
理由が消える。出した。

**pair は 1 呼び出しになった。** 旧コードは「登録 → `register: false` の 2 つ目の
config を組む → `PeerDirectory::open` → `pair`」を `tokio::time::timeout` で
包んでいた。facade では `Sdk::open(cfg).with_deadlines(..).redeem(code, label)`
の 1 本で、**登録は資格情報の cell が 1 度だけ行い**、締め切りは
`Deadlines::redeem`（facade がこの定数から取った数、D7 = C）が持つ。
正規化（`pairing_code_from_input`）も `redeem` の中である。

**D6 = B の形**: `device_name: String`（空なら従来の
`portal-client-android`）と `protocols: Vec<String>`（空なら上限のまま）。
`permissions` / `gateways` は出していない —— このアプリに使う理由が無く、
uniffi の record へのフィールド追加は Kotlin / Swift に届く変更なので、
**必要が出たときに払う**という選択である（その代償は記録した）。

**`device_name` と pair の label は別物だった。** どちらも
`"portal-client-android"` に固定されていたが、前者は *Endpoint* の登録名、
後者は**相手の一覧に出る Grant の名前**である。D6 は前者だけなので、label は
`PAIRING_LABEL` として固定のまま残し、理由を書いた。

**Kotlin 側は「今の挙動を保つ値」を明示的に渡す。** `deviceName = ""` と
`protocols = emptyList()` で、見た目は変わらない。`Build.MODEL` を渡せば
「2 台持ちの人が自分の登録を見分けられる」（ただし**次に作る Endpoint から**
—— §3.19 を見よ）し、`PROTOCOL` を渡せば「盗まれたトークンが他に届かない」
—— どちらも**人に見える変更＝製品judgement**なので、コメントでそう書いて
選べるようにした。portal アプリには再利用できる既存の端末名が無い（label は
固定の `portal-client-android`）ので、ここは空のままである。

**§7 の「届く変更は 1 回に」の読み**: portal アプリ（Android）とカメラアプリ
（iOS + Android）は**別のアプリ**なので、片方を今・片方を 5b とするのは
「各アプリの bindings が二度変わる」ことにはならない。

### 3.18 段 5a のレビュー — 「1 つの扉」には呼び鈴が要る

**`redeem` が 1 本であることは、呼び出し側の問題を 1 つ作っていた。** 分岐は
秘密そのものの接頭辞で決まるから、**「pairing code」と書かれた入力欄**に
`tkt1_` が貼られると `redeem` は**それを引き換える** —— 使い切りの Ticket が
消え、誰も頼んでいない Grant ができ、*その後で* `Ok(other)` の腕が断る。
facade に載せる前は「code として送られ、何も消えずに断られる」だった。
**載せ替えが失ったのはこの性質である。**

| | 選択肢 | |
| --- | --- | --- |
| A | FFI が自前で接頭辞を見る | 分岐の正規化と二重管理になる |
| B | facade が「何として引き換わるか」を答える関数を出す | **採用** |
| C | `redeem` に「種類を指定する」引数を足す | D11 = A（1 本）を壊す |

`isekai_sdk::redeems_as(input) -> Option<&'static str>` は、引き換えずに
種類だけを答える。**正規化（`secret_in`）を分岐と共有する**のが要点で、
A を選べなかった理由はそこにある —— 転送リンクは秘密を `#` の後ろに持つので、
`trim` だけの検査は**リンク入りのチケットを pairing code と読んで消す**。
`secret_prefix` は facade から出していない: 単体では「書かれたまま」読むので、
それは判断ではなく**バグの形**である。

**同じ形の 2 つ目**: `Narrowing` の doc が言うとおり、**交差が空の protocol
一覧にサーバは `200` で答える**。だから「このアプリが繋ぐ protocol を含まない
一覧」を渡した config は pair に成功し、後で「grant が来ない」として失敗する
—— 原因を指すものが経路上に何も無い。FFI の両入口で断ることにした。空は
別で、**上限を求める**（従来の挙動）。

**教訓**: 「下の 1 本に寄せる」載せ替えは、**呼び出し側が持っていた
「送る前に断る」能力**を一緒に消しうる。寄せた先が広い入口なら、
**同じ判断を引き換えずに問える関数**を一緒に出す。

### 3.21 段 6b — 遷移ではなく「今の姿」を渡す

**camera の先例をそのまま持ち込まなかった。** `camera_core` は
`Option<mpsc::Sender<PathEvent>>` で**遷移**を流し、FFI 側が `Paths` を組み直
している —— あちらのループが状態を保持していないからである。`portal_core::path`
の `keep_on_the_best_path` は**最初から全体像を持っている**（`relay` /
`preferred` / `direct` / `relay_usable`）ので、`watch::Sender<PathSnapshot>` で
**今の姿をまるごと**渡した。呼び出し側がイベントから状態を再構成せずに済み、
**この module と状態認識が食い違う余地が無い**のが利点である（§4.2 の A が
「watch / broadcast」と言っていたのはこの形）。

**公開点は 1 つ、ループの先頭。** 各 select の腕に散らすのではなく先頭に置いた
—— 腕の多くが `continue` するので末尾では取りこぼし、先頭なら**ループが始まる
時の状態**（呼び出し側が最初に必要とするもの）も出る。`send_if_modified` で
「変わっていない姿」は誰も起こさない。

**rtt は「運んでいる path」のもの。** backup として温めている direct path にも
round trip はあり、それを出すと「forward は実際より速い」と言うことになる。
`preferred` が `None` のときはリレーが運んでいるので、multipath 下では
`RELAY_PATH_ID`、無い場合は唯一のエントリを読む。帰属できなかった標本は
**報告しない**（camera の `on_rtt` と同じ性質で、最後の数字が確度より長生き
しうる —— doc に書いた）。

**`PathSnapshot` の 2 つの `None` は別の意味**で、ここが読み違えやすい:
`carrying: None` は**リレーが運んでいる**、`relay: None` は**レグが消えて戻る
先が無い**。後者は「direct path に居る」とは違い、`Paths::fall_back` が存在する
理由そのものである。FFI の `PathStatus` では `on_relay` と `relay: Option` の
組で出し、両方をテストで固定した。

**アプリは 1 行だけ出す** —— `relay -- 48 ms` / `direct -- 12 ms`、セッション
が生きている間だけ。`route` と `rtt` は「今のセッションのもの」なので試行番号で
濾す（§3.20 と同じ理由）。

### 3.20 段 6a — push に替えると、ポーリングに無かった競合が出る

**ポーリングには無く、push にはある競合が 1 つある。** 終了を報告する背景
タスクは `connect` が返る**直前**に spawn されるので、既に死んでいた
セッションは「Kotlin が session を受け取る行」より先に `ENDED` を出せる。
`session` を見て判断する collector はそれを「どのセッションの話か分からない」
として捨て、**唯一の通知が消える** —— 4 秒ポーリングならその後で気づいていた。

直し方は「試行に番号を振る」こと。collector は受けた `ENDED` の番号を
（採用済みかどうかに関わらず）記録し、`connectSession` は session を採用した
**直後に自分の番号が記録されているかを見る**。どちらも main dispatcher の上で
走るので、半端に書かれた値を読むことはない。番号自体は「再ダイヤルが前の
セッションの報告と重なる」ための識別でもある（古い `ENDED` が新しい
セッションを消さない）。

**`is_closed()` は残した。** 「誰も聞いていない間に終わったか」はポーリングに
しか答えられない —— バックグラウンドから戻ってきたアプリが持っているのは
「自分が作ったのではないセッション」である。コールバックが置き換えたのは
4 秒ごとの tick で、ポーリングという道具ではない。

**状態は 4 つにした。** camera の `ConnectionState` は 5 つで、`Connected` と
`Streaming` の間に「接続はあるが映像はまだ」がある。forward にその隙間は無い
（ポートは bound か否か）。代わりに camera の `Closed` / `Failed` が引かない
線を引いた —— **誰が終わらせたか**。アプリの再接続判断が訊くのはそれである。

### 3.19 段 5b — 固定値は、間違ったプラットフォームを名乗っていた

**`"ios-camera-client"` は Android のカメラアプリの登録名でもあった。** この
FFI は iOS と Android の**両方**から呼ばれるのに、名前はクレートの中に 1 つ
固定されていたからである。D6 が外に出す理由としてはこれが最も具体的で、
portal 側（`portal-client-android`、Android だけ）には無かった問題である。

**レビューで因果が逆だと分かった。** 既定値を変えても**既存の登録は改名され
ない** —— `device_name` が線に乗るのは `register` / `enroll` の経路だけで
（`isekai-p2p` の `config.rs`）、同じ鍵の 2 度目の登録は `409` で、その
モジュールは「already registered; issuing instead」と記録して先へ進む。
つまりこの値が効くのは**新しく作られる Endpoint だけ**で、既に pair した
install は鍵を作り替えるまで今の名前のままである。

**だから両アプリに「自分の名前」を渡すことにした。** 既定値を残す理由は
「改名されるから」ではなく「名乗らない呼び出し側のための fallback」だけに
なり、一方で**アプリは既に同じ文字列を持っていた** —— pair の label として
相手の一覧に出している（Kotlin は `Build.MANUFACTURER Build.MODEL`、iOS は
`UIDevice.current.name`）。label と登録名は別の問いだが、どちらも「これは
どの端末か」であり、同じサーバ上で**2 つの違う答え**を出すのは人が突き合わせ
られなくなる形である。1 つの文字列にした。既存 install は影響を受けない
（上記のとおり）。

**narrowing の検査も持ち込んだ**（§3.18 の 2 つ目）。`Narrowing` の doc が
「空の *リスト* はサーバが文字どおり受け取り、`200` で、繋がらないトークンに
なる」と書いているので、**空 → `None`**（上限）の対応と、「このセッションの
protocol を含み得ない一覧」を**送る前に断る**検査を、2 つの `P2pConfig` を
組む箇所で共有する 3 つの関数（`device_name_of` / `narrowing_of` /
`check_narrowing`）にまとめた。**2 箇所が別々に組んでいた**ことが、固定値が
2 箇所に散っていた原因そのものである。

**`Narrowing` は `camera-core` が再輸出していなかった。** `P2pConfig` の
フィールドが名乗っている型なので、アプリがそれを埋めるなら型も要る。出した。

**`protocols` は trim していなかった**（レビュー）。`device_name` は trim して
いるのに比較側は厳密一致で、bindings はこの record の他の文字列を全部 trim
して渡す —— つまり padding は「要求」ではなく「貼り付け」である。untrimmed な
要素があると拒否のメッセージが「`["camera "]` は camera を含まない」という
**両辺が同じに見える**文になる。`protocols_of` に寄せ、空白だけの要素は落とす
（残すと「`""` という protocol を持つトークン」＝繋がらないトークンになる）。
**同じ穴が portal 側（#398）にもあった**ので一緒に直した。

### 3.22 relay 脚の失敗に型を付ける（follow-up の消化）

**根はもっと下だった。** `SessionError::Relay` が refusal も `Unreachable` と
読むのは `open_connect_relay` が `anyhow` を返すからで、その `anyhow` は
`channel-masque` が **status を文字列に潰していた**ことから来ていた ——
`anyhow!("CONNECT-UDP request failed with status: {}", resp.status())`。
`h3_util::Error` は `Box<dyn Error>` なので、**型を入れたまま運べる**:
`channel_masque::Refused { status, method }` を返し、上で `downcast_ref` する。

**鎖を辿る必要がある。** transport の層が更に包むので、最外殻の `downcast_ref`
だけでは取り落とす。`find_refusal` が `source()` を辿る（テストで固定）。

**`RelayError` は 4 つ** —— 呼び出し側の手が違うものを分けた:

| 腕 | いつ | `outcome()` |
| --- | --- | --- |
| `Target` | `masque_uri` が壊れている / `check_relay_uri` が落ちる | `Malformed`（制御プレーンの答えが使えない） |
| `Local` | ローカル socket bind、connector 構築、ヘッダ組み立て —— **何も送っていない** | `Unreachable::Transport`（下記） |
| `Refused` | リレーが status で断った | 401 → `Reauthenticate` / 429・503 → `Busy` / その他 → `Refused` |
| `Unreachable` | 答えが無い、確立前に終わった | `Unreachable::Transport` |

**`Local` だけは妥協である。** `Outcome` に「この host が自分を用意できなかった」
腕が無く、足すと型の全読者に届く。`Unreachable` は少なくとも**遠端について嘘を
言わない**（何も出ていない）し、塞がれたポートは空くこともあるので再試行が常に
無駄とも言えない —— doc にそう書いた。

**status は `u16` で持つ。** `http::StatusCode` にすると、この型を再輸出する
`isekai-sdk` の利用者が `http` を名指しできないと match できない —— D2 = B
（依存 1 本）が壊れる。status は数で失うものが無い。

**受け側（`ListenerSession::bind`）は失敗源が 2 つだった。** 脚そのものと、脚が
要る**チケット**。後者は `relay_lease::verdict` が既に 3 つに分けていたので、
**その結論を型で運ぶ**ことにした（`LegRefusal`）—— 2 つ目の `Reading` を作って
同じ知識を二重に持つと、どちらかが規則を得た瞬間に食い違う。

| `LegRefusal` | 意味 | `outcome()` |
| --- | --- | --- |
| `PermissionGone` | 接続が閉じた / grant 撤回 / Endpoint 失効 | `Refused` |
| `LegGone` | 脚だけが無い。接続は direct path で生きているかもしれない | `Vanished` |
| `Elsewhere` | プロキシは edge を持つが、ここではない | `Rejected` |

**挙動は変えていない。** `bind` の 2 つの呼び出し元はどちらも失敗を文字列に
している（`SignalingEvent::BindFailed { error: String }` と command の reply）。
型付けは「読みを使えるようにする」までで、**「撤回された grant への再 bind を
毎巡やめる」は別の判断**である（`BindFailed` の形を変える話になる）。

**`channel-masque` が `thiserror` を得たので FFI の tracked lock も作り直した**
（`rust/Cargo.toml` が書いているとおり、0.7.0 がこれで壊れた）。

### 3.23 facade だけでアプリを書いてみる（echo client / server）

`rust/examples` に `echo-server` と `echo-client` を置いた。**`isekai-sdk`
以外の Isekai 依存を持たない**（`cargo tree` が `isekai-sdk` + `tokio` +
`argh` を出す）ことが、D2 = B の「アプリの依存は 1 本」の実証になる ——
`isekai-sdk/examples/` に置くと、あのクレートの dev-dependencies が使えて
しまうので**証明にならない**。これが置き場所を選んだ理由である。

**形は facade の切り口そのまま。** `listen(forward_to)` は「どこへ届けるか」を
取るので、サーバ側は**ただの UDP ソケット**を立てて `forward_to` に渡す。
クライアント側は `InitiatorSession::local_addr()` に UDP を送る。D17 = A の
とおり framing も信頼性も facade の外なので、**例が echo である理由**がそこに
ある: 失われた datagram は誰も再送しないので、返事の待ちには締め切りが要る。

**書いてみて面の穴が 3 つ出た**（§3.24 で閉じた）。

1. **ペアした後「どの listener に繋ぐか」を facade から知る経路が無い。**
   `Grant` が名乗るのは `owner_endpoint`（Endpoint）で、`connect` が要るのは
   `listener_id` である。`ProxyClient::list_reachable_listeners`
   （`GET /v1/peer/listeners`、spec §8.10）がその答えだが、facade は再輸出して
   いない。**意図的な除外ではなく、面の入力の出自**である ——
   `p2p_sdk_surface_from_portal.md` は portal の使用実績から 7 群を作っており、
   portal-client は `--listener` を手で受け取る。カメラアプリは同等のことを
   `camera-core` 経由でやっていて、facade を通っていない。例では「サーバが
   印字し、人が渡す」形にした（カメラアプリが一覧を人に見せるのと同じ実質）。
2. **`session.ended()` の型が名乗れない。** 返るのは
   `tokio_util::sync::CancellationToken` で、facade は再輸出していない。
   メソッド呼び出し（`ended().cancelled().await`）は依存 1 本でも書けるが、
   **struct に持てない**。例ではその形で使い、コメントにそう書いた。
3. **受け側のドライバが出ていない** —— これが一番重い。
   `isekai_p2p::listener::run`（`camera-core` が使う正規のループ: 2 つの poll
   間隔、reconcile、backoff、そして **`renew_connections`**）と
   `ListenerCommand` はどちらも再輸出されていない。`ListenerSession` の
   メソッドは出ているので**書けはする**が、アプリが組み立てを自前で持つ。
   `run` の doc が `renew_connections` を「**served peer の lease が失効する
   のを防ぐ唯一のもの**」と書いているのに、**この例の初版はそれを呼んで
   いなかった** —— レビューの指摘（6）はその症状で、原因は「部品は出して
   組み立ては出していない」ことである。例では renewal を自前で回し、
   なぜそうせざるを得ないかをコメントに書いた。

**3 が示しているのは、面の点検の仕方そのもの**でもある: 7 群は「どの関数が
使われているか」から作られたが、抜けたのは関数ではなく**正しく使うための
ループ**だった。

### 3.24 3 つの穴を閉じる（D19）

§3.23 の 3 つを出した。**4 つ目が同じ家族として出てきた**: `RedeemedTicket`
の `listeners` は `Vec<TicketListener>` で、facade は `RedeemedTicket` を
出していたのに要素型を出していなかった —— 保持はできて名指しはできない。
§3.2 の規則（**答えに出る型は名指しできなければならない**）の違反である。

| 穴 | 出した形 | なぜその形か |
| --- | --- | --- |
| 到達可能な listener | `sdk.listeners().reachable()` / `.enrollable()` | 群アクセサ（§3.2）。1 ルート＋クエリだが**2 メソッドに分けた** —— enrollable に居ることは接続許可では*ない*ので、取り違えると「繋げない接続」を提示する |
| `ended()` の型 | `isekai_p2p` → facade で `CancellationToken` を再輸出 | 包む案を捨てた: facade はセッション型を**そのまま**手渡す設計なので、包んだ型は `ended()` の戻りになれない |
| 受け側のドライバ | `pub mod listener { run, ListenerCommand }` | `run` は単独では名前が何も言わないので**モジュールで出す** —— `isekai_sdk::listener::run` は `isekai_p2p::listener::run` と同じ読みになる |
| `TicketListener` | 型の再輸出 | 上記の規則 |

**`Reading` は `LISTENER_LIST` を 1 つだけ足した。** 2 つの listing は 1 ルート
＋クエリで、答えの*中身*が違うだけで*失敗の読み*は同じである。`404` は
**listener の不在ではなくルートの不在**なので `not_found` は失敗のまま（テスト
で固定）—— 「何も無い」の答えは空リストだからである。

**1 つ残っているが、レビューで性質が変わった。** `ListenerCommand` の返信は
`oneshot::Sender<anyhow::Result<..>>` である。当初「**依存 1 本が成り立たない
唯一の場所**」と書いたが、**それは言い過ぎだった**: `oneshot::channel()` の型は
sender を移す先のフィールドから推論され、返ってきたエラーは `Display` で読めて
`Box<dyn Error>` にも入る —— つまり呼び出し側は `anyhow` を名指さずに送れて
読める。成り立たないのは「facade の*面*が自前の型だけで出来ている」という方で、
返信の型付けは下の層の変更として残す（ドライバを*回す*だけなら無関係）。

**閉じた証拠は例が変わったこと。** `echo-client` は `--listener` を省略でき
（到達可能なものが 1 つならそれを使う）、`echo-server` は自前のループを捨てて
`isekai_sdk::listener::run` に載った —— **初版が落としていた renewal も一緒に
正しくなった**。`CancellationToken` は `shutdown` を 2 つのタスクで持つのに
必要だった。

**穴ではなかったものが 1 つあった**（実機で判明）。`echo-server` は Ctrl-C の
あと `SIGABRT` で落ちた —— `main` から return すると runtime と一緒に msquic の
registration が drop され、`RegistrationClose` が未解放ハンドルを
**割り込み不能に**待つからである。facade には**既に** `isekai_sdk::drain` が
あり、その doc が「destructor を走らせずにプロセスを出る経路のため」と書いて
いた: registration を drain して**意図的に leak** する。足りなかったのは例の側
で、`drain` → flush → `_exit` を通していなかっただけである。

`isekai-p2p` の `public-udp-service` 例が**同じ罠を 2 度**踏んで（core dump →
ハング）同じ答えを書き残していた。**隣の例が持っている知識は、facade の面の
穴とは別の問題として数えるべきだ**という教訓である。

### 3.25 QUIC ＋ direct path のサンプル —— facade の射程が切れる場所

`rust/examples` に `echo-quic-server` / `echo-quic-client` を足した。UDP 版と
違い、**facade だけでは書けない**。これは D17 = A（facade はセッションで止まり、
framing はアプリのもの）の帰結であると同時に、**その先に必要なものが誰にも
出されていない**という発見である。

**direct path が立つには 4 つ必要で、facade が出しているのは 1.5 個だった。**

| 要るもの | 在処 | facade |
| --- | --- | --- |
| 脚とアプリ QUIC が**同じ registration** | `Registration::new`（`camera_core::new_registration` が包む） | 型も constructor も**無い**（`registration()` setter は型を要求する） |
| 候補（脚の observed address）を **dial 前に**設定 | `portal_core::session::wait_for_observed`（private） | `observed_address()` は出ている（0.5 個） |
| アプリの QUIC | `portal_core::transport::{bind, connect}` | 無い（QUIC 自体はアプリの領分だが、**候補を start 前に入れる**のは転送層の仕事） |
| アドレス変更時の再提示／脚の広告 | `isekai_p2p::direct_path::{reoffer, advertise}` | 無い |
| **経路を direct に移すループ** | `portal_core::path::keep_on_the_best_path` | 無い |

だからサンプルの依存は `isekai-sdk` ＋ `isekai-p2p` ＋ `portal-core` ＋
`msquic-async` になった。**UDP 版が依存 1 本である**ことと並べると、どこで射程が
切れるかがそのまま読める —— これが 2 組に分けた理由である。

**両端が揃わないと direct path は立たない。** クライアントが候補を出し、
サーバが**自分の脚の bind 先を広告する**。片方だけだと「relay のまま・どちらの
ログにも理由が無い」になる（`direct_path` の doc）。サンプルではサーバ側の
`advertise` にその旨を書いた —— 忘れるのはこちら側である。

**移行が見えるようにした。** #402 で `keep_on_the_best_path` に付けた
`PathReports` をクライアントが購読し、`route: relay` → `route: direct (…) --
11 ms` と印字する。`--relay-only` で「候補を出さない」側も見られる。

**facade だけで書けるようにするなら**、`portal-core` の汎用部分
（`transport::{bind,connect}` と `path`）を `isekai-p2p` へ持ち上げ、
`new_registration` / `ObservedAddresses` / `direct_path` と一緒に出すことに
なる。→ **§3.26 でそうした。** この節の表はもう歴史である。

### 3.26 §3.25 の持ち上げ —— direct path を facade だけで駆動する

§3.25 の表の 5 行すべてを `isekai_sdk::quic` に出した。**サンプルの依存が
`isekai-sdk` 1 本になった**ことが、そのまま検証である（`rust/examples` の
QUIC 組は `isekai-p2p` / `portal-core` / `msquic-async` を落とした）。

**どこへ降ろすか（D20）。** `portal-core` の `transport` と `path` を
`isekai-p2p` へ移した。`path` は portal 固有の参照が 1 つ（datagram の最大長）
だけで、あとは完全に汎用だった。`transport` の `bind` は
`isekai-link-utils::make_msquic_async_listener_with` を要し、その隣のコメントは
**「両方のクレートが要るので各呼び出し側に置いておく —— その上の何かが欲しがる
までは」**と書いていた。facade がその 3 番目の呼び出し側で、しかも
`portal-core` には手が届かない。だから `isekai-p2p` が `isekai-link-utils` に
依存する（循環しない。あのクレートはワークスペース内部の葉である）。

**閉包の増分は 4 クレート**（`isekai-link-utils` 自身、`tempfile`、それが連れる
`rustix` と `linux-raw-sys`）。残りは既に共有されていた。測ってから決めた。

**portal の呼び出し側は 1 文字も変えていない。** `portal_core::{transport,path}`
は **shim** として残り、`PORTAL_ALPN` と portal の datagram 最大長を渡す。
これが「本番経路に触る」という §3.25 の懸念への答えである —— 触るのは置き場所
だけで、呼び出し側ではない。

| §3.25 の表 | 出した先 |
| --- | --- |
| 共有 registration | `quic::registration()`（`camera_core::new_registration` と同じもの） |
| dial 前の候補 | `InitiatorSession::wait_for_observed(within, shutdown)` —— `portal-core` が private に持っていたものを降ろした |
| アプリの QUIC | `quic::{bind, connect}`（**ALPN は引数**。アプリのものだから） |
| 再提示／広告 | `quic::{reoffer, advertise, RelayLegs}` |
| 経路を移すループ | `quic::keep_on_the_best_path`（**datagram の最大長は引数**） |

**アプリ固有だったものは引数になった、2 つとも。** ALPN と datagram の最大長で、
どちらも「下の層が知らないこと」である。`LargestDatagram` の `None` は
「このアプリは datagram を送らない」で、そのとき `DatagramStateChanged` は
**何も言わない** —— 送らないアプリに「ピアが datagram を拒否した」と `warn`
するのは、ログが読まれなくなる作り方である。

**証明書は 6 つ目の穴だった。** `quic::bind` は `Option<&EndpointCert>` を取る
——つまり §3.2 の規則で名前が要る—— のに、facade からは**手に入らなかった**。
サンプルは Endpoint トークンを**2 本目**発行して proxy client を組み、
`endpoint_cert::issue` を自分で呼んでいた。`Sdk::certificate(key_path)` にした
ので、ハンドルのキャッシュ済みクライアントを使い、**資格情報は 1 つ**になる。

**その 1 つだけ `SdkError` を返さない。** `endpoint_cert::issue` は 108 行で、
再試行と CSR と attestation を `anyhow` で報告する。選べたのは 3 つで、残りの 2
つの方が悪い: `SdkError` の腕にその文字列を載せると、供給できない `Reading` を
約束することになる。`anyhow::Result` と書くと、**依存を 1 本に保っている
`isekai-sdk` の 2 本目**が `anyhow` になる。だから署名は `std` だけを名乗り
（`Box<dyn Error + Send + Sync>`）、下の層で `issue` が型付けされたら
`Result<_, SdkError>` になる。`ListenerCommand` の返信チャネルと同じ穴を
反対側から見たものである。

**`quic` という 1 つの module**（D19 = B の形）。5 つは一緒に使われ、1 つ欠けると
「relay のまま・理由はどのログにも無い」になる。名前は下の層のままにした
（`quic::keep_on_the_best_path`）—— `listener` module の理由と同じで、どの層の
関数を見ているのか読者に数えさせないためである。

### 3.27 証明書の型付け —— facade の最後の `anyhow`

`endpoint_cert::issue` が `CertificateError` を返す。**§3.26 で残した借りの返済**で、
効果は `Sdk::certificate` の署名に出る: `Box<dyn Error + Send + Sync>` から
`Result<_, SdkError>` に戻り、他のすべてのルートと同じ読み（`outcome()`）になった。

**腕は 3 つ、失敗の数は 8 つ。** 2 ルート、CSR、期限の整形、発行ルートの不在、
返ってきたものについての 2 つの不一致、束の組み立て —— これを 8 腕にすると、
呼び出し側が**実装の手順を読む**ことになる。`Outcome` の規則（「腕は行動で切る」）
に従って 3 つにした:

| 腕 | `Outcome` | 呼び出し側 |
| --- | --- | --- |
| `Proxy { answer, reading }` | `of_proxy` | ルートの読みどおり |
| `Malformed { explain }` | `Malformed` | 両者の食い違い。**再試行は発行枠を 1 つ使う** |
| `Local { step, explain }` | `Rejected` | 何も送られていない。直してもう一度 |

**`Local` を `Rejected` にしたのは `RelayError::Local` からの意図的な逸脱である。**
あちらは `Unreachable` に写し、その理由を「`Outcome` に『このホストが準備できな
かった』腕が無く、作れば型の全読者に届く」と書き、「束縛されたポートは空くこと
もあるので再試行は常に間違いではない」と続けている。ここにそれは当てはまらない
—— parse できない鍵ファイルは 2 回目も parse できず、rcgen が拒んだ CSR は次も
拒まれる。全部に当てはまるのは `Rejected` の定義そのもの（「要求は立たなかった。
**状態は動いていない**ので、直して送り直せる」）で、直すのはこのホストである。
`Unreachable` はそこから目を逸らさせる。

**読みは 2 つに分けた**（`CERTIFICATE_PARAMETERS` / `CERTIFICATE_ISSUE`）。
`certificate-unavailable` は ACME の注文が走っている最中という意味なので、発行
ルートでは**どの status に載っていても待ち**である（`retryable_kinds` は status
より先に見られる）。`certificate-rate-limited` は入れない —— 発行枠で、
`Reading::retryable_kinds` 自身が「days, not seconds」と、まさにこのルートについて
書いている。

**今日の挙動は変わらない**（実際の答えは `503` で、どちらの読みでも `Busy`）。
分けたのは規約に従ったからで、その規約の理由は `SessionError::Proxy` の
`reading` が書いている: 「どちらも今は `PLAIN` で、それはこの間違いが**無料で、
見えない**ときである」。テストは status を変えて規則が見える形で固定している。

**facade が downcast を止めた。** §3.26 の `Sdk::certificate` は `call` の 2 つの
guard（`forget_if_spent` と `401` の 1 回再試行）を当てるために、`anyhow` の
チェーンを `downcast_ref::<ProxyError>()` で掘っていた。今は腕がその答えである。

**残っているのは `ListenerCommand` の返信チャネルだけ**（`oneshot::Sender<anyhow::Result<..>>`）。
facade の表面にある最後の `anyhow` で、`listener` module の doc がそう書いている。

### 3.28 返信チャネルの型付け —— 面の最後の 5 つはまだ残っている

`ListenerCommand` の 5 つの返信チャネルが `SessionError` を運ぶ。

**最初の草稿は「これで facade の面から `anyhow` が消えた」と書いた。嘘である。**
`quic::{registration, bind, connect}`（§3.26 の持ち上げ）と
`ListenerSession::{poll_signaling, subscribe}`（`run` の部品）が `anyhow::Result`
を返したままで、これらを使うアプリの manifest には `anyhow` が残る。
**rustdoc は `anyhow::Result<T>` を `Result<T>` と描画し**、crate 名をリンクの中
だけに置く —— 生成した doc の宣言ブロックを「anyhow」で検索して 0 件だったのを
根拠にしたのが誤りだった。レビューが 5 つを名指しして見つけた。

**約束の弱い形が残っていた。** facade の `listener` module の doc はこう書いて
いた —— 「`anyhow` は `ListenerCommand` の返信チャネルに現れるが、呼び出し側は
名乗り返さなくてよい（`oneshot::channel()` は型を推論し、エラーは `Display` で
読める）。だから依存 1 本の約束は保たれる。保たれないのは**このクレートの面が
全部自前の型である**ことで、だから下の層でこれを型付けする価値がある」。その
請求書を払った。

**1 つの型で 5 つのコマンド。** どれもセッション上の制御プレーン呼び出しで、
`SessionError::Proxy { answer, reading }` がそのまま当たる。型を新設せず
`SessionError` を広げたのは、**チャネルから返信を読む呼び出し側が欲しいのは
1 つの答え**だから。ある呼び出しでは起こり得ない腕が見えるのは、呼び出しごとで
はなく型ごとのエラーの通常の代価である。

**`Bind` 腕の反論が解けた。** そこには「型はこのチャネルで止まる —— 広げると
『無関係な 2 つのうちどちらか』を言う型になる」と書いてあった。失敗源は 2 つ
（接続を読む `ProxyError` と `bind` の `SessionError`）で、**形が違ったから**で
ある。両方を `SessionError::Proxy` にすると形は 1 つになり、違いは `reading`
だけになる —— それが reading を一緒に運ぶ理由そのものである。

**読みを 3 つ足した**（`CAPABILITY_ISSUE` / `PAIRING_CREATE` / `CONNECTION_READ`）。
前 2 つは `PLAIN` で、**それは決定である**: パスに listener id が載る `404` は
リースの失効に*見える*が、その slug はこのルートで観測されていない。
`PEER_CONNECT` が「知っている `listener-not-found` は public-listener ルートの
もので、connect ルートが再利用していると仮定するのは `gone_kinds` が警告する
推測だ」と書いている。同じ推測はしない。

`CONNECTION_READ` も `PLAIN` である。**最初は `not_found: Vanished` にし、それは
間違いだった**: `Outcome::Vanished` がこのルートの `404 connection-not-found` を
名指ししているのは本当だが、status で読むと**本文の無い `404`**（中間装置のページ、
base path の誤り、ルートを持たないプロキシ）も同じ答えになる —— `GRANT_REVOKE`
が slug で読む理由としてまさにそれを挙げている。`proxy_url` を間違えたリスナーが
全ての bind を「接続はもう無い」と報告し、`Outcome::Vanished` の契約に従う
呼び出し側はそれを忘れていき、設定ミスを指すものは何も残らない。slug で読む
手は `Reading` に無い（`gone_kinds` は `AlreadyGone` になる）ので、
`vanished_kinds` を足すか `PLAIN` のままにするかで、**まだ誰も分岐していない
1 ルートのために型を広げない**方を選んだ。テストは逆向きに固定している。

**残っている `anyhow` はどこか。** facade の面に 5 つ（上記）。`isekai-p2p` の
内部にも（`certificate_request`、`bundle`、`dev_cert` —— いずれも rcgen の失敗で、
外部呼び出し側が 5〜8 ある）。**D15 = B の適用は完結していない** —— 完結したのは
返信チャネルで、次は `quic` の 3 つと `poll_signaling` / `subscribe` である。

### 3.29 token store からの `Credential` —— 4 段を 1 段にする

`Credential::from_token_store(store, register)` を `isekai-p2p` の
`Credential::auth0` / `enrollment` の隣に足した。返すのは
`Result<Credential, TokenStoreError>`。

**根拠は examples にあった。** `echo-server` / `echo-client` /
`echo-quic-server` / `echo-quic-client` の 4 本はいずれも
`examples/src/lib.rs` の `sign_in` を共有しており、その中身は
「ファイルを読む → refresh できる source を作る → 最初のトークンを取る →
refresh の書き戻し先を指定する」の 4 段だった。利用者が 4 本とも同じものを
書いていたなら、それは層に属する（§3.26 の持ち上げと同じ判断）。

**4 段は決定 1 つである。** 「この path に保存されたサインインを使う」が決定で、
残りは手続きである。とりわけ 4 段目の書き戻し先は `store` 自身しか正解が無く、
`None` を渡すとプロセスが行った refresh が黙って失われる —— Auth0 トークンの
寿命を超えて走るセッションが、後で痛い形で気づく種類の間違いである。
collapse する価値があるのはこの性質ゆえで、「短いから」ではない。

**それ以外は決定のまま残した。** URL 2 つ、`protocol`、`key`、`register` は
呼び手のものである。`P2pConfig` 全体を作るコンストラクタは**置かない** ——
§3.1 の「`P2pConfig` に `Default` を置かないのは意図的で、どのフィールドも
決定であり、最短の書き方が勝手に選ぶものであってはならない」に反するからだ。
README の sign-in は 31 行から 23 行になり、import は 3 つ減った。
**複製は 4 本ではなく 5 本あった** —— `isekai-p2p/examples/public-udp-service.rs`
も同じ 4 段を書いており、レビューが見つけた。そちらも 1 行にした。20 行には
届かない。届かせるには deployment を選んでやる必要があり、それはアプリが
自分で選んだと知っているべき唯一のものである。

**`TokenStoreError` は 2 arm。** 最初の草稿は構造体 1 つにし、「どう失敗しても
呼び手がすることは同じ『サインインを求める』だから arm を分ける理由がない」と
書いた。**これは誤りで、レビューが覆した。** `auth0::RefreshError` は
`SignInRequired`（「サインインし直す以外に抜け道はない」）と `Transient`
（「ネットワーク、5xx、解析できない body —— **再試行の価値あり**」）を既に
区別している。両方を `Reauthenticate` で報告すると、サーバが混んでいただけの
相手をブラウザのサインインに送り込む。

よって `SignInRequired` → `Outcome::Reauthenticate`、`Transient` →
`Outcome::Busy { after: None }`（「また来て」。Auth0 の失敗は retry-after を
運ばないので `after` は無し —— `Outcome` 自身が「呼び手が勝手に計算した待ちは
より悪い答え」と書いている）。見分けは `anyhow::Error::downcast_ref::<RefreshError>()`
で付く。`RefreshError` が `std::error::Error` を実装しており、
`anyhow::anyhow!(e)` が型を保つことを実測で確かめた。

**arm は呼び手ができることで切る**（§4.1）——これ自体は正しい原則で、間違って
いたのは「できることは 1 つ」という事実認識の方だった。`path()` を持つのは、
出す文がほぼ常に「まずサインインしてください」で、その文はどのファイルを見たかを
言わないと役に立たないからである。

**メッセージの path は load 側では前置しない。** `RefreshingAuth0Token::load`
自身が "no stored Auth0 tokens at {path}" を付けるので、前置すると名前が 2 度
出る —— `examples/src/lib.rs` のコメントが禁じている、まさにそれをやっていた。
`auth0_token` 側は「the Auth0 session has ended」で path を言わないので前置する。
構築子を `unreadable` と `refused` の 2 つに分けたのはこのためである。


## 4. 横断的な事項

### 4.1 エラー — 既決（Q2）

`Outcome` / `Reading` をそのまま SDK の面に出す。`ProxyError` も一緒に出す
（`outcome` の doc が書いているとおり、読みと原因は両方要る）。
**本文書で足すものは無い。** 唯一の残件は §3.3 の `Reading` 揃え。

### 4.2 通知（Q5）— 先例を広げる

`isekai-client-ffi` の `FrameSink`（`lib.rs:206`）が
`on_frame` / `on_state` / `on_path` / `on_rtt` / `on_log` を境界の向こうへ渡していて、
Kotlin と Swift に実装がある。`portal-client-ffi` は `is_closed()` のポーリングだけ。
つまり**設計の先例は既にあり、非対称なだけ**（surface §6）。

| | 選択肢 | |
| --- | --- | --- |
| A | Rust 側は `watch`/`broadcast`、FFI 境界はコールバック trait（`FrameSink` の一般化） | **採用** |
| B | ポーリングだけ | |
| C | ストリーム型を境界に出す | |

A の形は `SessionObserver { on_state, on_path, on_rtt }` で、
`on_frame` は camera 固有なので SDK の面ではなく camera 側の拡張に残す。

**6a / 6b に割った**（D18）。`on_state` は FFI の背景タスクが既に知っている
（「どちらの理由で終わったか」を select の腕が持っている）ので、すぐ出せる。
`on_path` / `on_rtt` の出所は `portal_core::path::keep_on_the_best_path` で、
**そこは `tracing` にしか報告していない** —— 送り先が無い。camera 側には
先例があり（`camera_core` の `Option<mpsc::Sender<PathEvent>>`、既定 None で
`tracing` は常に出す）、それを `portal-core` に持ち込むのが 6b である。
**先に 6a を出す理由**: アプリが 4 秒ポーリングを捨てられるのは `on_state`
だけで足り、6b はそれに methods を足す変更になる（両アプリがこのリポジトリ内
なので、record のフィールド追加と同じ代償である）。

### 4.3 semver と層（Q6）— D2 = B で決着

今は 2 クレートとも `version.workspace = true` で、ワークスペース（v0.10.2）と一体。
**facade だけが semver を約束し、内部 2 クレートはワークスペース版のまま**。
外に出す面と内部の面に別の寿命を与える、というのが D2 = B を選んだ理由そのものである。

**そのために要る例外（0.4 で明記）**: `rust/Cargo.toml` は
「**一つの版をワークスペース全体で**。すべては単一のタグで切られる」と書いていて、
各メンバは `version.workspace = true` でそれに従っている。facade が自分の線を
引くなら、**facade だけが `version.workspace` を使わない**という例外になる。
例外を作る判断そのものは D2 = B に含まれるが、ワークスペースの規則に
一行書き足す必要がある。

**crates.io には今出せない**: 依存に git-rev 固定の `h3` 系 3 本
（`rust/Cargo.toml:39`–`:41`）と、submodule を指す path 依存
（`axum-h3`, `h3-util`, `msquic-async`、同 `:25`, `:42`, `:52`）がある。
したがって「外に出す」は当面 **git / vendored での利用**を意味し、
semver はその上での約束である。publish を望むなら依存の形を先に変える話になる。

残るのは facade の最初の版だけで、これは実装時の判断になる
（`0.1.0` か、ワークスペースに合わせた `0.10.x` か）。
**面が固まる前に `1.0` を約束しない**、という点だけ先に書いておく。

### 4.4 FFI 2 本（Q7）

| | 選択肢 | |
| --- | --- | --- |
| A | facade の上に薄い 2 本を残す | **採用** |
| B | 1 本に統合する | |

A。2 本は**別のアプリの都合**（frame sink があるかどうか、同意の面があるかどうか）を
持っていて、統合すると片方に要らない面が入る。共通の下地は facade が担う。

## 5. SDK に出さない面

- **消費者ゼロの 4 件**（surface §8）: `delete_public_listener`,
  `get_peer_listener`, `peer_connect_with_grant`, `ProxyClient::get_certificate`。
  面を狭める好機だが、**畳むかどうかは SDK の面に出さないことと別**（§10-4）。
  本文書の提案は「SDK の面に出さない」だけで、クレートから消すことは提案しない。
- **低位の面**: `DatapathHook`, `BindSession`, `MasqueClientEvent`,
  `open_public_bind_session`。**D9 — facade がこれを再輸出するか**（D2 = B から派生）:

  | | 選択肢 | 得るもの | 失うもの |
  | --- | --- | --- | --- |
  | A | facade は再輸出しない。要る利用者は `isekai-p2p` に直接依存する | semver の約束が面の広さと一致する。facade が小さく保たれる | 「SDK だけで足りない」利用者が 2 クレート見ることになる |
  | B | facade が `low` として再輸出する | 入口が 1 つ | 約束していない面が facade の名前空間に入る。semver の線が曖昧になる |

  **決定: A。** facade を足した理由は「約束する面を切り出す」ことなので、
  約束しないものを同じクレートに入れると理由が消える。repo 内の依存なら
  2 クレートでも不便はない。外部利用者から要求が出たら B へ上げる。

  **「降りる」側の例を 0.4 で差し替えた**: `DatapathHook` を挙げていたが、
  **本番の利用者はいない** —— `camera-core/examples/validation_loss.rs` と
  `portal-core/tests/loopback.rs` だけで、`channel-masque` 自身の doc も
  「a test instrument」と書いている（api_review §3.4 も「テストと example のみ」）。
  `camera-core` が低位に留まる本当の理由は §3.5 段 2 の **QUIC 面**（ストリームと
  データグラム）である。

  **範囲の限定**（D8 = C1 との整合、§3.7）: ここで言う「低位」は
  **データパスと bind の内部**である。`shutdown_msquic` / `drain_msquic` は
  利用者が守る契約なので facade 側に出す。`camera-core` は §3.5 段 2 の QUIC 面の
  ために `isekai-p2p` に直接依存したままになり、repo 内では facade と 2 本が同居する。
- **計測の駆動**: `measure_for_connect` は接続経路が内部で呼ぶ（surface §5）。

## 6. 判断の一覧

選んだ理由は各節にある。ここは**何が確定したか**だけを書く。

| | 判断 | 決定 | 確定したもの |
| --- | --- | --- | --- |
| D1 | ハンドルの所有（Q4） | **C** 入口だけ | 7 群すべての第一引数は `Sdk`。`close()` は msquic を閉じない |
| D2 | クレートの見せ方 | **B** facade クレート | semver は facade だけが約束。`agent` は載せ替えまで残す |
| D3 | 非同期の形 | **A** async | facade は `async fn`。ランタイムは利用側のもの |
| D4 | サインインの駆動 | **A** 受け取るだけ | `Auth0TokenSource` と `AssertionSource` を**両方** trait として出す |
| D5 | revoke の `Reading` | **A** 揃える（確認が先） | 到達可能性の確認 → 厳しい側へ揃える → 確認できない分だけ文書化 |
| D6 | `Narrowing` / `device_name` | **A** 出す | `P2pConfig` のフィールドとして `Sdk::open` に出す（`connect` の引数ではない）。FFI は設定の形が動くので載せ替えと同時 |
| D7 | 締め切り（Q3） | **C** ハンドル既定＋上書き | 既定は 30 s / 60 s。読みは既にある（`Unreachable::Deadline`）ので、要るのは作る側 |
| D8 | 終了順序 | **C1** 自分のセッションだけ | msquic を閉じるのはプロセスの持ち主。`shutdown`/`drain` は facade に出す |
| D9 | 低位の面の再輸出 | **A** 出さない | 「低位」はデータパスと bind の内部。`camera-core` は QUIC 面のため 2 本に依存したまま |

0.4 のレビューで前提が動いて立ち上がった 2 つも、0.5 で決まった。

| | 判断 | 決定 | 確定したもの |
| --- | --- | --- | --- |
| D10 | `list_grants` / `revoke_grant` の名前 | **A** facade を唯一の名前に | アクセサは `ProxyClient` を直接呼び `anyhow` を継がない。`ListenerSession` の 2 つは配管として残る |
| D11 | `redeem` 1 本を足すか | **A** 足す | Enrollment Key は**何だったか言って断る**。読みは `Reading` の `fixable` 側 |

§7 段 2 に入って、さらに 2 つ出た（§3.8）。

| | 判断 | 選択肢 | 推奨 | 決まらないと止まるもの |
| --- | --- | --- | --- | --- |
| D12 | 棚卸し側の読み | — | **決定 C**（2b で実装済み。8 シグネチャ、呼び出し側は 1 箇所だけ変わり簡単になった） | — |
| D13 | Endpoint トークンの取得 | — | **決定 B**（`REFRESH_MARGIN = 60s` の先例に倣う） | — |
| D14 | トークン発行の読み | — | **決定 B**（実装済み。`TokenError` 3 腕。`Outcome` の腕は増やさず、`with_context` を 1 つ足した） | — |

段 2a を書いて、さらに 1 つ出た（§3.10）。

| | 判断 | 選択肢 | 決定 | 確定したもの |
| --- | --- | --- | --- | --- |
| D15 | アクセサの失敗の型 | 畳む / 2 腕 / 不透明 | **B** 2 腕＋`outcome()` | `SdkError { Token, Proxy { source, reading } }`。`Reading` は**ルートの隣**（`proxy::reading`）に置く |

段 2a のレビューが 1 つ立てた（§3.10）。

| | 判断 | 選択肢 | 推奨 | 決まらないと止まるもの |
| --- | --- | --- | --- | --- |
| D17 | ポート面を facade に載せるか | セッションで止める / SDK が framing を採用 / 別クレート | **A** セッションで止める | facade は protocol を約束しない。`connect()` は `InitiatorSession` を返し、ポートは各アプリのもの |
| D19 | §3.23 の穴をどう閉じるか | 出さない（アプリが下の層を見る）/ 群と module で出す / facade 独自の型で包む | **B** 群と module で出す | 「アプリの依存は 1 本」（D2 = B）が穴の分だけ嘘になる。包む案は、facade がセッション型をそのまま手渡す設計と噛み合わない（§3.24） |
| D18 | 段 6 を 1 回で出すか | 一括 / `on_state` を先に出し path・rtt を後に | **B** 2 回に割る | `on_state` は FFI の背景タスクが既に知っていて 4 秒ポーリングを捨てられる。`on_path` / `on_rtt` の出所（`portal_core::path`）には送り先が無く、作る作業である（§4.2 / §3.21） |
| D20 | 汎用の `transport` / `path` をどこに置くか | `portal-core` に残す（facade が複製する）/ `isekai-p2p` へ降ろす / facade に持ち上げる | **B** `isekai-p2p` へ降ろす | `bind` の隣のコメントが「その上の何かが欲しがるまで各呼び出し側に置く」と予告していた。facade はその 3 番目の呼び出し側で、`portal-core` には手が届かない。`isekai-p2p` が `isekai-link-utils` に依存する（閉包 +4、実測）。portal の呼び出し側は shim で無変更（§3.26） |
| D16 | 制御プレーン呼び出しの締め切り | 掛けない（利用者が包む）/ 3 つ目の既定値を足す / 呼び出しごとに引数 | **A** 掛けない | 面は締め切りを持たない。逃げ道（`tokio::time::timeout`）を文書化し、3 つ目を足す余地は `#[non_exhaustive]` が残す |

**決定 A。** `Deadlines` の 2 つは「引き換え」と「接続」で、**どちらも計測された
数である**（FFI が「人が待つ時間」から選んだ）。制御プレーンの要求は 3 つ目の
量で、誰も計測していない —— ここで既定値を発明するのは D7 = C が避けたこと
そのものなので、面は締め切りを持たず、利用者が
`tokio::time::timeout(d, sdk.tickets().list())` で包めることを文書化する。
`Deadlines` は `#[non_exhaustive]` なので、**計測された 3 つ目の数が出てきた
ときに足すのは破壊的変更にならない** —— A は B を閉じない。

**残っているのは事実として書いておく**: ストリームを受けて答えないプロキシに
対して、包まなかった呼び出しは止まったままになる。それを面の既定で隠すのでは
なく、呼び出し側が選ぶという決定である。

これで §9 の 7 問には答えが付いている。本文書が出した判断は **19** で、
**すべて決定済み**。

Q5（通知）と Q7（FFI 統合）は §4.2 / §4.4 に答えがあり、`FrameSink` という先例が
あるので**判断ではなく作業**である。Q2 と Q6 は既決（§0、§4.3）。
これで api_review §9 の 7 問はすべて答えが付いた。

## 7. 作る順

判断は尽きたので、以下は作業の順である。**各段がそれ自体で出せる**ように切った。

1. **facade クレートの骨格** — `Sdk::open` / `async fn` / `Deadlines` の既定と、
   `Auth0TokenSource` / `AssertionSource` の再輸出、`shutdown` / `drain`
   （D1, D2, D3, D4, D7, D8, D9）。入口の形がここで固まる。中身は空でよい。
   `version.workspace` の例外（§4.3）もここで入れる。
2a. **群アクセサ（発行側）の create / list**（実装済み）— §3.3。
   `grants().create/list`、`tickets().create/list`、
   `provisioning_keys().create/list/redemptions` の **7 本**。
   **D13 = B** のトークンキャッシュ（`renew_delay` 共有）と **D15 = B** の
   `SdkError` がここで入る。`grants()` の 2 本は `ProxyClient` を直接呼ぶ
   （D10 = A）。
2b′. **revoke 3 本**（実装済み）— D5 を実行した。3 本は**知っていることが
   それぞれ違う**（§3.12）ので、「揃える」の答えは 3 本同じ読みではなく
   「知っている分だけ言い、知らない分は黙る」になった。
2b. **棚卸し 3 モジュールを型付きの失敗に**（D12 = C、実装済み）。`isekai-p2p` の
   `endpoints` / `enrollment` / `membership` の 8 シグネチャ。**動いた呼び出し側は
   `portal-core/src/agent.rs` の 1 箇所だけ**で、`portal-client` の 10 箇所は
   `.context(..)?` で anyhow に入れているので無変更だった（`portal-server` は
   この 8 つを呼んでいない）。**facade より先に下を直す**段で、ここだけは
   「素通し」ではない。
2c. **群アクセサ（棚卸し側）**（実装済み）— §3.2。`endpoints().list/get/revoke`、
   `enrollment_keys().issue/list/enrollments/revoke`、`me()` の **8 本**。
   2b が型を付けてあるので素通しだが、**認証が発行側と違う**ことが面に出た
   （下記）。
3a. **`redeem` 1 本**（実装済み。§3.4、D11 = A）。`enr1_` は名指しで断る。
   **もう 1 つ断るものが実装で出てきた**: `iskt1_` の転送リンクは
   **どのプロキシで引き換えるかを名乗る**ので、ハンドルの設定と比べて違えば
   断る —— 引き換えは使ったプロキシにこの Endpoint のトークンを送るので、
   宛先をチケットから取ってはいけない（`portal-client` の `check_ticket` が
   同じことをしている）。
3b. **点検の要約**（実装済み。§3.6）。`inspect().relays()` と
   `relays_with(ProbeOptions)`。**三状態を潰さない** ——
   `None`（このプロキシは近さで選ばない）／空の一覧（登録リレーが無い）／
   測定結果。`paths()` / `observed()` は**セッションを要する**
   （`path_preference` の状態と `ObservedAddresses` は接続ごとのもの）ので、
   `connect()` / `listen()` と同時に出す。
4a. **セッション面（掛け側）**（実装済み）。`sdk.connect(peer)` の builder と
   `session()`。**ポート面は出さない** —— D17 = A（下記 §3.16）。
4b. **セッション面（受け側）**（実装済み）— `sdk.listen(forward_to)` の builder と
   `session()`。4 変種（`create` / `_with_options` / `_with_token` /
   `_with_token_and_options`）を 1 つに束ね、ハンドルのトークンを使う。
5a. **portal FFI の載せ替え ＋ D6**（実装済み）。`portal-client-ffi` は
   `isekai-sdk` に依存し（`portal-core` は protocol のため残る）、
   `PortalConfig` が `device_name` と `protocols` を受ける。lock も作り直した。
   レビューで**「送る前に断る」が 2 つ戻った** —— `redeems_as` と
   narrowing の検査（§3.18）。
5b. **カメラ FFI の D6**（実装済み）— `isekai-client-ffi` も同じ 2 値を固定して
   いた（`ios-camera-client` ＋ `narrowing: Default`、2 箇所）。**載せ替える先は
   無い**（この FFI は `camera-core` 経由で、`isekai-p2p` に直接依存していない）
   ので、やったのは D6 だけ。**固定値の方が portal より悪かった**（§3.19）。
5（旧）. **FFI 2 本を facade に載せ替える** + **D6 の 2 項目**を同時に出す（§3.5）。
   Kotlin / Swift に届く変更はこの 1 回にまとめる。
   **`portal-client-ffi` は自分のワークスペース**で、自分の tracked な
   `Cargo.lock` を持つ（`rust/Cargo.toml` がその理由を書いている: 古いままだと
   タグを切った後に `cargo build --locked` が落ちる —— 0.7.0 がそれで FFI を
   壊して出た）。facade を向け直す**同じ段でロックを作り直す**。
6a. **通知を `portal-client-ffi` に広げる**（実装済み。§4.2 / §3.20）。
   `SessionObserver { on_state }` と 4 状態。Kotlin の 4 秒ポーリングは
   push に替わった（`is_closed()` は別の問いに答えるので残る）。
6b. **`on_path` / `on_rtt`**（実装済み。§3.21）。`portal_core::path` に
   `PathReports`（`watch`、両半分 optional）を足した。**camera の遷移流しでは
   なく「今の姿」**を渡す —— あちらと違い、このループは全体像を持っている。
   CLI は `PathReports::default()` で何も払わない。
7. **`Reading` 揃え**（D5）。先に 3 ルートの `409` の到達可能性を確かめる。
   揃った分だけ面に出し、残りは差を文書化する。

1 と 2 は面を足すだけなので、既存の利用者（`portal-core`, `camera-core`）は
どちらも触らずに済む。利用者が動くのは 5 からである。

## 8. 参照

- `docs/p2p_sdk_surface_from_portal.md` — 7 群（本文書の入力）
- `docs/p2p_sdk_api_review.md` — 現状の API と Q1–Q7
- `docs/p2p_sdk_error_type.md` — `Outcome` / `Reading`（Q2 の答え）
- `docs/p2p_sdk_error_classification.md` — 8 種の失敗の判定材料
- `docs/p2p_library_plan.md` — クレート分割の経緯
