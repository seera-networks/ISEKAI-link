# portal のサーバに名前で呼びかける計画（別名と名乗りの併用）

`portal-client` と ISEKAI Companion で、接続先のサーバを `ep:…`（64 文字）ではなく
`epyc` のような名前で指定できるようにする。

この文書は計画のみで、コードは含まない。2027-01-01 時点の main（`7b86cd1`）と
ISEKAI-link-server の `docs/p2p_connect_spec.md` を読んで書いた。

---

## はじめに：何をしたくて、何に困っていて、どう嬉しいのか

### やりたいこと

手元の Windows のノート PC から、別の場所にある Linux サーバ（ここでは `epyc` と呼ぶ）に
ssh でログインしたい。どちらも NAT の内側にあるので、直接はつながらない。そこで `epyc` で
`portal-server` を動かし、ノート PC で `portal-client` を動かして、ノート PC の `10022` 番を
`epyc` の ssh につなぐ。

```sh
portal-client --map 10022:ssh      # これで ssh -p 10022 localhost が epyc に届く、はずだった
```

### いま困っていること

このノート PC は、以前に別のマシンともペアリングしていた。すると上のコマンドは止まる。

```
Error: paired with 2 portal servers; name one with --peer:
  ep:2b8d4f60a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3d5,
  ep:7f3c9e21d4a85b6f0c1e2d3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c
```

ここから先で、次の 3 つに困る。

1. **どちらが `epyc` なのか、手元では分からない。** 出てくるのは 64 文字の ID だけである。
   確かめるには `epyc` にログインして鍵のファイルを見るしかないが、そのログインができなくて
   困っている。
2. **64 文字を打つことになる。** 実際に 1 文字落として、`nothing reachable at ep:…`
   （届く相手がいない）というエラーになった。打ち間違いなのか、サーバが止まっているのかも
   区別できない。
3. **同じ 64 文字が、あちこちの設定に広がる。** ssh の設定、Companion の `companion.toml`、
   自動化のスクリプトなど。マシンを作り直して ID が変わると、全部を書き換えることになる。

### この計画で変わること

| 場面 | いま | この計画の後 |
| --- | --- | --- |
| 接続先を指定する | `--peer ep:7f3c9e21d4a85b6f0c1e2d3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c` | `--peer epyc`。別名が無くても `--peer ep:7f3c` で足りる |
| ペアリングする | 貼る行にあるのは ID だけ。名前は後から自分で付ける | 貼る行に `--alias epyc` が入っていて、貼るだけで名前も付く |
| 2 台とペアリングしていて止まったとき | 64 文字の ID が 2 つ並ぶだけ | `--peer epyc  ep:7f3c9e21…  announces: epyc` のように、名前とサーバが名乗るホスト名が並ぶ |
| どのサーバとペアリングしているか調べる | 方法が無い | `portal-client --peers` で一覧が出る |
| Companion の設定 | `server = "ep:7f3c9e21…"`（64 文字） | `server = "epyc"` |
| マシンを作り直して ID が変わった | ID を書いた所を全部書き換える | 別名を付け替えるだけ（`--alias epyc --peer <新しい ID>`） |

### どう嬉しいのか

- **迷わない。** エラーにも一覧にも、どのマシンかが名前で出る。サーバにログインして
  確かめに行く必要が無い。
- **打ち間違えない。** `epyc` の 4 文字で済む。打ち間違えても「そんな別名は無い」と言われるので、
  サーバが止まっているのと区別できる。
- **設定が読める。** ssh の設定や `companion.toml` を見て、どこにつながるかが分かる。
  64 文字の ID が並んだ設定は、書いた本人にも読めない。
- **安全性は下がらない。** 接続先を決めるのは、手元で自分が付けた別名だけである。
  サーバが名乗る名前は表示にしか使わないので、別のサーバが `epyc` と名乗っても、
  そちらにつながることは無い（§0）。

---

## 0. 結論

**名前は 2 種類に分け、接続先を決めるのは手元の名前だけにする。**

| | 別名（alias） | 名乗り（announced name） |
| --- | --- | --- |
| 誰が付けるか | クライアントの利用者 | サーバの運用者 |
| どこにあるか | クライアント端末のファイル（`portal-aliases.json`） | サーバのリスナの `metadata.label` |
| いつ見えるか | いつでも（オフラインでも） | サーバが動いていて、Grant がある間だけ |
| 信頼できるか | できる（自分で書いた） | できない（自己申告。誰でも `epyc` と名乗れる） |
| 使い道 | **接続先の指定**（`--peer epyc`、`server = "epyc"`） | **表示**（一覧とエラーで ID の横に出す）だけ |

ssh でいえば、別名は `~/.ssh/config` の `Host`、名乗りはサーバのホスト名にあたる。
接続先を名乗りで決めないのは、名乗りが Proxy を経由して届く自己申告であり、
Pinning（Proxy の言い分を鵜呑みにしない仕組み、`docs/pqc_key_continuity_plan.md`）と
同じ理由で、接続先の決定に使ってはならないからである。

別名の初期値は、名乗りからではなく、**ペアリングのときにサーバが印字する行**から取る（§4.3）。
その行は Endpoint ID と同じく、サーバの画面から利用者の手で運ばれ、Proxy を通らない。

![別名は接続先を決め、名乗りは表示するだけ。別名の初期値はペアリングの行の --alias で届き、Proxy を通らない](diagrams/portal-names-two-kinds.svg)

| 項目 | 決定 |
| --- | --- |
| 別名の保存先 | ユーザーごとの設定ディレクトリの `portal-aliases.json`。`portal-peers.json` には入れない（§3.2） |
| 別名の書式 | `[a-z0-9][a-z0-9-]{0,62}`。大文字は小文字にして保存する。`ep:` で始まるものは書式上ありえない |
| 別名の一意性 | 1 つの別名は 1 つの Endpoint ID だけを指す。1 つの Endpoint ID に付く別名は 1 つ |
| `--peer` の解釈 | `ep:` で始まれば ID。64 文字に足りなければ、**手元のペアリング記録**の中で一意な前方一致を探す（§3.3）。それ以外は別名として引く。**名乗りでは引かない** |
| ペアリングの行 | `portal-server --pair` が印字する貼り付け用の行に `--alias <名前>` を足す（§4.3） |
| 名乗りの既定値 | `--device-name`（登録時に付けた名前）があればそれ、無ければ OS のホスト名。`--announce-name ""` で名乗らない（§7 Q1）。ペアリングの行の名前も同じ規則で決める |
| 名乗りの表示 | 制御文字と双方向制御文字を除き、64 文字で切る。必ず「名乗り」と分かる形で出す |
| プロトコル | **変更なし**。`metadata` はすでに仕様にある（spec §8.2.1、§8.10） |
| 公開 crate | `isekai-p2p-core` に `create_peer_listener_with_metadata` を足す。既存の関数は残す（§7 Q3） |
| Proxy | `metadata` を 1 KiB に制限する（ISEKAI-link-server、§7 Q4） |

---

## 1. 背景：実際に詰まった手順

「はじめに」の場面で、利用者は実際に次の順で詰まった（2026-12-31）。

1. `portal-client --key …/portal-client.pem --map 10022:ssh` が、2 台とペアリングしている
   という理由で止まった（エラーは「はじめに」のとおり）。
2. どちらが `epyc` か調べるため、候補のマシンで `portal-server.pem.id`（鍵の隣にある ID の
   ファイル）を見比べる、という手順を案内された。
3. 片方の ID を手で打ち、末尾の 1 文字を落とした。エラーは
   `nothing reachable at ep:7f3c9e21…b7c8d9e0f1a2b3`（正しくは末尾が `…f1a2b3c`） で、打ち間違いとは分からなかった。
4. つながった後も、ssh の設定、これから入れる Companion の `companion.toml`、別のツール
   （ssh の接続先を登録して使うもの）に、同じ ID を書くことになった。

---

## 2. いまの仕組み（2027-01-01 の main）

- **`portal-peers.json`**（`isekai-p2p/src/peer_store.rs`）はサーバごとに
  `paired`、`sticky`、鍵履歴の head と digest、`forked_at`、`identity_checked_at` を
  持つ。名前の欄は無い。**`remember_pairing` は記録を作り直す**（鍵履歴の分岐から
  抜ける手段であるため）。
- **リスナの `metadata`** は spec §8.2.1 で定義済みで、「任意のラベル。Proxy は解釈
  しない」。§8.10 は **`metadata` は接続を許可した Endpoint にも見える。表示名以上の
  情報を入れないこと** としている。Proxy 側のサイズ上限は要求本文の上限だけで、
  `metadata` 自体には無い。
- **`ProxyClient::create_peer_listener(protocol, ttl)`** は `metadata` を送らない。
  `camera-core::display_name` は `metadata.label` を読むが、このリポジトリで書いて
  いるものは無い。
- **ペアリングの応答（`Grant`）にサーバの名前は入っていない。** ペアリングは
  サーバが動いていなくても成り立つ（`docs/portal.md` §3）ので、名乗りは
  `GET /v1/peer/listeners` で、サーバが動いているときにしか得られない。
- **Companion** は `companion.toml` の `server = "ep:…"` をそのまま使う
  （`companion-core/src/hosts.rs`）。`ep:` で始まらない値をエラーにするテストがある
  （同 491 行目）。
- **サーバを名指ししないと止まる経路は 2 つある。** ピン留め（`sticky`）した相手が 2 台以上なら、
  `isekai-p2p/src/peer.rs` の `name_the_peer` が先に `PinRefused::NameThePeer`
  （`this device has pinned more than one (…)`）を返す。これは手元の記録だけで決まり、
  Proxy に問い合わせる前である。そうでなければ、Proxy の一覧を見た後で
  `portal-core/src/session.rs` の `NameTheServer` になる。
- **`portal-server --pair` は、貼り付け用の行を印字する**
  （`The peer runs: portal-client --pair <code> --peer <ID>`、`portal-server/src/main.rs`）。
  ID を URI ではなく `--peer` で渡すのは、cmd.exe で `&` が切れるのを避けるためである。
  `--pair` と一緒に使う `--peer` は、全長の ID でなければ拒否される
  （`portal-client/src/main.rs` の `pairing_input`）。
- **サーバは、運用者が付けた名前をすでに持ちうる。** `--device-name` は登録時に Identity に
  記録される（`portal-server/src/main.rs`）。既定値は無い。

---

## 3. 別名（クライアント側）

### 3.1 使い方

```sh
# ペアリングと同時に付ける
portal-client --register --pair K7QM-3XPD --peer ep:7f3c…a2b3c --alias epyc

# ID の先頭だけで指定する（手元のペアリング記録の中で一意なら）
portal-client --map 10022:ssh --peer ep:7f3c

# ペアリング済みのサーバに後から付ける・付け替える・外す
portal-client --alias epyc --peer ep:7f3c…a2b3c
portal-client --alias epyc --peer ep:2b8d…e3d5   # 付け替えは拒否。先に外す
portal-client --unalias epyc

# 使う
portal-client --map 10022:ssh --peer epyc
```

```toml
# companion.toml
[host.epyc]
server = "epyc"
ports  = { "tcp/22" = "ssh" }
```

### 3.2 保存先を `portal-peers.json` と分ける理由

- **古いクライアントが書き戻すと消える。** `PeerRecord` は未知の欄を読み飛ばして
  書き戻すので、別名を入れた版と入れていない版が同じ利用者で混在すると、別名が黙って消える。
  Companion は自分の `portal-client` を同梱するので、別に入れたリリース版の `portal-client` と
  同じ PC に並ぶことは普通に起こる。
- **ペアリングのやり直しで消えてはならない。** `remember_pairing` が記録を作り直す
  のは鍵を信頼し直すためで、名前とは関係が無い。同じファイルに置くと、その関数に
  別名だけは残すという例外を足すことになる。
- **`portal-peers.json` は Pinning の根拠である。** 表示のための欄を足して、その
  ファイルの読み書きの経路を増やしたくない。

形は次のとおり。書き込みは `portal-peers.json` と同じく、プロセス内のロックと
`secret::write_secret` による原子的な置き換えで行う。

```json
{ "aliases": { "epyc": "ep:7f3c…a2b3c", "laptop": "ep:2b8d…e3d5" } }
```

**読めないファイルは空として扱わず、エラーにする**（`portal-peers.json` と同じ方針）。
空として扱うと別名が解決できず、`--peer epyc` が「そんな別名は無い」になるだけなので
危険は小さいが、原因が分からなくなる。

### 3.3 解決の規則

![--peer の値が 64 文字の ID ならその ID、ID の先頭なら手元のペアリング記録から一意に選び、それ以外は別名ファイルを引き、無ければエラー。名乗りでは引かない](diagrams/portal-names-resolve.svg)

1. `--peer` の値が `ep:` と 64 文字の 16 進数なら、そのまま Endpoint ID として使う（いまと同じ）。
2. `ep:` と、それより短い 16 進数（4 文字以上）なら、**手元の `portal-peers.json` でペアリング済み
   （`paired`）の ID** の中から、前方一致するものを探す。1 つだけならそれを使い、使った全長の ID を
   表示する。0 個か 2 個以上ならエラーにし、候補を並べる。
   - **Proxy の一覧とは照合しない。** 一覧は Proxy の言い分で、前方一致で選ぶと、同じ先頭を持つ
     鍵を作った相手に誘導されうる（`isekai-p2p-core/src/proxy.rs` の前方一致鍵についての注意と同じ）。
     手元の記録は自分がペアリングした相手だけである。
   - `--pair` と一緒に使う `--peer` は、これまでどおり全長に限る（ペアリングを結び付ける ID なので）。
   - `--allow` で手動で作った Grant の相手は `paired` に無いことがある。そのときは全長で指定する。
     前方一致のエラーに「全長の ID なら、ペアリングの記録に無くても使える」と添える。
3. それ以外は `portal-aliases.json` を引く。無ければエラー。エラーには登録済みの
   別名と、その ID の先頭 8 文字を並べる。
4. **名乗りでは引かない。** 一覧で名乗りが `epyc` のサーバが見えていても、
   別名が無ければ `--peer epyc` はエラーにする。
5. 別名が指す Endpoint ID が、ペアリングの記録（`paired`）に無くてもよい。ただし
   `--peers` では「ペアリングの記録なし」と表示する。

### 3.4 `--peers`：一覧

```
$ portal-client --peers
alias    endpoint            paired       announces
epyc     ep:7f3c9e21…a2b3c   yes          epyc
laptop   ep:2b8d4f60…e3d5   yes          -            (not online)
-        ep:9a01c3de…77e2f   yes          -
```

- 別名と `paired` は手元のファイルから出す。ネットワークが無くても出る。
- `announces` は `GET /v1/peer/listeners` の `metadata.label`。サインインできない、
  Proxy に届かないときは列全体を `?` にして、理由を 1 行添える。
- **動いていないサーバの名乗りは出せない。** リースの切れたリスナは一覧に出ない（spec §8.2.4）。
  名乗りを手元に保存して出すことはしない（保存した名乗りは古くなり、しかも
  自己申告なので、手元の記録に混ぜたくない）。名前で見分けたいサーバには別名を付ける。
- ID は「先頭 8 文字…末尾 5 文字」で出す。`--peers --full` で全部出す。

### 3.5 エラーメッセージ

2 つの経路（§2）の両方を直す。

**`NameTheServer`（`portal-core/src/session.rs`、Proxy の一覧を見た後）** を次の形にする。

```
Error: paired with 2 portal servers; name one with --peer:
  --peer epyc      ep:7f3c9e21…a2b3c   announces: epyc
  --peer ep:2b8d4f60a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3d5   announces: DESKTOP-Q1
Give the second a name with: portal-client --alias <name> --peer ep:2b8d…
```

別名の無いサーバは、ID を省略せずに出す（そのまま貼れるように）。

**`PinRefused::NameThePeer`（`isekai-p2p/src/peer.rs`、手元の記録だけで決まる）** にも、同じく
別名と ID を並べる。ここは Proxy に問い合わせる前なので、名乗りの列は出さない。
`isekai-p2p` は `portal-aliases.json` を知らないので、別名の表はエラーを表示する側
（`portal-core`）で引いて添える。

---

## 4. 名乗り（サーバ側）

### 4.1 使い方

```sh
portal-server --config portal-server.toml                       # 既定値で名乗る（--device-name か OS のホスト名。§7 Q1）
portal-server --config portal-server.toml --announce-name epyc  # 名前を指定
portal-server --config portal-server.toml --announce-name ""    # 名乗らない
```

リスナを作るときに `metadata = { "label": "<名前>" }` を付ける。リスナを作り直す
（再起動、リース切れ後）たびに同じものを付ける。

### 4.2 名乗りの検証と表示

名乗りは攻撃者が送れる値として扱う（サーバはペアリングした相手ではあるが、その
Endpoint の鍵を持つ誰か、と読むべきである）。

- **サーバ側**：1〜64 文字。制御文字を含むものは起動時に拒否する。
- **クライアント側**：受け取ったものを、C0/C1 制御文字、双方向制御文字
  （U+202A〜U+202E、U+2066〜U+2069）、ゼロ幅文字を除いてから 64 文字で切る。
  文字列でなければ無視する。端末に出す値はすべてこの処理を通す。
- 表示では必ず「announces:」の列や接頭辞を付け、別名と見分けられるようにする。

### 4.3 ペアリングの行に別名を載せる

`portal-server --pair` が印字する貼り付け用の行に、`--alias <名前>` を足す。名前は名乗りと同じ規則
（`--announce-name`、無ければ `--device-name`、無ければ OS のホスト名）で決め、別名の書式（§0）に
合わせて小文字にする。合わなければ `--alias` を付けない。

```
$ portal-server --config portal-server.toml --pair
pairing code: K7QM-3XPD
    endpoint: ep:7f3c9e21d4a85b6f0c1e2d3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c
...
The peer runs: portal-client --pair K7QM-3XPD --peer ep:7f3c9e21…f1a2b3c --alias epyc
```

![サーバが印字した行を利用者が貼ると、ペアリングと別名の登録が同時に済む。名前は ID と同じ経路で届き、Proxy を通らない](diagrams/portal-names-pairing.svg)

- **名前が ID と同じ経路で届く。** 行は運用者の画面から利用者の手で運ばれる。Proxy を経由する
  名乗りとは違い、ID と名前の組を Proxy がすり替えることはできない。
- **貼る前に直せる。** 利用者は `--alias` の値を自分の呼び方に書き換えてから貼れる。
- **サーバが止まっていても効く。** コードの発行はリスナ無しで動く。
- **ペアリング後に Proxy に問い合わせない。** 名乗りを別名の初期値にする案（初版の §4.3）では、
  ペアリングの直後に `GET /v1/peer/listeners` を呼び、相手が動いている必要があった。
- 別名がすでに使われている、またはその ID にすでに別名があるときは、`portal-client` は
  ペアリングだけを済ませ、`--alias` で付け直す方法を表示する（ペアリングは失敗させない）。
- **ペアリング済みの利用者には効かない。** その人には、ID の前方一致（§3.3）と
  `--peers` の一覧、`--alias` で付ける方法が効く。

**名乗りから別名を作ることはしない。** 名乗りは表示だけに使う。

---

## 5. 変更の範囲

| 場所 | 変更 |
| --- | --- |
| `isekai-p2p-core/src/proxy.rs` | `create_peer_listener` で `metadata` を送れるようにする。公開 crate なので、既存の関数は残し、`metadata` を取る関数を足すか、次の minor で引数を足す（§7 Q3） |
| `isekai-p2p/src/listener.rs`、`config.rs` | リスナを作るときの `metadata` を設定から渡す |
| `isekai-p2p/src/` に新しいモジュール | `portal-aliases.json` の読み書き（`peer_store.rs` と同じ書き方） |
| `portal-core/src/session.rs` | `--peer` の解決（前方一致を含む）、`NameTheServer` と `NameThePeer` の表示 |
| `portal-client` | `--alias`、`--unalias`、`--peers`、`--pair` と一緒の `--alias` |
| `portal-server` | `--announce-name`、ペアリングの行の `--alias`。OS のホスト名は `gethostname` で取る（`rust/Cargo.lock` に間接依存としてすでにあり、直接の依存に足す） |
| `companion-core/src/hosts.rs` | `server` に別名を書けるようにする。読み込み時に解決し、解決できなければ起動を止める。`Hosts::parse` は純粋な関数なので、別名の表を引数で渡す。`server = "home"` をエラーと期待する既存のテスト（491 行目）は、別名が無いときのエラーを確かめる形に書き換える |
| `docs/portal.md`、`docs/companion.md` | 使い方。どの版から使えるかも書く |
| ISEKAI-link-server | `metadata` を 1 KiB に制限する（§7 Q4）。それ以外は変更なし |

---

## 6. 段階と確認

| 段階 | 内容 | 確認 |
| --- | --- | --- |
| N0 | ID の前方一致（§3.3）と、2 つのエラーに候補を並べる（別名はまだ無い） | 単体：一意、0 個、2 個以上、4 文字未満、`--pair` との併用は全長だけ。手元の記録に無い ID では前方一致しない |
| N1 | 別名（§3）とペアリングの行（§4.3）。`--alias`、`--unalias`、`--peer <別名>`、`--peers`（名乗りの列なし）、エラーの表示 | 単体：書式、一意性、大文字小文字、`ep:` との判別、壊れたファイル。結合：2 台とペアリングした状態で `--peer epyc` がつながる |
| N2 | Companion の `server = "<別名>"` | 単体：解決できない別名で起動が止まる。別名を付け替えた後の再起動で、ホストのアドレスが変わらない |
| N3 | 名乗り（§4.1、§4.2）。`create_peer_listener` の `metadata`、`--announce-name`、`--peers` と `NameTheServer` の名乗りの列 | 単体：§4.2 の除去と切り詰め（RLO を含む名乗り、1 MB の名乗り、文字列以外）。結合：名乗りが `epyc` でも、別名が無ければ `--peer epyc` がエラーになること |
| N4 | 文書 | `docs/portal.md` の手順どおりに、Windows と Linux で通す |

N0 だけで「64 文字を打つ」が消え、新しいファイルも要らない。N1 で「設定に 64 文字を書く」が
消え、これからペアリングする人は貼るだけで名前が付く。N3 は、すでにペアリングした人の
「どれがどのマシンか」を解消する。

---

## 7. 決めてほしいこと

**2027-01-01、すべて推奨案で決定した。** その後のコードの見直しで、次の 3 つを足した：ID の前方一致（§3.3）、
ペアリングの行の `--alias`（§4.3。名乗りを別名の初期値にする案を置き換えた）、名乗りの既定値に `--device-name` を先に使う（Q1）。

各項目は同じ形で書く。

- **比べる観点**：案ごとに ○（よい）△（条件つき）×（よくない）を付ける。
- **決め手**：どの観点を重く見たか、それはなぜか。
- **他の案がよい場面**：前提が変わればどの案がよくなるか。決定を見直すときの目安にする。

### Q1. 名乗りの既定値

- **A（推奨・決定）**：`--device-name` があればそれ、無ければ OS のホスト名を名乗る。`--announce-name ""` で名乗らない。
- **B**：`--announce-name` を指定したときだけ名乗る。

| 観点 | A ホスト名 | B 指定時だけ |
| --- | :---: | :---: |
| 設定しない人でも、どれがどのマシンか分かる（この計画の目的） | ○ | × 多くの人は指定しない |
| 外に出る情報の少なさ | △ Grant を持つ相手にホスト名が見える | ○ |
| プライバシーポリシーの手直し | △ 記載の確認が要る | ○ 不要 |

**決め手**：この計画が解きたいのは「どれがどのマシンか分からない」ことで、B では既定のままの人に
何も効かない。A で増える露出は、自分がペアリングを許した相手に対してだけである。その相手は、
接続後の ssh のプロンプトなどで、ホスト名をどのみち知ることが多い。

**他の案がよい場面**：ホスト名に人名や所在地を入れる組織（`taro-macbook`、`osaka-factory-3` など）に
配ることが増えたら、B に切り替えるか、既定を「名乗らない」にしてインストーラで聞く。

### Q2. 別名の保存先

- **A（推奨・決定）**：別ファイル `portal-aliases.json`。
- **B**：`portal-peers.json` の `PeerRecord` に `alias` 欄を足す。

| 観点 | A 別ファイル | B 同じファイル |
| --- | :---: | :---: |
| 旧版と新版を併用しても別名が残る | ○ | × 旧版が書き戻すと黙って消える |
| ペアリングのやり直しで別名が残る | ○ | △ `remember_pairing` に例外が要る |
| Pinning の根拠のファイルに手を入れない | ○ | × 読み書きの経路が増える |
| ファイルの数 | △ 1 つ増える | ○ |

**決め手**：「旧版と新版の併用」は起こりやすい。Companion は自分の `portal-client` を同梱するので、
別に入れたリリース版と同じ PC に並ぶ。この計画のきっかけになった利用者も、リリース版の
`portal-client` を使いながら、main にしかない機能（`--on-demand`）を試そうとしていた。B では別名が、
理由の分からないまま消える。ファイルが 1 つ増える不便は、それに比べて小さい。

**他の案がよい場面**：鍵の記録と名前を 1 つにまとめる理由ができたとき（たとえば別名を
ペアリングと一緒に別の端末へ移す機能を作るとき）。その場合も、旧版が全部入れ替わってからにする。

### Q3. `isekai-p2p-core` の API

- **A（推奨・決定）**：`create_peer_listener_with_metadata` を足し、既存の関数は残す。
- **B**：次の minor で `create_peer_listener` に `metadata` 引数を足す。

| 観点 | A 関数を足す | B 引数を足す |
| --- | :---: | :---: |
| 外部の利用者のコードが壊れない | ○ | × |
| patch で出せる（リリースを待たない） | ○ | × 次の minor まで待つ |
| API の見通し | △ 似た関数が 2 つ | ○ |

**決め手**：`isekai-p2p-core` は crates.io に出ている。名乗りのためだけに外部の利用者へ書き換えを
求めるのは釣り合わない。似た関数が 2 つある不便は、次に非互換の変更をまとめて入れるときに
片付けられる。

**他の案がよい場面**：同じ minor で、ほかにも `create_peer_listener` の引数を変える予定があるとき。
非互換を 1 回にまとめられるなら B の方がよい。

### Q4. Proxy 側の `metadata` の上限

- **A**：入れない。クライアントで切り詰めるだけ。
- **B（推奨・決定）**：ISEKAI-link-server で `metadata` を 1 KiB に制限する（超えたら 400）。

| 観点 | A 入れない | B 1 KiB に制限 |
| --- | :---: | :---: |
| 一覧の応答を他人の大きな名乗りで膨らませられない | × | ○ |
| プロジェクトの方針（攻撃者が影響できる値には上限を置く） | × | ○ |
| ISEKAI-link-server を変えずに済む | ○ | × |
| いまの利用者を壊さない | ○ | △ 1 KiB を超える `metadata` を送っている利用者がいれば壊れる |

**決め手**：ISEKAI-link-server の CLAUDE.md は、攻撃者がキーや大きさを決められるものに上限を
置くことを、このコードベースの約束としている。名乗りを表示に使い始めると、`metadata` は他人の
画面に届く値になる。いまのうちに上限を置く方が安い。

**他の案がよい場面**：カメラなど既存の利用者が 1 KiB を超える `metadata` を使っていると分かったとき。
その場合は上限を上げる（4 KiB など）。上限を置かない理由にはならない。

### Q5. フラグ名

- **A（推奨・決定）**：クライアントは `--alias` / `--unalias` / `--peers`、サーバは `--announce-name`。
- **B**：クライアントは `--name-peer` / `--unname-peer` / `--list-peers`、サーバは `--listener-label`。

| 観点 | A | B |
| --- | :---: | :---: |
| 既存の名前のフラグと紛れない（サーバに `--device-name`、`--grant-label`、`--ticket-label`、`--provisioning-label`、クライアントに `--label`） | ○ | × `--listener-label` が 4 つ目の `--*-label` になる |
| 短く、打ちやすい | ○ | △ |
| 何をするかが名前から分かる | ○ `alias` は ssh などで見慣れている | ○ |

**決め手**：サーバにはすでに `label` の付くフラグが 3 つある。4 つ目を足すと、どれが何に付く名前か分からなくなる。
`announce`（名乗る）は、名乗りが自己申告であることも名前で伝えられる。

**他の案がよい場面**：既存の `--label` 系をまとめて改名するときは、その命名に合わせる。

### Q6. カメラアプリ、モバイルアプリ

本計画の範囲外とする（決定事項ではなく、範囲の確認）。`metadata.label` を読む側はカメラに
すでにあるので、N3 の名乗りはカメラの一覧にもそのまま効く。
