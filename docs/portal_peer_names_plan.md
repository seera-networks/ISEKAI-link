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
| 接続先を指定する | `--peer ep:7f3c9e21d4a85b6f0c1e2d3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c` | `--peer epyc` |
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
| 使い道 | **接続先の指定**（`--peer epyc`、`server = "epyc"`） | **表示**（一覧とエラーで ID の横に出す）と、ペアリング時の別名の初期値 |

ssh でいえば、別名は `~/.ssh/config` の `Host`、名乗りはサーバのホスト名にあたる。
接続先を名乗りで決めないのは、名乗りが Proxy を経由して届く自己申告であり、
Pinning（Proxy の言い分を鵜呑みにしない仕組み、`docs/pqc_key_continuity_plan.md`）と
同じ理由で、接続先の決定に使ってはならないからである。

![別名は接続先を決め、名乗りは表示するだけ。名乗りはペアリング時に一度だけ別名の初期値になる](diagrams/portal-names-two-kinds.svg)

| 項目 | 決定 |
| --- | --- |
| 別名の保存先 | ユーザーごとの設定ディレクトリの `portal-aliases.json`。`portal-peers.json` には入れない（§3.2） |
| 別名の書式 | `[a-z0-9][a-z0-9-]{0,62}`。大文字は小文字にして保存する。`ep:` で始まるものは書式上ありえない |
| 別名の一意性 | 1 つの別名は 1 つの Endpoint ID だけを指す。1 つの Endpoint ID に付く別名は 1 つ |
| `--peer` の解釈 | `ep:` で始まれば ID、それ以外は別名として引く。**名乗りでは引かない** |
| 名乗りの既定値 | OS のホスト名。`--announce-name ""` で名乗らない（§7 Q1） |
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
  （`companion-core/src/hosts.rs`）。

---

## 3. 別名（クライアント側）

### 3.1 使い方

```sh
# ペアリングと同時に付ける
portal-client --register --pair K7QM-3XPD --peer ep:7f3c…a2b3c --alias epyc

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

![--peer の値が ep: で始まればその ID、そうでなければ別名ファイルを引き、無ければエラー。名乗りでは引かない](diagrams/portal-names-resolve.svg)

1. `--peer` の値が `ep:` で始まれば、そのまま Endpoint ID として使う（いまと同じ）。
2. それ以外は `portal-aliases.json` を引く。無ければエラー。エラーには登録済みの
   別名と、その ID の先頭 8 文字を並べる。
3. **名乗りでは引かない。** 一覧で名乗りが `epyc` のサーバが見えていても、
   別名が無ければ `--peer epyc` はエラーにする。
4. 別名が指す Endpoint ID が、ペアリングの記録（`paired`）に無くてもよい。ただし
   `--peers` では「ペアリングの記録なし」と表示する。

### 3.4 `--peers`：一覧

```
$ portal-client --peers
alias    endpoint            paired       announces
epyc     ep:7f3c9e21…a2b3c   yes          epyc
laptop   ep:2b8d4f60…e3d5   yes          DESKTOP-Q1   (offline)
-        ep:9a01c3de…77e2f   yes          -
```

- 別名と `paired` は手元のファイルから出す。ネットワークが無くても出る。
- `announces` は `GET /v1/peer/listeners` の `metadata.label`。サインインできない、
  Proxy に届かないときは列全体を `?` にして、理由を 1 行添える。
- ID は「先頭 8 文字…末尾 5 文字」で出す。`--peers --full` で全部出す。

### 3.5 エラーメッセージ

`NameTheServer`（`portal-core/src/session.rs`）を次の形にする。

```
Error: paired with 2 portal servers; name one with --peer:
  --peer epyc      ep:7f3c9e21…a2b3c   announces: epyc
  --peer ep:2b8d4f60a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3d5   announces: DESKTOP-Q1
Give the second a name with: portal-client --alias <name> --peer ep:2b8d…
```

別名の無いサーバは、ID を省略せずに出す（そのまま貼れるように）。

---

## 4. 名乗り（サーバ側）

### 4.1 使い方

```sh
portal-server --config portal-server.toml                       # 既定値で名乗る（§7 Q1）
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

### 4.3 ペアリング時に別名の初期値にする

`--pair` で `--alias` が無いとき、ペアリングの直後に一度だけ
`GET /v1/peer/listeners` を呼び、ペアリングした相手の名乗りを見る。次の条件を
すべて満たすときだけ、その名乗りを別名として登録し、そのことを表示する。

- 名乗りが別名の書式（§0）に合う（小文字にした後で）
- その別名がまだ使われていない
- その Endpoint ID にまだ別名が無い

満たさなければ別名は付けず、`--alias` で付ける方法を表示する。サーバが動いて
いなければ何もしない。**ペアリング以外の場面では、名乗りから別名を作らない。**
あとから名乗りを変えたサーバに、手元の名前を書き換えさせないためである。

---

## 5. 変更の範囲

| 場所 | 変更 |
| --- | --- |
| `isekai-p2p-core/src/proxy.rs` | `create_peer_listener` で `metadata` を送れるようにする。公開 crate なので、既存の関数は残し、`metadata` を取る関数を足すか、次の minor で引数を足す（§7 Q3） |
| `isekai-p2p/src/listener.rs`、`config.rs` | リスナを作るときの `metadata` を設定から渡す |
| `isekai-p2p/src/` に新しいモジュール | `portal-aliases.json` の読み書き（`peer_store.rs` と同じ書き方） |
| `portal-core/src/session.rs` | `--peer` の解決、`NameTheServer` の表示 |
| `portal-client` | `--alias`、`--unalias`、`--peers`、`--pair` 後の名乗りの取り込み |
| `portal-server` | `--announce-name` |
| `companion-core/src/hosts.rs` | `server` に別名を書けるようにする。読み込み時に解決し、解決できなければ起動を止める |
| `docs/portal.md`、`docs/companion.md` | 使い方。どの版から使えるかも書く |
| ISEKAI-link-server | `metadata` を 1 KiB に制限する（§7 Q4）。それ以外は変更なし |

---

## 6. 段階と確認

| 段階 | 内容 | 確認 |
| --- | --- | --- |
| N1 | 別名だけ（§3）。`--alias`、`--unalias`、`--peer <別名>`、`--peers`（名乗りの列なし）、エラーの表示 | 単体：書式、一意性、大文字小文字、`ep:` との判別、壊れたファイル。結合：2 台とペアリングした状態で `--peer epyc` がつながる |
| N2 | Companion の `server = "<別名>"` | 単体：解決できない別名で起動が止まる。別名を付け替えた後の再起動で、ホストのアドレスが変わらない |
| N3 | 名乗り（§4）。`create_peer_listener` の `metadata`、`--announce-name`、`--peers` とエラーの名乗りの列、ペアリング時の取り込み | 単体：§4.2 の除去と切り詰め（RLO を含む名乗り、1 MB の名乗り、文字列以外）。結合：名乗りが `epyc` でも、別名が無ければ `--peer epyc` がエラーになること |
| N4 | 文書 | `docs/portal.md` の手順どおりに、Windows と Linux で通す |

N1 だけで今回の不便の大半（64 文字を打つ、書く）は解消する。N3 は「どれがどの
マシンか」を解消する。

---

## 7. 決めてほしいこと

**2027-01-01、すべて推奨案で決定した。**

各項目は同じ形で書く。

- **比べる観点**：案ごとに ○（よい）△（条件つき）×（よくない）を付ける。
- **決め手**：どの観点を重く見たか、それはなぜか。
- **他の案がよい場面**：前提が変わればどの案がよくなるか。決定を見直すときの目安にする。

### Q1. 名乗りの既定値

- **A（推奨・決定）**：OS のホスト名を名乗る。`--announce-name ""` で名乗らない。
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
| 既存の `--label`、`--device-name`、`--grant-label` と紛れない | ○ | △ `--listener-label` が `--label` 系と紛れる |
| 短く、打ちやすい | ○ | △ |
| 何をするかが名前から分かる | ○ `alias` は ssh などで見慣れている | ○ |

**決め手**：サーバ側で `label` の付くフラグが 3 つになると、どれが何に付く名前か分からなくなる。
`announce`（名乗る）は、名乗りが自己申告であることも名前で伝えられる。

**他の案がよい場面**：既存の `--label` 系をまとめて改名するときは、その命名に合わせる。

### Q6. カメラアプリ、モバイルアプリ

本計画の範囲外とする（決定事項ではなく、範囲の確認）。`metadata.label` を読む側はカメラに
すでにあるので、N3 の名乗りはカメラの一覧にもそのまま効く。
