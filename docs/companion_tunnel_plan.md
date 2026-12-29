# ISEKAI Companion を全プラットフォームで提供する計画（トンネルインターフェース版）

`portal-client` の発展アプリとして、ISEKAI Companion を Windows / Linux / macOS /
Android / iOS で提供する。いまの Android 版は `127.0.0.1` の TCP ポートで待ち受けて
いる。これを、OS のトンネルインターフェース（TUN）で IP パケットを受け取る形に変える。

この文書は計画のみで、コードは含まない。2026-12-29 時点の main（`99c0613`）を読んで
書いた。外部の事実は §12 の一次情報で確かめ、確かめられなかったものは「未確認」と書いた。

---

## 0. 結論

**実現できる見込みである。`portal-server` とプロトコルの変更は要らない。** 新しく作るのは
クライアント側の「パケット ⇄ サービス名」の変換層と、OS ごとの薄い殻である。

| 項目 | 決定 |
| --- | --- |
| 受け口 | TUN。経路に載せるのは Companion 専用の仮想アドレス帯だけで、端末の他の通信には触れない |
| TCP | smoltcp で終端し、QUIC の双方向ストリームにつなぐ |
| UDP / DNS / ICMP | 自前で処理する。UDP は `portal_core::udp` のセッションに載せる |
| 接続の契機 | 仮想アドレス宛の最初の SYN か UDP データグラム。使われなくなったら切る |
| 宛先の指定 | サーバごとに仮想 IP を 1 つ割り当て、`(プロトコル, ポート) → サービス名` の表で引く |
| 名前 | `<別名>.isekai.internal` と、利用者が指定した実ホスト名（`wiki.corp.example` など） |
| Windows | **Wintun** を使う。tap-windows6 は、Wintun が使えなくなった場合の備え（§6.1） |
| macOS | utun と特権ヘルパー。Linux と同じ構成にする（§6.3） |
| iOS | `NEPacketTunnelProvider`。**App Store で配る**（§6.5、§6.6） |
| デスクトップの最初の版 | コマンドラインだけ。GUI は P8 |

**先に知っておくべきことが 3 つある。**

1. **オンデマンド接続は、TUN がなくても作れる。** 必要なのは「サーバにつながるまで、
   アプリの接続を待たせる」ことで、localhost の待ち受けでも実現できる。そこで独立した部品
   として先に作り（P1）、いまの Android 版と `portal-client` に入れる。TUN で初めて得られる
   のは、iOS での常駐、ポート番号の衝突の解消、実ホスト名での HTTPS、つながらないときに
   正しく「接続拒否」を返せることである。
2. **接続と切断を繰り返すと資源が漏れる、という既知の問題が残っている。**
   `rust/portal-core/src/session.rs` の `Connected::close` のコメントに、切断のたびに msquic の
   registration が 1 つ漏れるという測定結果がある。オンデマンドは接続と切断を日常的に繰り返す
   ので、**P1 の前提としてこれを直す**（§4.4）。
3. **iOS の可否はメモリで決まる。** 上限は 50 MB 程度と報告されているが、Apple の公式な数値は
   見つからなかった。msquic を含むコアが収まるかを、他の作業より先に実機で測る（P0）。

---

## 1. いまの形と、変わるところ

### 1.1 いまの Android 版

`ShareService`（フォアグラウンドサービス）が `portal-server` に接続し、1 つのサービスを
`127.0.0.1:13305` などで公開する。

- **つないだままにする。** 使われていない間も接続を保ち、10 秒ごとに keepalive を送る
  （`isekai-p2p/src/peer.rs` の `CONNECTION_KEEPALIVE`）。
- **TCP だけである。** FFI の `connect()` は `portal_core::client::forward` しか呼ばない。
  UDP は `portal-client` の `--map udp:` にはあるが、アプリからは使えない。
- 複数のサービスの同時共有は PR #563 で進んでいる。サーバは 1 台のままである。

### 1.2 新しい形

```text
 アプリ（ブラウザ、Lemonade Mobile、ssh、DB クライアント …）
   │  http://home.isekai.internal:13305
   ▼
 OS の IP スタック ── 仮想アドレス帯だけを TUN へ
   │  IP パケット
   ▼
┌ companion-core（Rust、全 OS 共通）──────────────────────────┐
│ 振り分け ─┬─ TCP  : SYN を保留 → 接続 → smoltcp ─┐            │
│           ├─ UDP  : 自前（再構成・チェックサム）─┤            │
│           ├─ DNS  : 仮想アドレスを答える          │            │
│           └─ ICMP : 到達不能・echo               ▼            │
│                       接続管理（サーバごとに 1 接続、必要時）  │
└───────────────────────────────┬─────────────────────────────┘
                                │ portal_core::session（変更なし）
                                ▼  QUIC（直結またはリレー）
                          portal-server（変更なし）
```

### 1.3 既存の部品の扱い

| 部品 | 扱い |
| --- | --- |
| `portal_core::session::connect`、`path`、`grant` | そのまま使う |
| `portal_core::frame`（`Open` / `Status`） | そのまま。ワイヤ形式は変えない |
| `portal_core::client::forward_one` | `TcpStream` 固定をやめ、「ストリームを開いて `Status` を返す」部分を切り出す |
| `portal_core::udp` | 相手が `UdpSocket` に固定されている。送り返す先をトレイトにして TUN にも向けられるようにする |
| `127.0.0.1` での待ち受け | **残す**（§6.4 で理由を述べる） |

---

## 2. アドレスと名前

### 2.1 サーバごとに仮想 IP を割り当てる

portal のプロトコルが運ぶのはサービス名で、TUN に届くのは `IP:ポート` 宛のパケットである。
間を次の表で埋める。

```toml
[host.home]                       # → home.isekai.internal = 198.19.83.10
server = "ep:…"                   # ペアリング済みの portal-server
ports  = { "tcp/13305" = "lemonade", "tcp/22" = "ssh", "udp/53" = "dns" }

[host."wiki.corp.example"]        # 実ホスト名のまま → 198.19.83.11
server = "ep:…"
ports  = { "tcp/443" = "wiki" }
```

- **表にないポートへの接続は拒否する。** TCP には RST、UDP には ICMP port unreachable を返す。
  サーバへの接続も始めない。
- 同じサーバの同じポートに 2 つのサービスを割り当てたいときは、`host` を分ける。IP が別に
  なるので衝突しない。
- **サービス名の一覧をサーバから取る必要はない。** 利用者が登録した組だけを扱うので、いまの
  Companion の設定（サービス名とローカルポート）をそのまま移せる。
  `docs/ios_portal_client_plan.md` §7.3 は一覧の取得を前提条件としていたが、この設計では
  前提にならない。
- 割り当てた IP は保存し、再起動後も変えない。数字のまま使う人がいるためである。

### 2.2 仮想アドレス帯

`198.18.0.0/15`（RFC 2544、性能試験用）の中の **/24 を 1 つ**使う。家庭や社内の LAN と
重なりにくく、Tailscale などが使う `100.64.0.0/10` も避けられる。ただし一部のプロキシソフトも
この帯を使うので、起動時に既存の経路と照合し、重なれば別の /24 に移して利用者に知らせる。

**最初の版は IPv4 だけにする。** AAAA には「レコードなし」を返す。両方返すと、接続を保留して
いる間にブラウザが IPv6 と IPv4 を並行して試し、サーバ側に余分な接続ができる。端末が
IPv6 しか使えない網にいても、仮想アドレスは端末の中だけの話なので影響しない見込みである
（iOS は P0 で確かめる）。

### 2.3 名前解決

`.internal` は、ICANN が内部利用のために確保し、公開の DNS に登録しないと決めた TLD である。Companion の中の DNS 応答器が、
登録した名前にだけ仮想 IP を返す。

**実ホスト名を登録できることが、HTTPS で効く。** localhost 転送では
`https://127.0.0.1:…` になって証明書の名前検証に失敗し、リダイレクトや Cookie も壊れる
（iOS 計画書 §4.3 の問題）。`https://wiki.corp.example` のまま仮想 IP に届けば、TLS は
アプリとサービスの間でそのまま成立し、Companion は中身を見ない。

登録した名前だけを Companion に向ける方法は OS によって違う。

| OS | 方法 | 登録した名前だけに絞れるか |
| --- | --- | --- |
| Windows | NRPT（名前解決ポリシー） | できる |
| Linux | systemd-resolved のリンク別ルーティングドメイン | できる。ない環境では手動設定を案内 |
| macOS | `/etc/resolver/<ドメイン>` | できる |
| iOS | `NEDNSSettings.matchDomains` | できる |
| Android | `VpnService.Builder.addDnsServer` | **できない**（§6.4） |

---

## 3. パケット処理（companion-core）

### 3.1 TCP：サーバの返事を待ってから SYN-ACK を返す

1. 仮想 IP 宛の SYN が届いたら、表を引く。なければ RST を返す。
2. **SYN を保留する。** 再送されてきた同じ SYN は捨てる。
3. サーバにつながっていなければ接続する。
4. ストリームを開き、`Open::Tcp { service }` を送って `Status` を待つ。
5. `Ready` なら smoltcp のソケットを作り、保留していた SYN を渡す。ここで初めて SYN-ACK が出る。
   `Refused` や `Unreachable`、接続失敗なら RST を返す。

これで、アプリの `connect()` の成否が実際のサービスの到達性と一致する。いまの localhost
転送では、先に接続が成功し、その後で黙って切れる。

**代償は、接続にかかる時間がそのままアプリの待ち時間になることである。** 上限は 30 秒とし、
超えたら RST を返す。アプリや OS の接続タイムアウトのほうが短いことがあるので、初回接続の
所要時間を P0 で測る。長すぎる場合の対策は次の順に検討する。

1. DNS の問い合わせを接続の予告とみなし、その時点で接続を始める
2. アイドル切断までの時間を延ばす
3. 先に SYN-ACK を返し、データを溜めて待たせる（RST で拒否を伝えられなくなるので最後）

### 3.2 smoltcp の使い方

- 0.14.0（2026-08）を使う。ライセンスは 0BSD で、`deny.toml` の許可済みリストに入っている。
  MSRV は 1.91 で、CI は stable を使っているので問題ない。
- **smoltcp は 1 つの宛先に複数の接続を受ける仕組みを持たない。** SYN ごとにソケットを作って
  渡す。待ち受けるソケットのない SYN には smoltcp が RST を返すので、拒否にはこれを使える。
- 受信パケットごとに全ソケットを順に調べる実装なので、同時接続に上限を置く
  （デスクトップ 1024、モバイル 128 から始めて測る）。
- **バッファは接続ごとに持ち、メモリを決める。** モバイルは片方向 32 KB、デスクトップは
  256 KB から始める。モバイルなら 128 接続で 8 MB になる。
- QUIC 側が詰まったら smoltcp から読むのを止める。受信ウィンドウが閉じ、アプリが待つ。
- FIN は QUIC ストリームの片方向の終了に、RST はストリームの中断に対応させる。
- SACK は実装されていないが、smoltcp が話す相手は同じ端末の OS なので、損失はほぼない。

**既存の `netstack-smoltcp` は採用せず、参考にする。** 読んだ版（0.1.4）は SYN を受けた時点で
SYN-ACK を返すため §3.1 が作れない。また 1 接続あたり約 330 KB のバッファを 4 本持ち、内部の
キューに上限がないので、iOS のメモリに合わない。

### 3.3 UDP

- キーは `(送信元 IP:ポート, 仮想 IP:ポート)`。最初のデータグラムで `portal_core::udp` の
  セッションを開く。60 秒の無通信で閉じる、1 接続 1024 セッションまで、という既存の規則に従う。
- 接続中に届いたデータグラムは、既存の `Queue`（64 個、128 KB まで）に溜め、あふれたら古い
  ものから捨てる。
- 自前で行うのは、ヘッダの解釈と生成、チェックサム、**IP フラグメントの再構成と分割**である。
  再構成は同時に 32 個、合計 1 MB、15 秒までとする。上限がないと、断片を送り続けるだけで
  メモリを使い切らせることができる。
- 1163 バイトまでは QUIC データグラム、それより大きいものは単方向ストリームで運ぶ
  （`docs/portal_oversize_udp_plan.md`）。**HTTP/3 の最初のパケットは 1200 バイト以上なので、
  トンネル越しの HTTP/3 はストリーム側に載る。** 動くが、損失時は遅くなる。

### 3.4 MTU

TCP は端末の中で終端するので、**TUN の MTU は QUIC の経路の MTU と無関係**である。1500 から
始め、デスクトップでは性能を測ってから大きくする。

### 3.5 ICMP

echo には、対象のサーバに接続中のときだけ答える。常に答えると、サーバに届いていないのに
「生きている」と見える。echo では接続を始めない。

---

## 4. オンデマンド接続

`portal-core` に `demand` モジュールとして作る。TUN と localhost の両方から使う。

### 4.1 状態

```text
 未接続 ──(SYN / UDP)──▶ 接続中 ──成功──▶ 接続済み ──(TCP 0 本・UDP 0 件が 5 分)──▶ 切断 ─▶ 未接続
   ▲                       │失敗                      │切れた
   └──── 待機（1,2,4,8,15 秒）◀───────────────────────┘
                           │人の操作が必要な失敗
                           ▼
                        要対応（再サインイン、再ペアリング）
```

- 接続はサーバごとに 1 本。接続中に来た要求は同じ接続を待つ。
- **待機中と要対応の間は、新しい接続をすぐに拒否する。** 待たせても結果は変わらず、アプリが
  再試行するたびに認証や Proxy に要求が飛ぶのを防げる。
- 待機の秒数と「要対応」の分け方（`AuthError`、`PairAgain`）は、いまの `ShareService` と
  同じにする。要対応になったら通知を出す。

### 4.2 アイドル切断

使っていない間は接続を切るので、10 秒ごとの keepalive が止まり、モバイルの電池に効く。
ssh や DB の接続が開いたままなら切らない。5 分は仮の値で、P0 の接続時間をもとに決める。

### 4.3 ネットワークの切り替え

QUIC の接続が切れたら、その上の TCP には RST を返す。次の SYN で接続し直す。通信中の TCP を
切り替えをまたいで維持することは、この計画では扱わない。

### 4.4 前提：切断時の漏れを直す

`Connected::close` のコメントに、切断 7 回のすべてで `peer.drain` が 5 秒で時間切れになった、と
いう測定がある。このとき `PeerSession::drain` は registration を `mem::forget` で手放す。いまの使い方なら影響は小さいが、オンデマンドでは 1 日に何十回も起きる。

- P0 で現在の msquic（seera-msquic 2.7.0-beta2 以降）でも起きるかを測り直す。
- 起きるなら P1 で直す。合格条件は、接続と切断を 200 回繰り返してメモリが増え続けないこと。

---

## 5. 自分の通信をトンネルに入れない

Companion 自身の QUIC がトンネルに吸い込まれると、何もつながらなくなる。

- **経路に載せるのは仮想アドレス帯の /24 だけなので、Proxy、Identity、相手への通信は
  そもそも TUN に入らない。** 既定経路は変えない。
- **それでも 1 つ手当てが要る。** msquic は端末が持つ全アドレスを経路の候補にするので、TUN の
  アドレスも候補に入り、必ず失敗する経路の検証に資源を使う。既存の `local_address` の除外
  リストに仮想アドレス帯を加える。上限は 16 件で、Companion が 1 件使うので、利用者が指定
  できるのは 15 件になる。
- Android では自分のアプリを VPN の対象から外す（`addDisallowedApplication`）。これで
  `VpnService.protect()` が不要になる。msquic にはソケットを渡して保護させる口がないので、
  この方法が必要である。`ConnectivityManager` の既定ネットワークも、VPN ではなく実際の回線を
  指し続ける見込みである（P4 で確かめる）。

---

## 6. OS ごとの構成

OS ごとに違うのは、TUN の作り方、名前解決の設定、鍵とトークンの置き場、常駐の方法だけにする。
パケットの入出力は `PacketIo` トレイト（まとめて読む、まとめて書く）で共通化する。

デスクトップは **2 つのプロセスに分ける**。

- **特権ヘルパー**：TUN の作成、アドレスと経路、名前解決の設定だけを行う。鍵もトークンも
  持たず、外部と通信しない。
- **本体**：利用者の権限で動く。`portal-client` と同じ場所の鍵、トークン、ペアリング記録を使う。

QUIC やパケットの解釈という攻撃されやすい部分を、管理者権限で動かさないためである。
ヘルパーは、呼び出し元の利用者を確認し、決められた範囲のアドレスしか設定しない。

### 6.1 Windows

ご要望の「OpenVPN が配布しているもの、またはそれと同等のもの」を調べた結果は次のとおり。

| ドライバ | 状況 | 判断 |
| --- | --- | --- |
| **Wintun** | WireGuard の作者による IP 層専用の TUN。署名済みの DLL を、公開 API だけを使うソフトに添えて再配布できる。OpenVPN も 2.5 と 2.6 で対応していた | **採用** |
| **tap-windows6** | OpenVPN が配布。GPLv2。2.7 でも、DCO を使えない場合の代替として現役。TUN モードを持つ | **備え**（実装しない） |
| **ovpn-dco-win** | OpenVPN 2.7 の既定。暗号化までドライバの中で行う OpenVPN 専用の作り | **使えない** |

Wintun を選ぶ理由は、アダプタの作成がアプリから行えて別のインストーラが要らないこと、IP
パケットをそのまま扱えること、`tun-rs` が対応していることである。

**OpenVPN は 2.7 で Wintun への対応をやめている。** 一方の tap-windows6 は OpenVPN が使い続けて
いる。Wintun の保守が止まったら、`PacketIo` の実装として tap-windows6 を足して乗り換える。
その場合は、ドライバのインストーラと GPLv2 の表示が要る。

- Wintun のアダプタの作成には管理者権限が要るので、ヘルパーを **Windows サービス**にする。
- Linux や macOS のように TUN を本体へ渡すことが簡単にはできない。サービスがパケットを読み書き
  し、**名前付きパイプ**で本体とやりとりする。パイプには接続元の利用者だけを許す ACL を付ける。
  速度が足りなければ共有メモリに替える（P6 で測る）。
- `wintun.dll` はリポジトリに入れず、リリースのビルド時に取得して SHA-256 を照合する。
- 配布は MSI にする。サービスの登録と削除が要るためである。いまの zip では足りない。

### 6.2 Linux

- `/dev/net/tun` を使う。ヘルパーは systemd サービス（`CAP_NET_ADMIN` のみ）で、作った TUN の
  ファイル記述子を Unix ソケットで本体に渡す。以後、パケットはヘルパーを通らない。
- 本体は systemd のユーザーサービスにする。`docs/portal.md` の systemd の節と同じ流儀である。
- 性能が必要になれば、smoltcp 0.14 と `tun-rs` の両方にある TSO/GSO を使う。

### 6.3 macOS

| 案 | 利点 | 欠点 |
| --- | --- | --- |
| **utun と特権ヘルパー**（採用） | Linux と同じ構成。鍵とトークンの置き場もいまのまま | ヘルパーの導入に管理者の承認が要る |
| `NEPacketTunnelProvider` | iOS とコードを共有できる。システムの VPN 画面に出る | App Store 以外で配ると**システム機能拡張**にする必要がある。これは利用者とは別の権限で動くので、鍵とトークンの受け渡しが新たに要る |

いまの配布は Developer ID 署名と公証なので、前者を採る。Mac App Store で配る場合は後者が
必要になる。`PacketIo` で分けてあるので、後から足せる。

ヘルパーは LaunchDaemon とし、Linux と同じくファイル記述子を渡す。`scripts/sign-macos.sh` の
署名と公証の対象に加える。

### 6.4 Android

- `ShareService` の隣に `VpnService` を作る。`establish()` で得たファイル記述子を Rust に渡し、
  パケットは Kotlin を通さない。
- **常時接続 VPN（Android 7 以降）に対応する。** 端末の起動時に OS が立ち上げ、動かし続ける。
  いまの `ShareService` が抱える「OS に黙って止められる」問題の改善が見込める。
- 経路は仮想アドレス帯だけにし、`allowFamily(AF_INET6)` を呼ぶ。呼ばないと、アドレスを
  設定していない IPv6 の通信が端末全体で止まる。`setMetered(false)` も要る。既定では従量制の
  回線として扱われる。
- **VPN は端末に 1 つしか動かせない。** Tailscale などと同時には使えない。そこで **localhost
  方式を残し、設定で選べるようにする**。`http://127.0.0.1` への平文通信しか許していない
  アプリのためにも要る。
- **名前解決は既定で切る。** `addDnsServer` を呼ぶと、登録した名前だけでなく、**端末の
  すべての問い合わせが Companion に届く**。転送は作れるが、他のアプリが調べた名前がすべて
  通ることになり、OS が行っていた DNS の暗号化も失われうる。既定では仮想 IP の数字を表示して
  コピーさせ、希望する人だけが説明を読んで有効にする。

### 6.5 iOS

- 新しいアプリ `ios/IsekaiCompanion` と、その中の Packet Tunnel 拡張の 2 つからなる。
  サインイン、鍵の保管、QR の読み取りは `IsekaiCameraClient` のものを再利用する。
- **拡張は OS が動かし続けるので、アプリを閉じても使える。** `NEOnDemandRuleConnect` を
  設定すれば、メモリ不足などで拡張が終了しても OS が再び起動する。
- 「iOS の拡張が動いていること」と「サーバにつながっていること」は別である。拡張は常駐し、
  サーバへの接続は §4 に従って必要なときだけ張る。
- パケットは公開 API の `packetFlow` で読み書きする。内部のファイル記述子を取り出す方法も
  知られているが、非公開の仕組みに頼るので使わない。
- **entitlement に個別の申請は要らない。** いまの Apple の文書では、Xcode の capability を
  有効にするだけである（iOS 計画書 §7.1 の「申請と承認が要る」は古い）。
- 拡張は実機でしか試せない見込みなので、CI ではビルドまでとする。

**アプリと拡張は別プロセスである。** 同じ Endpoint の鍵とトークンを両方が使うので、次を守る。

- 鍵は共有 Keychain に置き、端末の初回ロック解除後なら読める設定にする。そうしないと、
  画面ロック中の接続に失敗する。
- **トークンを更新するのは同時に 1 つのプロセスだけにする。** 両方が更新すると、リフレッシュ
  トークンの使い回しと判定され、サインインが無効になるおそれがある。App Group に置いた
  ファイルのロックで排他する。いまの FFI は更新後のトークンを保存しない（`store` が `None`）
  ので、保存する口も足す。
- ペアリングの記録（`portal-peers.json`）も App Group に置き、同じロックで守る。

### 6.6 iOS を App Store で配るための条件

審査ガイドラインを読んで、この計画に関わるものを挙げる。**上の 2 つは手配に時間がかかりうる
ので、実装を待たずに始める。**

| 条件 | 根拠 | やること |
| --- | --- | --- |
| **組織としての開発者登録** | 5.4：VPN アプリは組織登録の開発者だけが出せる | macOS 版の署名は会社の Developer ID で行っている（`scripts/sign-macos.sh`）ので、組織登録の見込み。念のため確かめる |
| **ログイン方法** | 4.8：Google などの外部ログインを使うなら、条件を満たす別のログイン方法も要る | Auth0 で有効な方法を調べる。外部ログインがあれば、Sign in with Apple などを足すか、iOS では自社のログインだけにする |
| アカウントの削除 | 5.1.1(v)：アプリでアカウントを作れるなら、アプリの中で削除もできること | Auth0 の画面から新規登録できるなら、削除の導線を作る。Identity 側の対応が要る可能性がある |
| データの扱いの説明 | 5.4：利用の前に、集めるデータと用途をアプリの画面で示す。データを販売、利用、第三者へ開示しないとポリシーで約束する（原文は “may not sell, use, or disclose to third parties any data for any purpose”） | 既存の同意画面とプライバシーポリシーに加える。**オプトインの利用統計の送信が「利用しない」に触れないか**を検討する。判断がつかなければ、iOS の最初の版では送信を外す |
| 審査用の環境 | 2.1：審査担当者が全機能を試せるデモ用のアカウントなど | 審査の間ずっと動く `portal-server` と、審査専用のアカウント、ペアリング済みの状態か手順を用意する |
| VPN の許可が要る国 | 5.4：その国で配るなら許可の情報を出す | 最初は日本だけなど、配る国を絞る |

- **いまの iOS アプリの配り方（無署名の IPA を各自で署名して入れる）は、Companion には使えない
  見込みである。** 無料の Apple ID では Network Extension を有効にできない。試験の配布は
  TestFlight で行う。**P0 (c) の実機測定にも、有料の開発者登録での署名が要る。**
- CI に、配布用の署名と TestFlight へのアップロードを足す。証明書と API キーは、macOS の公証と
  同じく GitHub の secrets に置く。
- 表示名、説明、スクリーンショットでは「自分のサーバに届くためのアプリ」だと示す。一般的な
  VPN サービスと誤解されると、期待も審査の観点もずれる。
- 審査に通る保証はない。P5 で動くものができた時点で、機能を絞った版を一度提出し、大きな指摘を
  早く受ける。

---

## 7. コードの置き場

```text
rust/
  portal-core/              demand（オンデマンド接続）を追加。TCP と UDP の口を一般化
  companion-core/           【新】振り分け、TCP、UDP、DNS、ICMP、アドレス表、PacketIo
  companion/                【新】デスクトップの本体。まず CLI、次に GUI（eframe）
  companion-helper/         【新】特権ヘルパー（Windows / Linux / macOS）
  portal-client-ffi/        トンネル用の口を追加（Android と iOS）
android/companion/          VpnService を追加
ios/IsekaiCompanion/        【新】アプリと Packet Tunnel 拡張
```

- 新しい 3 つのクレートは crates.io に公開しない（`publish = false`）。`RELEASING.md` の公開
  手順は変わらない。
- パケットの組み立てには smoltcp の `wire` を使い、別のクレートを増やさない。
- `portal-client-ffi` は独立した workspace なので、依存を足したら `Cargo.lock` を 2 つとも直す。

---

## 8. セキュリティとプライバシー

- **同じ端末のどのアプリ、どの利用者からも届く。** localhost のいまと同じである。さらに
  オンデマンドでは、**アプリやブラウザの中のページが接続を始めさせられる**。登録したポートに
  限る（§2.1）、接続したことを画面と通知に出す、の 2 つで対処する。認証のないサービスには
  API キーなどを付けるよう、いまと同じく案内する。
- **端末の外からは使わせない。** 送信元が TUN 自身のアドレスでないパケットは捨てる。端末が
  ルーターとして動いていても、LAN の他の機器は通れない。
- パケットの解釈は外部入力の処理なので、fuzz を行う。長さと断片の扱いを重点にする。
- 仮想アドレス、登録した名前、サービス名は統計に含めない。利用統計の `app` は、サーバが知らない
  名前を受け付けない（`docs/usage_stats_plan.md`）。最初は `portal-client` を名乗る。
- プライバシーポリシーに、トンネルで扱う範囲と、Android で名前解決を有効にした場合の扱いを
  書き加える。
- Google Play で配る場合は、VpnService の申告、説明動画、アプリ内での独立した説明と同意が要る。

---

## 9. 段取り

| # | やること | 完了の条件 |
| --- | --- | --- |
| **P0** | 測定と試作。(a) 初回接続の時間を、直結とリレー、Wi-Fi とモバイル網で測る。(b) §4.4 の漏れを測り直す。(c) **iOS の実機で、msquic を含むコアだけを載せた拡張を動かし `phys_footprint` を測る**（署名できる開発者登録が前提。§6.6）。(d) Windows で Wintun のサービスと名前付きパイプを試す | (a) の中央値が 5 秒以内。(c) が接続済みで 30 MB 以下 |
| **S0** | **App Store の手配**。§6.6 の開発者登録とログイン方法を確かめ、足りなければ動く。P0 と並行 | 登録が組織であること、ログイン方法の対応方針が決まっていること |
| **P1** | `portal-core` にオンデマンド接続を作り、**localhost のまま** `portal-client` と Android 版に入れる。§4.4 を直す | 起動時に接続せず、最初の要求で接続し、使わなければ切れる。200 回の繰り返しで漏れない |
| **P2** | `companion-core`。TUN なしで、メモリ上のパケットだけで試験できるようにする | §10 の自動テストが通る |
| **P3** | **Linux** 版（ヘルパー、CLI、systemd-resolved） | CI の中で、実際の TUN 越しに HTTP と DNS が通る |
| **P4** | **Android** 版。localhost 方式と切り替えられるようにする | 実機で Lemonade Mobile が動く。他の通信に影響しない |
| **P5** | **iOS** 版。TestFlight で配る | 実機で、アプリを閉じて 24 時間後にも使える。メモリが上限内 |
| **S1** | **App Store に提出**。§6.6 の残りを揃える | 公開される |
| **P6** | **Windows** 版（サービス、NRPT、MSI） | 管理者でない利用者が使える。削除すると何も残らない |
| **P7** | **macOS** 版（LaunchDaemon、`/etc/resolver`、公証） | 同上 |
| **P8** | デスクトップの GUI | 設定、状態の表示、通知が画面でできる |

説明書は各版と一緒に書く。プライバシーポリシーの改定は、最初に公開する版（P3）までに済ませる。

**この順にする理由**

- **P1 は単独で価値が出る。** トンネルが完成しなくても、Android の電池と使い勝手が良くなる。
- Linux を最初にするのは、CI で実際の TUN まで自動で試せる唯一の環境だからである。
- **P0 (c) が通らなければ、P5 だけを止める。** 他の OS は続けられる。その場合の iOS は、
  メモリの削減（バッファ、tokio のスレッド数、msquic のワーカー数）を先に検討する。
- PR #563（複数サービスの共有）は P1 より先に入れたい。設定の形が §2.1 の表に近いからである。

---

## 10. テスト

**自動（P2 から CI で）**

- SYN の保留：接続成功なら SYN-ACK、`Refused` と `Unreachable` と時間切れなら RST。再送された
  SYN で二重に開かない。
- 片方向の終了、RST、QUIC 切断時の RST、詰まったときにメモリが増えないこと。
- UDP：往復、1163 バイトの境界、断片の再構成（順序の入れ替わり、重複、欠け、上限）。
- DNS：登録した名前、していない名前、AAAA、壊れた問い合わせ。
- 接続管理：同時の要求で接続は 1 本、アイドル切断、待機、要対応。時刻は仮想時計で進める。
- 送信元が不正なパケットを捨てること。パケット解釈の fuzz。

**実機（各 OS の完了条件）**

| 項目 | Win | Linux | macOS | Android | iOS |
| --- | --- | --- | --- | --- | --- |
| HTTP、ssh、UDP の DNS | ○ | ○ | ○ | ○ | ○ |
| 実ホスト名での HTTPS | ○ | ○ | ○ | 名前解決を有効にして | ○ |
| スリープからの復帰、回線の切り替え | ○ | ○ | ○ | ○ | ○ |
| 他の VPN との併用、競合 | ○ | ○ | ○ | 切り替えの案内 | 切り替えの案内 |
| 異常終了の後に経路や名前解決の設定が残らない | ○ | ○ | ○ | OS が管理 | OS が管理 |

---

## 11. 未決事項と、扱わないこと

**決定済み（2026-12-29）**

| 問い | 決定 |
| --- | --- |
| iOS の配布 | App Store で配れるようにする |
| Windows のトンネルデバイス | Wintun |
| 名前 | `<別名>.isekai.internal` |
| デスクトップの最初の版 | コマンドラインだけ |

**確かめていただきたいこと**

- Apple の開発者登録が組織であること（§6.6）。
- Auth0 で有効なログイン方法と、アプリからの新規登録の可否（§6.6）。

**まだ確かめていないこと**

- 初回接続の所要時間。リポジトリに測定値が見つからなかった。
- iOS の拡張のメモリ上限。50 MB は開発者フォーラムの報告による。iOS 17 で 15 MB に戻ったという
  報告もあり、対象の版で測る必要がある。
- 仮想アドレス宛の通信に対する、各 OS の「プライベート DNS」やブラウザ独自の DNS の影響。
- Windows の Wintun を ARM64 で動かした場合の挙動。
- 無料の Apple ID で Network Extension を使えないこと。広く知られた制約だが、Apple の文書では確かめていない。

**扱わないこと**

- 端末の全通信を通す VPN や、社内ネットワーク全体への経路。届くのはサーバが登録した
  サービスだけ、という portal の原則を変えない。
- `portal-server` 側をトンネルにすること。
- サービス名の一覧をサーバから取ること。あれば設定が楽になるが、前提ではない。
- 仮想アドレスの IPv6 対応。

---

## 12. 参照した一次情報

- [OpenVPN 2.7.0 Changes](https://raw.githubusercontent.com/OpenVPN/openvpn/v2.7.0/Changes.rst)：Wintun 対応の削除、DCO が既定、tap-windows6 が代替
- [Wintun の配布条件](https://git.zx2c4.com/wintun/plain/prebuilt-binaries-license.txt)（3 条 d）と [README](https://git.zx2c4.com/wintun/plain/README.md)
- [tap-windows6 のライセンス](https://raw.githubusercontent.com/OpenVPN/tap-windows6/master/COPYING)、[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win)
- [smoltcp の変更履歴](https://github.com/smoltcp-rs/smoltcp/blob/main/CHANGELOG.md)、[README（TCP の対応範囲）](https://github.com/smoltcp-rs/smoltcp#tcp-layer)
- [netstack-smoltcp](https://github.com/automesh-network/netstack-smoltcp)、[tun-rs](https://github.com/tun-rs/tun-rs)
- Apple：[Network Extensions の entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)、[TN3134（配布形態）](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)、[matchDomains](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains)、[審査ガイドライン 5.4](https://developer.apple.com/app-store/review/guidelines/)
- Apple 開発者フォーラム（公式の数値ではない）：[拡張のメモリ上限](https://developer.apple.com/forums/thread/73148)
- Android：[VPN の開発ガイド](https://developer.android.com/develop/connectivity/vpn)、[VpnService.Builder](https://developer.android.com/reference/android/net/VpnService.Builder)、[Google Play の VpnService ポリシー](https://support.google.com/googleplay/android-developer/answer/12564964)
- リポジトリ内：`docs/ios_portal_client_plan.md`、`docs/portal_oversize_udp_plan.md`、`docs/portal_mtu_plan.md`、`docs/portal.md`
