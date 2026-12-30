# Panasonic Doorphone Connect（非公式）

パナソニック「ドアホンコネクト」の非公式 Home Assistant 連携です。公式 Android アプリが引退したあとでも、親機を仮想 Wi-Fi 子機として Home Assistant に載せ、呼び鈴・ライブ映像・通話をスマートホーム側で扱えるようにします。

Unofficial Home Assistant integration for Panasonic Doorphone Connect. After the official Android app was retired, this registers as a virtual Wi-Fi handset so the base can expose ring, live video, and talk-back inside Home Assistant.

**パナソニック公式ではありません。無保証です。壊れること、クラウド側が拒否すること、将来のファームウェアで動かなくなることを想定してください。**

**Not affiliated with Panasonic. Provided as-is. Expect breakage, cloud-side refusal, and firmware drift.**

## 現状 / Status

自宅の VL-MWD505 向けに稼働中ですが、HACS 向けに磨いたパッケージでも、誰の環境でもそのまま動くサポート付き製品でもありません（無保証・現状有姿）。2026 年 12 月に長期稼働向けの安定化修正（WSS 再接続時の ELB パーティション再取得、起動時 LAN 探索による親機 DHCP IP 追従、WSS 切断時のモニタ終了処理修正）を反映しました。

Actively running against a VL-MWD505, but still not a HACS-ready package or supported drop-in install (provided as-is). Updated in December 2026 with long-running reliability fixes: refreshing the ELB kick WSS partition on reconnect, auto-discovering the base's LAN IP via `tgdect` on startup when its DHCP lease moves, and cleanly tearing down active monitor tasks on WSS disconnect.

## これは何か / What this is

呼び出しボタンを押しても、宅内 LAN に「誰かが来た」という通知は出ません。親機はパナソニックの VIANA クラウド（東京 AWS）へ HTTPS で知らせ、音声と映像は宅内 RTP のまま流れます。A 接点をリレーで拾う必要はありません。電気錠の状態取得も VIANA のキック経路に載りますが、親機とブリッジ間でクライアント証明書を相互ピン留めした TLS 1.2 セッションで保護されます。

The doorbell press does not show up as a LAN notification. The base tells Panasonic's VIANA cloud (Tokyo AWS) over HTTPS; audio and video stay on LAN RTP. You do not need to wire the analog A-contact. If the unit is already on the network, the event can stay on the network.  Lock state queries ride inside the same VIANA kick channel, wrapped in an end-to-end TLS 1.2 session between the bridge and the base using certificate pins exchanged over local CGI 108.

このリポジトリは、引退した公式アプリがやっていたことを再現します。一度だけ VIANA 上に端末身分を発行し、親機の Wi-Fi 子機スロット（21〜28）へペアし、クラウドのキックチャネルを常時接続したまま、RTP を復号して Home Assistant のカメラとリングセンサーとロックセンサーに載せます。

This repository reproduces what the retired official app did. It mints a VIANA identity once, pairs into a Wi-Fi handset slot (21–28), holds the cloud kick channel open, unwraps RTP, and publishes a camera, doorbell sensor, and lock sensor in Home Assistant.

## できること / What works

- リングセンサーを `binary_sensor`（`device_class: doorbell`）として Home Assistant に出す
- 玄関カメラのライブ映像（H.264）とインターホン音声（G.711 PCMA）を 1 本の MPEG-TS カメラエンティティにする
- モニタ開始、応答、切断
- 電気錠の状態（解錠 / 施錠 / 未接続）を Home Assistant の sensor として表
- Google Home / Nest Hub へ呼び鈴とカメラを出す（Nest の「誰かが玄関にいます」カード。Nest Hub マイクからの応答は不可）

- Ringing appears in Home Assistant as a `binary_sensor` with `device_class: doorbell`
- Live gate camera (H.264) plus intercom audio (G.711 PCMA) on one MPEG-TS camera entity
- Monitor, answer, hang up
- The Lock sensor will show whether it is locked or not
- Expose ring + camera to Google Home / Nest Hub (Nest “someone is at the door” card; no talk-back from the Nest Hub mic)

**実機確認:** Panasonic **VL-MWD505**（AU/NZ）。日本市場の VL-MWD701 など、同じ `com.panasonic.psn.android.doorphoneconnect` アプリを使う兄弟機種はおそらく同じ経路です。未確認機種は issue で報告してください。

**Confirmed hardware:** Panasonic **VL-MWD505** (AU/NZ) , **VL-SWE710KF** (JP). Japanese-market siblings such as VL-MWD701 that share the `com.panasonic.psn.android.doorphoneconnect` app almost certainly use the same path. Report untested models in issues.

## できないこと / What this is not

- 公式アプリの代替サポート契約ではない
- Nest Hub のマイクで応答する機能はない（Google がサードパーティにマイクを出していない）
- 録画・宅配ボックス・センサカメラは未実装
- 電気錠の施除・解除
- この公開ツリーにキャプチャ、分解 APK、個人の身分情報は含めていない

- Not an official support contract for the retired app
- No talk-back from a Nest Hub microphone (Google does not expose that mic to third-party surfaces)
- Recorded video, delivery box, and sensor cameras are out of scope
- e-lock locking/unlocking
- This public tree does not include packet captures, a decompiled APK, or anyone's identity material

## 仕組み / How it works

```
[玄関子機] --DECT/独自--> [親機] --LAN RTP (XOR 付き PCMA/H.264)--> [viana-ha]
                              |                                         |
                              +-- HTTPS/WSS VIANA (東京) <--------------+
                                                                        |
                                                              [Home Assistant]
```

シグナリングはクラウド、メディアは宅内、というハイブリッドです。同じ Wi-Fi にいても INVITE は UDP/5060 に出ません。SIP は登録と 15 秒ごとの NOTIFY だけです。メディアの「暗号」は RTP ヘッダ直後から始まる 8 バイト繰り返し XOR で、セッション鍵は接続キックの SDP `a=key-mgmt:` に載っています。

Signaling is cloud; media is LAN. Even on the same Wi-Fi there is no SIP INVITE on UDP/5060. SIP is registration plus a 15-second NOTIFY heartbeat. Media “encryption” is an 8-byte repeating XOR starting after the RTP header; session keys arrive in the connect-kick SDP as `a=key-mgmt:` lines.

詳細は [`docs/PROTOCOL.md`](docs/PROTOCOL.md) です。

See [`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the protocol notes.

## リポジトリ構成 / Layout

| パス | 役割 |
|---|---|
| `crates/viana-protocol` | 身分発行、キック XML、SIP、SDP、LAN 発見 |
| `crates/viana-media` | XOR、RTP、H.264、PCMA、チャレンジ応答 |
| `crates/viana-ha` | 常駐デーモン。VIANA に繋がり、`127.0.0.1:7878` に HTTP/SSE を出す |
| `ha-integration/custom_components/panasonic_doorphone_connect` | 薄い Home Assistant カスタムコンポーネント |
| `assets/panasonic-ca.pem` | `*.s2.vianaaws.jp` 検証用のパナソニック CA（アプリ同梱の公開証明書） |
| `deploy/systemd/viana-ha.service` | systemd ユニット例 |

| Path | Role |
|---|---|
| `crates/viana-protocol` | Identity mint, kick XML, SIP, SDP, LAN discovery |
| `crates/viana-media` | XOR, RTP, H.264, PCMA, challenge-response |
| `crates/viana-ha` | Long-running daemon: VIANA client + HTTP/SSE on `127.0.0.1:7878` |
| `ha-integration/custom_components/panasonic_doorphone_connect` | Thin Home Assistant custom component |
| `assets/panasonic-ca.pem` | Panasonic CA shipped in the official app, used to verify `*.s2.vianaaws.jp` |
| `deploy/systemd/viana-ha.service` | Example systemd unit |

プロトコル実装は Rust、Home Assistant 側は Python の薄いシムです。キャプチャや Ghidra 作業メモはこの公開リポジトリにはありません。

Protocol work lives in Rust. The Home Assistant side is a thin Python shim. Captures and reverse-engineering notebooks are not in this public repository.

## 動かし方 / Running it

前提: Home Assistant と同じ LAN に親機があること。デーモンは HA と同じホストで動かす想定です（`network_mode: host` の Docker なら `127.0.0.1:7878` で届きます）。

Requirement: the base is on the same LAN as Home Assistant. The daemon is meant to run on the HA host (`127.0.0.1:7878` works if HA uses `network_mode: host`).

```bash
# 1. デーモン
cp assets/panasonic-ca.pem /opt/viana-ha/identity/ca.pem
cp config.toml.example /opt/viana-ha/config.toml
cargo build --release -p viana-ha
install -m 0755 target/release/viana-ha /opt/viana-ha/bin/viana-ha
# systemd の User= を実アカウントに合わせてから:
sudo systemctl enable --now viana-ha

# 2. HA カスタムコンポーネント
# ha-integration/custom_components/panasonic_doorphone_connect を
# <config>/custom_components/panasonic_doorphone_connect へコピーし、HA を再起動

# 3. 発見ファイル（Config Flow が URL とトークンを聞かないようにする）
# /opt/viana-ha/config.toml の auth_token を使って:
# <config>/.viana-ha-discovery.json
# { "daemon_url": "http://127.0.0.1:7878", "auth_token": "<token>" }

# 4. HA で「Doorphone Connect (Unofficial)」を追加し、親機のログインパスワードを入れ、
#    親機のペアボタンを押す
```

```bash
# 1. Daemon
cp assets/panasonic-ca.pem /opt/viana-ha/identity/ca.pem
cp config.toml.example /opt/viana-ha/config.toml
cargo build --release -p viana-ha
install -m 0755 target/release/viana-ha /opt/viana-ha/bin/viana-ha
# Point the systemd User= at a real account, then:
sudo systemctl enable --now viana-ha

# 2. HA custom component
# Copy ha-integration/custom_components/panasonic_doorphone_connect
# to <config>/custom_components/panasonic_doorphone_connect and restart HA

# 3. Discovery file so Config Flow never asks for a URL or token
# Using auth_token from /opt/viana-ha/config.toml:
# <config>/.viana-ha-discovery.json
# { "daemon_url": "http://127.0.0.1:7878", "auth_token": "<token>" }

# 4. Add “Doorphone Connect (Unofficial)” in HA, enter the base login
#    password, press the pair button on the base
```

自動化の例は [`ha-integration/custom_components/panasonic_doorphone_connect/AUTOMATIONS.md`](ha-integration/custom_components/panasonic_doorphone_connect/AUTOMATIONS.md) です。

Automation snippets live in [`ha-integration/custom_components/panasonic_doorphone_connect/AUTOMATIONS.md`](ha-integration/custom_components/panasonic_doorphone_connect/AUTOMATIONS.md).

## ミント（新規登録）　不具合 / Minting (Adding a New Device) is Presently Broken
現時点、本プログラムのKikiIdは作成できない状態のため、別の手段でで kiki.datとdisp_id を取得する必要があります。
(1) ルートになっている機器から、アンドロイドの携帯アプリを起動。
(2) そこからkiki.datおよびdisp_id を取得する。kiki.datは`/data/data/com.panasonic.psn.android.doorphoneconnect`においている。disp_idはログの「W VIANA   : jni/interface/p2papl_kikiId.c:246 (P2PAPL_GetKikiId) dispID=1111222233334444」のようなラインから取れる。
(3) viana-haのidentityのところにkiki.datおよびkiki.disp_idとして保存する。


Minting can be a bit finicky for KikiId. The default mac_id is blocked by Panasonic at the server.
To get around this, a different method is needed to produce a KikiId.
(1) Start the app of a rooted android device.
(2) Take kiki.dat and the disp_id from there. Kiki.dat will be in the `/data/data/com.panasonic.psn.android.doorphoneconnect` directory and disp_id can be acquired from a line like 「W VIANA   : jni/interface/p2papl_kikiId.c:246 (P2PAPL_GetKikiId) dispID=1111222233334444」`
(3) Place these into the viana-ha `identity` directory as kiki.dat and kiki.disp_id respectively.

## Configuration Options

以前のバーションで、HAはサムネイルを撮るため、モニターを開始、終了せずせいで、ドアフォンは他の機器が使えなくなっている不具合が生じた。
それを解決するため、以下の手段を考えています。config.tomlの`[media]snapshot_mode`の設定により、行動は選択できる。
In the prior version, Home Assistant would start up the monitor to take a thumbnail and never shut it down blocking the ability of any device to answer doorbell rings. To fix, that config.toml's `[media]snapshot_mode` gives three options for behavior:

| 設定 / Setting | 意味 | Function |
| --- | --- | --- | 
| stream | 以前の通り、モニターを開始、他の機器は答えなくなる。  | As in the prior version, the monitor will start and prevent other devices from answering the door  |
| micro | ５分のゲートで、最短の時間でモニターを開始、サムネイルを撮り、モニター終了 | With a limit of once per 5 minutes, the monitor will fire up just long enough to take screenshot and then shut down.
| dummy | モニタを利用せず、HAのサムネイルとして、黒いイメージを上げる | Without starting the monitor provide HA with a blank black image


デフォルト設定 / Default Setting:
```
[media]
snapshot_mode = "dummy"
```

## セキュリティ / Security

メディア経路の XOR は暗号ではありません。鍵は呼び出しごとに変わりますが、鍵を知っていれば RTP をその場で解けます。このブリッジは自分のセッション鍵だけを使います。他人のドアホンを遠隔から乗っ取る手順ではありません。

The media XOR is not cryptography. Keys rotate per call, but anyone who has the key can unwrap RTP on the wire. This bridge uses the keys of *its own* session. It is not a remote-takeover recipe for someone else's doorphone.

VIANA の身分発行には、公式アプリのネイティブライブラリに埋め込まれていたエコシステム秘密が必要です。パナソニックがそれを回すと、公式残存クライアントもこのブリッジも同時に止まります。

Minting a VIANA identity uses an ecosystem secret that shipped in the official app's native library. If Panasonic rotates it, leftover official clients and this bridge break together.

`kiki.dat`、`kiki.disp_id` と `config.toml` は端末秘密です。リポジトリに入れないでください。

`kiki.dat`, `kiki.disp_id`, and `config.toml` are device secrets. Do not commit them.

## ライセンス / License

[MIT](LICENSE)。現状有姿、無保証。

[MIT](LICENSE). As-is, no warranty.

パナソニック、ドアホンコネクト、VIANA、Home Assistant、Google Home は各権利者の商標です。このソフトウェアはそれらと無関係です。

Panasonic, Doorphone Connect, VIANA, Home Assistant, and Google Home are trademarks of their owners. This software is independent of them.
