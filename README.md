# droidbridge-mcp

Android 実機を MCP (Model Context Protocol) 経由で操作するための、Linux ホスト上で動く MCP サーバーです。`droidbridge` は **専用の adb サーバー** (`127.0.0.1:5038`) と **専用のサービスユーザー**を使って Android デバイスへアクセスし、すべての MCP ツール呼び出しを **ハッシュチェーン付き監査ログ** に記録します。

## 概要とセキュリティモデル

### ホスト上の分離

- `droidbridge serve` は専用ユーザー `droidbridge`（systemd 利用時）で動作し、通常のユーザーの `~/.android` や既存の adb サーバーには触れません。
- adb は `ADB_SERVER_SOCKET=tcp:127.0.0.1:5038` / `ANDROID_ADB_SERVER_PORT=5038` を使う **専用 adb サーバー**に隔離されます。
- adb の実行は許可されたサブコマンドのみに制限され、ホストシェルを経由しません。出力サイズ・タイムアウト・同時実行数にも上限があります。
- USB デバイスへのアクセスは udev ルールで `plugdev` グループに付与し、systemd のサンドボックス設定でサービスをさらに制限します。

### MCP エンドポイントの防御

- `/mcp` へのリクエストは **Bearer トークン必須**です（タイミング攻撃耐性のある比較）。
- `Host` / `Origin` ヘッダーを `allowedHosts` に対して検証し、DNS リバインディングや CSRF を防ぎます。
- リクエストボディサイズ、同時リクエスト数、各リクエストの上限を設定ファイルで制御できます。
- `stdio-proxy` はトークンを `--token-file` または環境変数 `DROIDBRIDGE_TOKEN` から読みます。**`--token` コマンドライン引数は存在しません**（argv / `ps` にトークンを露出させないため）。

### 監査ログとハッシュチェーン

- すべてのツール呼び出し、認証失敗、設定系イベント、ホストビューアの開始/終了が日別 JSONL（`audit-YYYY-MM-DD.jsonl`）に追記されます。
- 各行は直前の生 JSON 行の SHA-256 ハッシュ（`prev`）と連番（`seq`）を持ち、改ざん・削除・並び替えを `droidbridge logs verify` で検出できます。
- ペアリングコード、Bearer トークン、パスワード類は自動的に `[REDACTED]` になります。
- ファイルパーミッションは監査ディレクトリ `0700`、監査ファイル `0600` です。

### ホストビューアの安全境界

- `droidbridge view` は既定で `scrcpy --no-control` を渡し、**閲覧専用**で実行します。入力を許可するには明示的に `--control` を指定します。
- ビューアは `viewer_start` / `viewer_stop` のみを Unix ドメインソケット（モード `0660`）経由で通知できます。監査ディレクトリへの書き込み権限は不要です。
- 管理者ソケットが利用できない場合は `$XDG_STATE_HOME/droidbridge/viewer.jsonl`（既定 `~/.local/state/droidbridge/viewer.jsonl`、モード `0600`）へ追記します。

---

## クイックスタート

### ビルド

```sh
make build          # bin/droidbridge
make test           # go vet + go test -race
make dist           # Linux amd64 / arm64 バイナリと SHA256SUMS
make deb            # Debian 12 以降向け .deb パッケージ (amd64 / arm64) と SHA256SUMS
```

Go 1.24 以降が必要です。scrcpy と adb はホストに別途インストールしてください。

### 1. トークン生成

```sh
./bin/droidbridge token generate
# 例:
# <43文字のbase64urlトークン>
# wrote token to /home/user/.config/droidbridge/token

# 任意のパスに生成する場合
./bin/droidbridge token generate --out /etc/droidbridge/token
```

- 32 バイトの `crypto/rand` 乱数を base64url エンコード（43 文字）して書き込みます。
- 既定の出力先は `$XDG_CONFIG_HOME/droidbridge/token`、未設定時は `~/.config/droidbridge/token` です。
- ファイルはモード `0600` で作成され、既存ファイルは `--force` なしでは上書きしません。

### 2. 設定ファイルと検証

```sh
sudo install -d -m 0750 /etc/droidbridge
sudo cp packaging/config.example.json /etc/droidbridge/config.json
# listen / allowedHosts / audit.dir などを編集
sudo install -m 0600 /path/to/token /etc/droidbridge/token
# サービスユーザーや droidbridge-view グループを使う場合は所有者を合わせる:
# sudo chown root:droidbridge-view /etc/droidbridge /etc/droidbridge/config.json
# sudo chmod 0640 /etc/droidbridge/config.json
# sudo chown droidbridge:droidbridge /etc/droidbridge/token
```

`--config` を省略した場合は安全なデフォルト設定が使われます。設定の確認は `check` で行えます。

```sh
./bin/droidbridge check --config /etc/droidbridge/config.json
```

`check` は次を確認し、必須項目が失敗すると非ゼロで終了します。

- 設定ファイルの読み込みと検証
- トークンファイルの読み込みとパーミッション（`0600` または `0400`）
- `adb --version` の実行
- `scrcpy --version`（任意。無い場合は警告のみ）
- 監査ディレクトリが書き込み可能か

### 3. サーバー起動

```sh
./bin/droidbridge serve --config /etc/droidbridge/config.json
```

- 起動時に監査ログの初回 `Prune` を実行し、以降 24 時間ごとに日次プルーニングを行います。
- 専用 adb サーバーを起動します。
- `viewer.adminSocket` が設定されていれば管理者ソケットを起動します（ディレクトリに書けない場合は警告を出して継続）。
- `listen` が `0.0.0.0` や `[::]` で TLS 未設定の場合は平文通信への警告を stderr に出します。
- `SIGINT` / `SIGTERM` で HTTP サーバーをグレースフルシャットダウンし、管理者ソケットと監査ロガーを閉じます。

### 4. ホスト画面の表示

```sh
# 閲覧専用（--no-control が自動で付与されます）
./bin/droidbridge view --config /etc/droidbridge/config.json --serial SERIAL123

# ホスト側からの入力操作を許可する（明示的なオプトイン）
./bin/droidbridge view --config /etc/droidbridge/config.json --control
```

- `--serial` を省略すると、オンラインのデバイスが 1 台だけの場合に自動選択します。
- `DISPLAY` / `WAYLAND_DISPLAY` / `XDG_RUNTIME_DIR` / `DBUS_SESSION_BUS_ADDRESS` / `XAUTHORITY` / `HOME` / `PATH` は scrcpy に引き継がれます。
- scrcpy には `ADB=<adb>`、`ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>`、`ANDROID_ADB_SERVER_PORT=<port>` が設定されます。
- `SIGINT` / `SIGTERM` は scrcpy 子プロセスへ転送されます。

---

## クライアント設定例

以下、サーバーの LAN アドレスを `192.168.1.10:8765`、トークンを `<TOKEN>` とします。設定ファイルの `allowedHosts` にクライアントがアクセスするホスト名/アドレス（例: `"192.168.1.10:8765"`）を必ず含めてください。

### opencode（リモート MCP）

`opencode.json` などにリモート MCP として登録します。

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "droidbridge": {
      "type": "remote",
      "url": "http://192.168.1.10:8765/mcp",
      "headers": {
        "Authorization": "Bearer <TOKEN>"
      },
      "enabled": true
    }
  }
}
```

### opencode（ローカル MCP: `droidbridge stdio-proxy` 経由）

リモート HTTP に直接接続できない環境や、トークンを設定ファイルに書きたくない場合は `stdio-proxy` を使います。

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "droidbridge": {
      "type": "local",
      "command": [
        "/usr/local/bin/droidbridge",
        "stdio-proxy",
        "--url",
        "http://192.168.1.10:8765/mcp",
        "--token-file",
        "/home/user/.config/droidbridge/token"
      ],
      "enabled": true
    }
  }
}
```

トークンファイルの代わりに環境変数 `DROIDBRIDGE_TOKEN` でも指定できます。

```sh
export DROIDBRIDGE_TOKEN='<TOKEN>'
```

> 注意: `--token` フラグは受け付けません（意図的に未実装）。

### Claude Code（`claude mcp add --transport http`）

```sh
claude mcp add --transport http droidbridge \
  http://192.168.1.10:8765/mcp \
  --header "Authorization: Bearer <TOKEN>"
```

### ccserver（外部 MCP）

ccserver から接続する場合、**ccserver 側の制約**に注意してください。

- ccserver は **ループバック (`127.0.0.1`)** と **Tailscale (`100.64.0.0/10`)** の外部 MCP アドレスを拒否します。
- そのため、droidbridge は **LAN の RFC1918 アドレス**（例: `192.168.1.10`）にバインドしてください。
- 手順:
  1. `config.json` の `listen` を LAN アドレスに変更します（例: `"192.168.1.10:8765"`）。
  2. `allowedHosts` にそのアドレス（例: `"192.168.1.10:8765"`）を追加します。
  3. ccserver の `sandbox.config.json` の `externalMcp.privateHosts` に `192.168.1.10:8765` を登録します。
  4. ccserver を再起動します。
  5. ccserver の設定画面で URL `http://192.168.1.10:8765/mcp` と Bearer トークン `<TOKEN>` を登録します。

```json
// config.json (droidbridge)
{
  "listen": "192.168.1.10:8765",
  "allowedHosts": ["192.168.1.10:8765"]
}
```

```json
// sandbox.config.json (ccserver の例)
{
  "externalMcp": {
    "privateHosts": ["192.168.1.10:8765"]
  }
}
```

> LAN 内の通信は既定で平文 HTTP です。信頼できないネットワークを経由する場合は TLS を設定するか、ホストファイアウォールで接続元を制限してください。

---

## ワイヤレスデバッグ

### ホスト上のオペレーター CLI（推奨）

まず Android 端末の「開発者向けオプション」→「ワイヤレスデバッグ」を有効にします。

```sh
# ペアリング（端末に表示されるペアリング IP:port と 6 桁コード）
./bin/droidbridge pair 192.168.1.42:37000 123456 --config /etc/droidbridge/config.json

# 接続（端末に表示される接続 IP:port）
./bin/droidbridge connect 192.168.1.42:5555 --config /etc/droidbridge/config.json

# 接続済みデバイス一覧
./bin/droidbridge devices --config /etc/droidbridge/config.json
```

`connect` / `pair` はローカルホスト上のオペレーター操作であり、MCP の `wireless.allowCidrs` 制限は適用されません（ただし専用 adb サーバーを使用し、アドレスは IP リテラル + ポートで検証されます）。

### MCP ツールからのワイヤレス接続

MCP 経由で `connect_wireless` / `pair_wireless` / `disconnect_wireless` を使う場合は、対象のプライベート IP が `wireless.allowCidrs` に含まれている必要があります。cidrs は RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) または IPv6 ULA (`fc00::/7`) の範囲のみ指定可能です。

```json
{
  "wireless": {
    "allowCidrs": ["192.168.1.0/24"]
  }
}
```

- ループバック、リンクローカル、CGNAT、グローバル IP、ホスト名は拒否されます。
- ペアリングコードは監査ログ上で `[REDACTED]` になります。
- ペアリング後に `connect_wireless` で接続すると、通常の USB 接続と同様に操作できます。

---

## 監査ログ

```sh
# 直近 24 時間のツール呼び出しを表示
./bin/droidbridge logs --since 24h --event tool_call

# 特定デバイス・ツールで絞り込み
./bin/droidbridge logs --serial SERIAL123 --tool screenshot --limit 20

# JSON 配列として出力（スクリプト向け）
./bin/droidbridge logs --event tool_call --json

# 監査ディレクトリを明示
./bin/droidbridge logs --dir /var/lib/droidbridge/audit --since 168h
```

- 既定の監査ディレクトリは設定の `audit.dir`、未設定時は `$XDG_STATE_HOME/droidbridge/logs`（未設定時 `~/.local/state/droidbridge/logs`）です。
- `--since` は Go の duration 形式（`24h`, `30m`, `168h` など）です。
- `--json` はレコードの JSON 配列を 1 行で出力します。

### ハッシュチェーンの検証

```sh
./bin/droidbridge logs verify --config /etc/droidbridge/config.json
# または
./bin/droidbridge logs verify --dir /var/lib/droidbridge/audit
```

各 `audit-*.jsonl` について JSON 構文、連番、`prev` ハッシュの連続性を検証し、1 ファイルずつ `OK` / `FAIL` を表示します。改ざんや破損が見つかると非ゼロで終了します。

---

## Debian 12 以降向け `.deb` パッケージでのインストール

GitHub Actions の CI（`.github/workflows/ci.yml`）では、`amd64` / `arm64` 向けの `.deb` パッケージを自動生成し、`v*` タグの push 時に GitHub Releases へ添付します。ローカルでも `make deb` で同じパッケージを生成できます。

```sh
sudo apt install ./droidbridge-mcp_<version>_amd64.deb

# 1. Bearer トークンを生成
sudo droidbridge token generate --out /etc/droidbridge/token
sudo chown droidbridge:droidbridge /etc/droidbridge/token

# 2. 必要に応じて /etc/droidbridge/config.json を編集 (listen / allowedHosts 等)
sudo droidbridge check --config /etc/droidbridge/config.json

# 3. systemd サービスを有効化・起動
sudo systemctl enable --now droidbridge.service
```

---

## systemd でのデプロイ（手動）

`packaging/` に必要なファイルがあります。

| ファイル | 配置先 | 内容 |
| --- | --- | --- |
| `packaging/config.example.json` | `/etc/droidbridge/config.json` | 全項目入りの設定例 |
| `packaging/sysusers.conf` | `/etc/sysusers.d/droidbridge.conf` | `droidbridge` ユーザー/グループ、`droidbridge-view` グループ作成 |
| `packaging/51-android.rules` | `/etc/udev/rules.d/51-android.rules` | `plugdev` への Android USB アクセス付与 |
| `packaging/droidbridge.service` | `/etc/systemd/system/droidbridge.service` | サンドボックス化された systemd ユニット |

手順例:

```sh
sudo cp dist/droidbridge-linux-amd64 /usr/local/bin/droidbridge
sudo chmod 0755 /usr/local/bin/droidbridge

sudo cp packaging/sysusers.conf /etc/sysusers.d/droidbridge.conf
sudo systemd-sysusers

sudo cp packaging/51-android.rules /etc/udev/rules.d/51-android.rules
sudo udevadm control --reload-rules
sudo udevadm trigger

sudo install -d -m 0750 -o root -g droidbridge-view /etc/droidbridge
sudo install -m 0640 -o root -g droidbridge-view packaging/config.example.json /etc/droidbridge/config.json
# config.json を必要に応じて編集（audit.dir は例の時点で /var/lib/droidbridge/audit。ユニットの StateDirectory=/var/lib/droidbridge 配下）
sudo /usr/local/bin/droidbridge token generate --out /etc/droidbridge/token
sudo chown droidbridge:droidbridge /etc/droidbridge/token
sudo chmod 0600 /etc/droidbridge/token
# 起動前に check
sudo -u droidbridge /usr/local/bin/droidbridge check --config /etc/droidbridge/config.json

sudo cp packaging/droidbridge.service /etc/systemd/system/droidbridge.service
sudo systemctl daemon-reload
sudo systemctl enable --now droidbridge
sudo journalctl -u droidbridge -f
```

systemd ユニットの主なサンドボックス設定:

- `User=droidbridge`, `Group=droidbridge`, `SupplementaryGroups=plugdev droidbridge-view`
- `StateDirectory=droidbridge`, `RuntimeDirectory=droidbridge`
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`
- `CapabilityBoundingSet=`（ケーパビリティ全削除）
- `DevicePolicy=closed`, `DeviceAllow=char-usb_device rw`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`
- `SystemCallFilter=@system-service`

> トークンファイルはサービスユーザー `droidbridge` から読める必要があります。所有者を `droidbridge` にしてモード `0600`（または `0400`）にしてください。`check` は `0600` または `0400` 以外のパーミッションを失敗として扱います。

### ホストビューア用グループ

`droidbridge-view` グループのメンバーは監査ディレクトリにアクセスせずに管理者ソケットへ `viewer_start` / `viewer_stop` を送信できます。

```sh
sudo usermod -aG droidbridge-view "$USER"
# 再ログイン後
./bin/droidbridge view --config /etc/droidbridge/config.json
```

ソケットのパーミッションは `0660` で、可能な場合はグループ所有権が `droidbridge-view` に設定されます。

---

## MCP ツール一覧

| ツール名 | 説明 | 主な制約 |
| --- | --- | --- |
| `list_devices` | adb デバイス一覧と状態を返す | 専用 adb サーバー |
| `device_info` | モデル、メーカー、Android バージョン、SDK、ABI、画面サイズ、バッテリー情報 | シリアル省略時はオンライン 1 台を自動選択 |
| `connect_wireless` | プライベート IP のワイヤレスデバイスへ接続 | IP リテラル、`wireless.allowCidrs` 必須 |
| `pair_wireless` | ワイヤレスデバイスとペアリング | IP リテラル、`wireless.allowCidrs` 必須、4〜12 桁コード、コードは監査で秘匿 |
| `disconnect_wireless` | ワイヤレスデバイスを切断 | IP リテラル、`wireless.allowCidrs` 必須 |
| `screenshot` | スクリーンショットを PNG/JPEG で取得 | 最大解像度・転送サイズ上限、キャプチャ保存設定に従う |
| `ui_dump` | `uiautomator dump` で UI 階層 XML を取得 | 出力サイズ上限 |
| `tap` | 画面内の座標をタップ | 画面範囲内の座標のみ |
| `long_press` | 画面内の座標を長押し | 画面範囲内、時間 100〜10000ms |
| `swipe` | 2 点間をスワイプ | 画面範囲内、時間 50〜10000ms |
| `input_text` | フォーカス中の入力欄へ文字入力 | 制御文字不可、最大 1024 文字、シェルエスケープ |
| `key_event` | 許可されたキーイベント送信（`HOME` など） | キー名の許可リスト、`KEYCODE_*` |
| `shell` | デバイス上でシェルコマンドを 1 つの引数として実行 | 実行タイムアウト・出力上限、デバイス権限内 |
| `logcat` | ログを非破壊的に取得 | 行数・タグ・レベル指定、出力上限 |
| `list_packages` | インストール済みパッケージ一覧 | 第三者アプリのみ、部分一致フィルタ |
| `launch_app` | パッケージを起動 | パッケージ名検証 |
| `stop_app` | パッケージを強制停止 | パッケージ名検証 |
| `install_apk` | base64 の APK をデバイスへストリームインストール | 最大転送サイズ、ホスト一時ファイル不使用 |
| `uninstall_app` | パッケージをアンインストール | `allowDestructive: true` が必要 |
| `push_file` | base64 データをデバイスの許可パスへ書き込む | `devicePathPrefixes`、最大転送サイズ |
| `pull_file` | デバイスの許可パスからファイルを読み出す | `devicePathPrefixes`、最大転送サイズ、base64 + SHA-256 返却 |
| `reboot` | デバイスを再起動（`bootloader` / `recovery` 指定可） | `allowDestructive: true` が必要 |

すべてのツール呼び出しは `tool_call` イベントとして監査ログに記録されます。

---

## 制限事項と脅威モデルの補足

- **HTTP は既定で平文です**: LAN 上で Bearer トークンと MCP の内容が平文で流れます。信頼できない LAN や Wi-Fi では `tls.certFile` / `tls.keyFile` を設定して TLS を有効化し、`allowedHosts` とファイアウォールで接続元を制限してください。TLS 終端をリバースプロキシで行う場合も、droidbridge 自体の `allowedHosts` 検証が正しいホスト名を許可するよう設定してください。
- **Bearer トークンは強力な資格情報です**: トークンがあれば MCP クライアントは許可されたツールを実行できます。トークンファイルは `0600` にし、`stdio-proxy` 利用時も argv にトークンを渡さないでください。
- **デバイス上の `adb shell` の自由度**: `shell` ツールはデバイス上の `shell` ユーザー権限で任意のコマンドを実行できます（ホスト側の制限やタイムアウト・出力上限はありますが、デバイス内のファイルやアプリ操作は制限されません）。root 化済み端末や信頼できないアプリが入った端末では影響範囲が大きくなります。必要に応じて MCP クライアント側で利用ツールを絞ってください。
- **破壊的操作**: `uninstall_app` と `reboot` は `allowDestructive: true` がなければ拒否されます。`stop_app` や `shell` などは既定で許可されるため、運用ポリシーに合わせてクライアント側の権限も管理してください。
- **ファイルパス制限はデバイス側パスのみ**: `push_file` / `pull_file` は `devicePathPrefixes` と `..` 拒否で制限されますが、`shell` ツールはこの制限を通りません。
- **ワイヤレス操作の制約**: MCP 経由の `connect_wireless` / `pair_wireless` / `disconnect_wireless` は RFC1918 / IPv6 ULA かつ `wireless.allowCidrs` 内の IP リテラルのみを受け付けます。VPN や Tailscale アドレスを MCP から使う場合は、設定で許可できないためホスト上の `droidbridge connect` / `droidbridge pair` を利用してください（ccserver の外部 MCP 制約とは別の制約です）。
- **ビューアの制御**: 既定は `--no-control` です。`--control` を付けるとホストのマウス・キーボード入力がデバイスへ送られます。共有端末では操作権限に注意してください。
- **管理者ソケット**: `viewer_start` / `viewer_stop` 以外のイベントや、4 KiB を超えるフレーム、不正な JSON は拒否されます。ソケットファイルは起動時に `Lstat` でソケットであることを確認してから削除し、通常ファイルは削除しません。
- **監査ログの保護**: ハッシュチェーンはファイル内の改ざんを検出しますが、監査ディレクトリ全体の削除やログのローテーション自体は防ぎません。監査ディレクトリのバックアップや外部への転送を併用してください。
