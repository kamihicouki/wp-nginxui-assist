# Step 3 設計書：読み取り限定 Nginx UI API 接続・実設定診断・匿名アクセスログ集計

本書は `wp-nginxui-assist` における **Step 3（開発専用の読み取り限定連携）** の実装設計書である。既存のドライラン診断（[security-preview.md](security-preview.md)）を壊さず、通常版のキャッシュ運用（`wpctl_direct`）とも完全に分離したうえで、実設定リスク診断と実アクセスログの匿名集計・異常早期検知を安全に実装するための仕様・境界・検証計画・Step 4 への受け渡し契約を定める。

> [!IMPORTANT]
> 本書で示すコード識別子・定数・オプション名・ファイル名のうち、**既存**と明記のないものは Step 3 で新規追加する提案仕様である。Step 3 実装完了までは、既存の `WPCTL_SECURITY_DRY_RUN` および隔離 iframe の無通信保証を変更しない。

---

## 1. 目的と境界

### 1.1 前提原則

1. **Cloudflare 非前提**：CDN/WAF による吸収や `CF-Connecting-IP` の存在を前提としない。単一サーバーまたはリバースプロキシ背後の素の Nginx 構成で機能することを基準とする（将来的に中継プロキシが存在する場合でも、信頼済み `set_real_ip_from` の確認なしに送信元判定を信用しない）。
2. **構文検査のみで安全とみなさない**：`nginx -t` 通過や静的パーサ通過は、管理画面ロックアウト、ヘッダー継承消失、共有キャッシュへの個人情報混入、決済/Webhook 遮断、認証バイパスを防げない。構文・境界・継承・経路・実応答の多層で判定する。
3. **Fail-Closed と無副作用**：開発オプトイン条件の欠落・不正値、ホスト不一致、復号失敗、allowlist 外ルート、サイズ/時間上限超過、ログ欠測/遅延/整合性矛盾はすべて **拒否または判定保留** に倒し、既存のキャッシュ設定や稼働中の Nginx には一切影響させない。

### 1.2 Step 3 のスコープと非スコープ

| 区分 | 含まれるもの（Step 3 実装対象） | 含まれないもの（Step 4 以降へ封印） |
|---|---|---|
| **環境** | 開発・検証用の単一 WordPress サイト（マルチサイト不可、明示オプトイン必須） | 本番サイトでの有効化、マルチサイト、共有環境での未分離利用 |
| **Nginx UI API 接続** | 読み取り専用（`GET` 固定・ルート allowlist 強制）の実設定・許可範囲内 `include` 取得、メタデータ照合 | `POST`/`PUT`/`PATCH`/`DELETE` による設定書込、Nginx reload/restart、任意ファイル取得、サイト削除 |
| **設定診断** | PHP 側での秘匿化（マスキング）＋ SHA-256 版ハッシュ算出＋既存 `WPCTLSecurityAnalysis` を拡張活用した多層静的リスク診断 | サーバー側への自動適用、テンプレート外編集、本番 `nginx -t` 実行 |
| **アクセスログ** | 生ログ・個別 IP・PII を WP DB / ブラウザへ保存・転送しない匿名集計取り込み（2アダプタ設計）と DoS/DDoS・認証異常の早期検知 | 生ログ保管、個別 IP 追跡・保存、自動 IP 遮断、Firewall / Fail2ban 連携 |
| **防御提案** | `limit_req_dry_run on` / `limit_conn_dry_run on` による試算提案フォーマット表示と確認チェックリスト | レート制限設定の実生成・自動適用、自動復旧（rollback）、永続監査ログ |

### 1.3 段階的ロードマップと封印条件

```mermaid
flowchart LR
    S2["Step 0-2（既存）<br/>ドライラン隔離診断<br/>WPCTL_SECURITY_DRY_RUN"] --> S3["Step 3（本書）<br/>開発専用・読取限定 API 接続<br/>秘匿化診断 + 匿名ログ集計"]
    S3 --> S4["Step 4（封印）<br/>独立 Watchdog<br/>Refun assist-guard 汎用化<br/>仮適用 / 確定 / 自動復帰"]
    S4 --> S5["Step 5（将来）<br/>承認付き反映・自動緩和<br/>限定的遮断の運用評価"]
```

- **Step 4 完了まで封印する操作**：実 Nginx 設定ファイルの書き込み・置換、`nginx -s reload` の起動、IP/経路の自動遮断、PHP プロセスからの自動ロールバック、永続的な変更履歴による確定操作。
- **コード上の封印**：Step 3 のアダプタ層・HTTP クライアント層・UI 層には書込系メソッドや `canApply: true` を返す経路を設けない（`WPCTLSecurityModel.simulate()` の `canApply: false` 契約を維持）。

---

## 2. 本番誤使用を構造的に防ぐ接続分離設計

既存の [connection.php](../includes/connection.php) はキャッシュ運用向けであり、`wpctl_direct` オプションと `api()` 関数（`$payload !== null` で `POST` 送信可能）を持つ。Step 3 では**権限・保存先・暗号鍵・実行環境判定・HTTP クライアント・UI 導線のすべてを `wpctl_direct` から完全に分離**し、設定ミスやコピペによる本番誤接続をコードレベルで阻止する。

### 2.1 分離対象の一覧（`wpctl_direct` vs `wpctl_security_read`）

| 項目 | 既存：キャッシュ運用（`connection.php`） | 新規：セキュリティ読取（`includes/security-connection.php`） |
|---|---|---|
| WP オプション名 | `wpctl_direct`（`autoload=false`） | `wpctl_security_read`（`autoload=false`） |
| 補助オプション / レート制御 | `wpctl_repair` 等 | `wpctl_security_rate`（`transient`、直近アクセス時刻と回数のみ） |
| 認可条件 | `permitted('local', 'connect')`（`manage_roles() && install_plugins`） | `security_read_allowed()`（非マルチサイト && `manage_options` && 開発ガード全通過） |
| 暗号化鍵の用途分離 | `hash_hmac('sha256', home_url(), wp_salt('auth'), true)` | `hash_hmac('sha256', 'wpctl_security_read_v1\|' . $env . '\|' . strtolower(home_url()), wp_salt('auth') . '\|' . wp_salt('secure_auth'), true)`（ドメイン分離・環境束縛） |
| HTTP メソッド | `GET` / `POST`（`$payload` 次第） | **`GET` 固定（変更不可）** |
| ルート制御 | 任意 `$route` | **正規表現 allowlist 強制**（未知ルート・パストラバーサルは送信前に例外） |
| トークン用途 | 管理 API 書込権限を含む専用トークン | **読取専用トークン限定**（書込可能トークンの誤登録リスクは UI/運用で警告し、コード側でも書込 API を絶対呼ばない） |
| 参照関数 | `WPCTL\saved_connection()` / `WPCTL\api()` | `WPCTL\security_read_connection()` / `WPCTL\security_read_api()`（相互呼び出し禁止） |
| ログ/診断画面への流出 | 接続パネルに表示 | **URL/トークン/ファイルフルパスは隔離 iframe・診断結果に一切渡さない** |

### 2.2 開発専用オプトイン定数・環境識別子照合（本番誤用拒否）

Step 3 の読取接続機能は、以下の **AND 条件すべて** を満たす場合のみ有効とする。1つでも欠けるか不正値であれば、接続 UI のフォーム・API 送信・設定保存・復号処理のすべてを停止（Fail-Closed）する。

1. **明示的オプトイン定数**：`wp-config.php` 等（WordPress 読込前）で厳密な真偽値 `true` が定義されていること。
   - `defined('WPCTL_SECURITY_READ_DEV') && WPCTL_SECURITY_READ_DEV === true`
   - 未定義または `false` の場合は無効。`'true'` や `1` など真偽値以外の不正値は **異常値として無効化＋管理画面に警告表示**（既存 `WPCTL_SECURITY_DRY_RUN` と同方針）。
2. **WordPress 環境種別**：`wp_get_environment_type()` が `'local'` または `'development'` のいずれかであること（`'production'` / `'staging'` はコードレベルで拒否）。
3. **許可ホストの二重照合**：
   - `WPCTL_SECURITY_ALLOWED_HOST` 定数（文字列・正規化済み小文字 FQDN、ポートなし）が定義され、現在の `site_domain()` と厳密一致すること。
   - 保存済み `wpctl_security_read` を復号した際の `domain` フィールドとも厳密一致すること（DB ダンプを別環境へコピーした場合に即時拒否）。
4. **マルチサイト禁止**：`!is_multisite()`。
5. **ドライラン単独モードとの非干渉**：`WPCTL_SECURITY_DRY_RUN === true` が有効な環境では、`security-connection.php` を読み込まない（[wp-nginxui-assist.php](../wp-nginxui-assist.php) の早期 `return` を維持し、既存の完全オフライン性を保護）。

```php
// includes/security-connection.php のガード条件（概念実装）
function security_env_state(): array {
    if (defined('WPCTL_SECURITY_DRY_RUN') && WPCTL_SECURITY_DRY_RUN !== false) {
        return ['ok' => false, 'reason' => 'dry_run_active'];
    }
    if (!defined('WPCTL_SECURITY_READ_DEV') || WPCTL_SECURITY_READ_DEV === false) {
        return ['ok' => false, 'reason' => 'opt_in_disabled'];
    }
    if (WPCTL_SECURITY_READ_DEV !== true) {
        return ['ok' => false, 'reason' => 'opt_in_invalid'];
    }
    if (is_multisite()) {
        return ['ok' => false, 'reason' => 'multisite_denied'];
    }
    $env = function_exists('wp_get_environment_type') ? wp_get_environment_type() : 'production';
    if (!in_array($env, ['local', 'development'], true)) {
        return ['ok' => false, 'reason' => 'env_not_dev'];
    }
    $allowed = defined('WPCTL_SECURITY_ALLOWED_HOST') && is_string(WPCTL_SECURITY_ALLOWED_HOST)
        ? strtolower(trim(WPCTL_SECURITY_ALLOWED_HOST))
        : '';
    $host = site_domain();
    if ($allowed === '' || !security_valid_host($allowed) || $allowed !== $host) {
        return ['ok' => false, 'reason' => 'host_mismatch'];
    }
    return ['ok' => true, 'reason' => 'enabled', 'env' => $env, 'host' => $host];
}
```

### 2.3 ホスト束縛暗号化（`sodium_crypto_secretbox`）

既存 [connection.php](../includes/connection.php) の `seal()` / `unseal()` と同じ `sodium_crypto_secretbox` を採用しつつ、以下の強化を行う。

- **鍵導出（ドメイン分離＋環境束縛）**：
  - `key = hash_hmac('sha256', 'wpctl_security_read_v1|' . $env . '|' . strtolower(home_url()), wp_salt('auth') . '|' . wp_salt('secure_auth'), true)`
  - 32 バイト鍵を生成し、塩（`auth`, `secure_auth`）、サイト URL、環境種別（`local`/`development`）のいずれかが変わると復号不能にする。
- **エンベロープ形式**：
  - `base64_encode('SR1:' . $nonce24 . sodium_crypto_secretbox($json, $nonce24, $key))`
  - バージョン接頭辞 `SR1:` を付与し、`wpctl_direct` の暗号文を誤って代入しても復号前に拒否する。
- **復号時の厳密検証**：
  - `function_exists('sodium_crypto_secretbox_open')` が偽なら即時拒否（平文フォールバック禁止）。
  - `base64_decode($encoded, true)` の失敗、先頭 4 バイトが `SR1:` でない、長さ不足（`< 4 + 24 + 16`）、認証タグ不一致、JSON 破損、または `schema !== 1` / `domain !== site_domain()` / `env !== wp_get_environment_type()` の場合は空配列を返し、UI 上に「復号失敗（再登録が必要）」と表示する。
  - 復号エラー時は元の暗号文や鍵情報をログ・例外メッセージへ出力しない。
- **保存フィールド（`wpctl_security_read` 内部 JSON）**：
  - `schema`: `1`
  - `domain`: 厳密照合用の小文字ホスト名
  - `env`: 登録時の `'local'` または `'development'`
  - `ui`: 検証済み HTTPS URL（クエリ・フラグメント・認証情報なし、末尾スラッシュ除去）
  - `token`: 読取専用トークン（`/^[!-~]{32,512}$/D`）
  - `site_name`: 初回照合で一意確定した `sites-available/<name>` のファイル名（以降固定）
  - `site_path`: 初回照合で確定した `filepath`（以降固定）
  - `log_adapter`: `'collector'` または `'nginxui_api'` または `'none'`
  - `checked_at`: 最終確認 Unix 時刻
  - `last_rev`: 直近取得した設定バンドルの SHA-256 版ハッシュ

> [!NOTE]
> `wpctl_security_read` 登録時に `wpctl_direct` と **同一トークン文字列** が入力されていないか、`saved_connection()` が復号可能な場合に限り **メモリ内で定時間比較（`hash_equals`）** し、一致した場合は保存を拒否する（通常版と読取用のトークン使い回しを構造的に防止。比較後すぐ破棄し、トークン値をログや画面へは出さない）。
> URL 検証では `wp_http_validate_url($ui)` および `https` スキーム固定とし、開発環境でローカル loopback が必要な場合のみ、追加定数 `WPCTL_SECURITY_ALLOW_LOOPBACK_HTTP === true`（`127.0.0.1` / `::1` / `localhost` のみ）を例外規定とするかを実装前判断事項とする（既定は HTTPS 固定）。

### 2.4 読取専用 HTTP クライアント強制仕様

`security_read_api(array $cfg, string $route, array $query = []): array` は以下の不変条件を **送信前に** 強制する。

1. **メソッド固定**：`'method' => 'GET'` をハードコード。呼び出し引数でメソッドやボディを受け取らない。
2. **ルート allowlist（完全一致／厳密正規表現）**：以下の許可ルート以外は `InvalidArgumentException('disallowed_route')` で即時拒否。
   - `^sites$`（サイト一覧取得、クエリなし）
   - `^sites/[A-Za-z0-9()._-]{1,128}$`（単一サイトメタデータ取得、`..` や `/` を含まない）
   - `^config$`（必須クエリ `path` のみ。`path` は §3.1 のパス検証通過が必須）
   - `^logs$` または `^nginx/logs$`（アダプタ②有効時のみ。実 Nginx UI API の仕様に合わせて単一ルートを定数固定し、許可クエリキーは `path`, `lines`, `type` 等に限定。最大取得件数・サイズは §4.2 の上限に従う）
   - ※ `wp_safe_remote_get()` を使用し、`wp_remote_get()` は使わない（SSRF 対策・プライベート IP 遮断の WordPress 標準保護を活かす）。開発用 loopback 例外が必要な場合もホワイトリスト化された単一ホスト限定とする。
3. **リダイレクト禁止**：`'redirection' => 0`（3xx を追わず、認証ヘッダーの漏えい・allowlist 迂回を防止）。
4. **Cookie 非送信・ヘッダー最小化**：`'cookies' => []`、送信ヘッダーは `Authorization: Bearer <token>` と `Accept: application/json` のみ。
5. **タイムアウト・サイズ上限**：
   - `'timeout' => 8`（秒。UI 応答性と DoS 防止のため既存 `connection.php` の 25 秒より短縮）
   - `'limit_response_size' => 1048576`（1 MiB。設定 1 ファイルはさらに §3.1 で 262,144 バイトに制限）
   - レスポンスの `Content-Type` が `application/json` 系であることを確認し、HTTP ステータス `200` 以外はエラー（本文はエラーメッセージに含めない）。
6. **レート上限**：
   - サイト単位で `transient`（`wpctl_security_rate`）による最小間隔・時間窓制限を強制。
   - 手動「接続確認」「実設定を再取得」：最小間隔 **5 秒**、1 時間あたり最大 **60 リクエスト**（`include` 読取を含む実 API 呼出回数でカウント）。
   - ログ集計更新（アダプタ②）：最小間隔 **30 秒**、1 時間あたり最大 **120 回**。
   - 上限超過時は外部 API を叩かず `rate_limited` として残り待機秒数のみ返す。
7. **秘密非出力**：`WP_Error` や例外を捕まえた際は固定エラーコード（例：`http_401`, `http_403`, `timeout`, `size_limit`, `invalid_json`, `route_denied`）のみに変換し、URL・トークン・レスポンス本文・内部 IP を一切返さない。

---

## 3. 実設定取得・秘密情報マスキング・多層静的診断パイプライン

```mermaid
flowchart TD
    A["1. 開発ガード & レート確認<br/>security_env_state()"] --> B["2. 対象サイト一意確定<br/>GET /api/sites & /api/sites/{name}"]
    B --> C["3. 主設定取得<br/>GET /api/config?path=sites-available/{name}"]
    C --> D["4. 許可範囲内 include 解決<br/>(最大深さ3 / 最大16ファイル / 合計256KiB)"]
    D --> E["5. SHA-256 版ハッシュ算出<br/>(原文バンドルから計算・保存はハッシュのみ)"]
    E --> F["6. PHP 側マスキング<br/>(鍵パス/トークン/Basic認証/内部IP等を置換)"]
    F --> G["7. 隔離 iframe へ単方向受け渡し<br/>(POST 確認後 / サーバー通信ゼロ維持)"]
    G --> H["8. WPCTLSecurityAnalysis 多層静的診断<br/>(境界・継承・ロックアウト・キャッシュ・コンテキスト)"]
```

### 3.1 `sites-available/<name>` と許可範囲内 `include` の読み取り

1. **対象サイトの一意照合**（既存 `connection.php` の `snapshot()` 基準を継承・読取専用化）：
   - `GET /api/sites` から `status === 'enabled'` かつ `is_dir` が偽のエントリのみ走査。
   - `name` に `.`, `..`, `/`, `\`, `\0`, 制御文字を含まないことを検証（`/^[A-Za-z0-9()._-]{1,128}$/D`）。
   - `server_name` が `site_domain()`（または同ファイル内で 301 正規化される `www.<domain>`）と一致するファイルが **厳密に 1 件** であることを要求（0 件・複数件は拒否）。
   - 登録済みの `site_name` / `site_path` と異なるファイルになった場合も拒否。
   - `GET /api/sites/<name>` で `namespace_id`, `remote_enabled`, `sync_node_ids`, `managed_by` が空であることを確認（集中管理・他ノード同期中の設定は境界保証不能のため警告または拒否）。
2. **`include` 解決の許可範囲と上限**：
   - 許可プレフィックス allowlist（相対表記を正規化後、以下に前方一致するもののみ）：
     - `snippets/`（サイト非固有の共通スニペット）
     - `conf.d/`（読み取り確認のみ。**`globalOnly` ディレクティブを含む可能性があるため、サイト境界照合では「グローバル参照」として別枠表示し、サイト設定本体へは盲目的にマージしない**）
     - `sites-available/` は **対象 `<name>` 自身のみ**（他サイト設定の読取を完全禁止）
   - 拒否対象（即座に `include_denied` として未展開フラグを立て、診断へ警告/停止を引き継ぐ）：
     - `..`、バックスラッシュ、URL 二重エンコード、ヌルバイト、シンボリックリンク脱出の疑いがあるパス
     - ワイルドカード（`*`, `?`, `[...]`）を含む `include`（例：`include /etc/nginx/sites-enabled/*;`）
     - 変数（`$`）を含む `include`
     - `ssl/`, `certs/`, `private/`, `passwd/`, `.htpasswd` 等の秘密格納ディレクトリ
   - 取得上限（DoS・メモリ枯渇対策）：
     - 1 ファイル最大サイズ：**262,144 バイト**（`security-analysis.js` の `MAX_SIZE` と一致）
     - 合計取得サイズ：**262,144 バイト**（主設定＋展開対象 `include` の合算）
     - 最大 `include` 深さ：**3 階層**（循環参照は正規化パス集合で検出し `include_cycle` として停止）
     - 最大 `include` ファイル数：**16 ファイル**
   - **重要**：未展開・拒否・上限超過となった `include` が 1 件でも存在する場合、その一覧（パスをディレクトリカテゴリ＋ハッシュ短縮 ID に正規化したもの）を診断入力へメタ情報として引き渡し、**診断結果で「完全展開不可（`block` または `include_unexpanded`）」を明示する**。

### 3.2 SHA-256 版ハッシュ算出

マスキング前の「正規化バンドル」（主設定＋解決済み `include`＋メタ情報）から PHP メモリ内で算出し、原文は関数終了時に破棄する。

```text
rev = sha256( canonical_json({
  schema: 1,
  site_name: <name>,
  main_sha256: sha256(<main_raw_bytes>),
  includes: [ { path_norm: <rel_path>, sha256: sha256(<raw_bytes>), status: 'ok'|'denied'|'cycle'|'limit'|'missing' }, ... ] // path_norm 昇順
  meta_sha256: sha256(canonical_json(<allowed_site_meta_fields>))
}) )
```

- **用途**：
  - 再取得時の変更検知（前回 `last_rev` と異なる場合に差分確認を促す）
  - Step 4 の Watchdog へ渡す楽観的ロック用ベースライン版（`expected_rev`）
- **保存方針**：WP オプションには `last_rev`（64 文字 hex）と `checked_at`・`include_summary`（件数・未展開数のみ）だけを保存する。設定原文は DB に保存しない。

### 3.3 PHP 側での秘密情報マスキング仕様

ブラウザ（隔離 iframe を含む）や画面表示へ渡す前に、**PHP 側（`includes/security-redact.php`）で決定論的かつ不可逆なマスキング**を実施する。Nginx の構文構造（ブロック `{}`、ディレクティブ名、セミコロン `;`、階層）は維持し、`WPCTLSecurityAnalysis` が解析できる形を保つ。

| 秘匿対象 | 検出パターン（ディレクティブ／値） | 置換後の表現（プレースホルダ） |
|---|---|---|
| TLS 証明書・秘密鍵パス | `ssl_certificate`, `ssl_certificate_key`, `ssl_trusted_certificate`, `ssl_client_certificate`, `ssl_password_file` の引数 | `"[REDACTED_CERT_PATH]"` / `"[REDACTED_KEY_PATH]"` |
| Basic 認証ファイル・領域名 | `auth_basic_user_file` の引数、`auth_basic` の任意の認証領域文字列（`off` は保持） | `"[REDACTED_AUTH_FILE]"` / `"[REDACTED_AUTH_REALM]"` |
| 認証ヘッダー・トークン・鍵 | `proxy_set_header Authorization ...`、`fastcgi_param` の `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASS*`, `HTTP_AUTHORIZATION`, `AUTH_*`、`Bearer ...`、`Basic ...`、32 文字以上の高エントロピー英数字列 | `"[REDACTED_SECRET]"`（ディレクティブ名と左辺変数名は維持） |
| 内部アドレス・上流ホスト | `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `allow`, `deny`, `set_real_ip_from` 内の RFC 1918（`10/8`, `172.16/12`, `192.168/16`）、loopback（`127/8`, `::1`）、link-local、IPv6 ULA（`fc00::/7`）、および未登録ドメイン | `[REDACTED_INTERNAL_ADDR_1]` のような**同一設定内で一貫した仮名トークン**（`allow`/`deny` の重複判定・順序検査を維持するため同一 IP は同一番号へ変換、ただし `0.0.0.0/0`, `::/0`, `all` はリスク判定必須のため保持） |
| ログ/パス上の秘密 | `access_log`, `error_log` の実ファイルパス（`off` は保持）、`root`, `alias` の絶対ホームパス、クエリ文字列を含む `rewrite`/`return` URL のトークン値（`?token=...`, `?key=...`, `?sig=...`） | `"[REDACTED_LOG_PATH]"` / `"[REDACTED_ROOT_PATH]"` / クエリ値 `[REDACTED]` |
| コメント行 | `#` 以降の全文（運用者メモ・担当者名・チケット URL・一時的な退避メモが含まれるため） | 行番号ズレを防ぐため **空のコメント `# [REDACTED_COMMENT]`** または改行維持で除去 |
| `server_name` | 対象ホスト（`site_domain()`）および正規化 `www.<domain>` 以外のホスト名 | `[REDACTED_OTHER_HOST_1]`（**別サイト混在検出のため「別ホストが存在する」事実は消さない**） |
| 未知ディレクティブの引数 | `WPCTLSecurityAnalysis` の `visible` 集合に含まれないディレクティブの全引数（`on`/`off`/数値フラグ以外） | `"[REDACTED_VALUE]"`（ディレクティブ名のみ保持し `unknown` 検査を有効にする） |

- **マスキングの安全保証**：
  - 仮名番号の対応表（元値 → `[REDACTED_*_N]`）は PHP リクエスト終了時に破棄し、DB・セッション・HTML・JS へ一切出力しない。
  - マスキング後に `bytes <= 262144` を再検証し、超過時は切り詰めではなく `redacted_limit` エラーとする（不完全な設定で誤って安全判定しないため）。
  - `server` ブロック数・`location` 条件文字列・行番号は原則維持する。ただし `location` 正規表現内に 32 文字以上の秘密トークン様の値が含まれる場合は `[REDACTED_TOKEN_IN_PATH]` に置換したうえで `redaction_warning` を立てる。
  - **重要**：実設定取得直後のブラウザ受け渡しは、隔離 iframe（`sandbox="allow-scripts"`, `connect-src 'none'`）の無通信保証を壊さないため、`srcdoc` 生成時に **PHP が 1 回だけ `<script type="application/json" nonce="...">` データブロックとして埋め込む**（iframe 内 JS から `fetch` / `XMLHttpRequest` で WP へ取りに行かない）。JSON は `</script` 等を `\u003c` エスケープし、`JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT` を必須とする。

### 3.4 `security-analysis.js` 連携と多層静的診断ルール

既存の [security-analysis.js](../assets/security-analysis.js) の `analyze(current, candidate, expectedHost)` をそのまま基盤とし、実設定診断モード（**単一スナップショット診断** および **実設定 vs 編集候補の比較**）の両方に対応する。

- **単一スナップショット診断の呼び出し方**：現行を `current`、同一または秘匿化済み実設定を `candidate` として渡す場合、既存ロジックは `!added && !removed` でも `boundary()` と `inspect()` を両方実行する。UI 側では「比較変更なし（現行単体のリスク診断）」モードとして表示し、`info` だけでなく `block` / `warn` をそのまま一覧化する。
- **重点検出カテゴリ（既存ルール＋Step 3 で拡張候補とするルール）**：

| カテゴリ | 検出内容 | 既存 `security-analysis.js` のコード | Step 3 での補強点 |
|---|---|---|---|
| **管理画面ロックアウト** | `/wp-admin/`, `/wp-login.php` への `deny all`, `internal`, 非 3xx `return`, `try_files ... =404`, 正規表現ブロックによる広範囲遮断 | `route_access`, `regex_access`, `route_fallback`, `route_short_circuit` | `satisfy all`＋IP 制限＋`auth_basic` の多重ロック警告、`/wp-login.php` の GET/POST 差分注意 |
| **フォーム・AJAX 遮断** | `admin-ajax.php`, `admin-post.php`, `/contact`, `/inquiry`, `/application`, `/form`, `/checkout` への制限・フォールバック誤り | `route_access`, `route_fallback`, `cache_private` | `client_max_body_size` 極小値、POST 非許可（`limit_except`）の検知を追加検討 |
| **REST / Cron 遮断** | `/wp-json/`, `rest_route`, `wp-cron.php` の遮断・キャッシュ誤適用・`return 2xx` による無処理成功 | `route_access`, `route_short_circuit`, `cache_private` | Webhook 経路（決済・外部通知）を `フォーム`/外部連携相当として保護対象ヒント表示 |
| **ヘッダー継承消失** | 子の `add_header` / `proxy_set_header` / `fastcgi_param` / `allow`・`deny` / `limit_req`・`limit_conn` 追加による親指定の暗黙上書き、`add_header_inherit off` | `inherit_add_header`, `inherit_proxy_set_header`, `inherit_fastcgi_param`, `inherit_acl`, `inherit_limit_*`, `header_off` | 親 `server` にある保護ヘッダー（HSTS/CSP/nosniff/XFO 等）が子 `location` で欠落するケースを実設定単体でも明示 |
| **キャッシュ衝突・情報漏えい** | 認証済み・動的経路での `proxy_cache` / `fastcgi_cache`、`*_cache_bypass` / `*_no_cache` 欠落、`*_ignore_headers Set-Cookie Cache-Control Vary` | `cache_private`, `cache_exclusions`, `cache_override` | `*_cache_key` 欠落・ホスト/スキーマ未含有リスクの警告を追加検討 |
| **コンテキスト誤り・境界違反** | `globalOnly`（`limit_req_zone` 等）の `server`/`location` 配置、`locationOnly` の誤配置、他サイト `server_name` 混入、`default_server`、`set_real_ip_from 0.0.0.0/0`、アップロード先での `fastcgi_pass` | `site_scope`, `site_host`, `listen_conflict`, `default_server`, `context`, `location_syntax`, `location_conflict`, `unsafe_execution`, `trusted_all` | Step 3 のマスキング済み `include` ステータス（未展開/拒否/循環/上限）を受け取り、`include_unknown` と区別して理由を表示 |

### 3.5 既存 `security-analysis.js` の解析制限（必読・隠さず表示する事項）

Step 3 の実装および UI 補足では、既存 [security-analysis.js](../assets/security-analysis.js) の以下の制限を前提として設計・明示する。

1. **サイズ・規模上限**：
   - `MAX_SIZE = 262144` 文字（`security-panel.html` の `textarea maxlength` は `65536` 文字のため、実設定診断用に `srcdoc` 埋込データと手動入力の上限差を整理する必要がある。手入力欄は 65,536 のまま維持し、実設定自動読込スナップショットのみ最大 262,144 文字を JS 解析側へ直接渡すか、UI 上で表示上限を明記する）。
   - `MAX_LINES = 8192`, `MAX_ROWS = 4096`, `MAX_DEPTH = 32`, `words.length < 512`, 合計トークン `32768`, `MAX_CHANGES = 200`, `MAX_FINDINGS = 100`。
2. **`include` を解析器自身は展開しない**：
   - `security-analysis.js` は単一文字列の構文木しか作らない。`include` 行が残ると無条件で `include_unknown`（`block`）を発生する。
   - Step 3 で PHP 側が許可範囲内 `include` を解決した場合でも、**`globalOnly` を含む `conf.d/` や未展開ファイルは勝手に埋め込まない**。展開済み内容の診断は別スナップショット（単一ファイル仮想連結は `location` 階層に依存するため慎重に扱い、原則「主設定」と「許可済み `include` 各ファイル」を個別検証＋合算レポートする）とする。
3. **正規表現・変数・条件式を評価しない**：
   - `location ~` / `~*` の優先順位、正規表現の実際のマッチ集合、`if` ブロックの実行時挙動、`$var` の展開結果、`map` / `geo` による条件分岐は判定不能（`regex_scope`, `upstream_change` 警告止まり）。
4. **closed vocabulary による差分表示制限**：
   - `visible` 集合外のディレクティブは差分上で `'その他の設定'` に丸められ、値（引数）は一切出力されない。Lua/njs/Perl 等（`*_by_lua`, `js_*`, `lua_*`, `auth_*`, `limit_*`, `ssl_*`, `real_ip_*`, `more_*`）は `unknown`（`block`）となる。
5. **継承判定の限界**：
   - `inherited` 配列（`add_header`, `proxy_set_header`, `fastcgi_param`, `acl`, `limit_req`, `limit_conn`）の親一致は「同じ位置に同じ引数」でのみ一致とみなす（`add_header_inherit merge` 考慮あり）。別ファイル（`include`）をまたぐ継承、Nginx 1.27+ のその他ディレクティブの細かな継承仕様、モジュールの既定値までは完全再現しない。
6. **実環境・実 Nginx との差異**：
   - インストール済み動的モジュール、Nginx バージョン差異、実際の DNS/TLS/証明書有効期限、PHP-FPM 側設定、WordPress プラグイン側ルール、Linux パーミッション、SELinux/AppArmor は対象外。

---

## 4. 実アクセスログ集計と DoS/DDoS・異常検知パイプライン

### 4.1 絶対原則（生ログ・個別 IP・PII 非保存・非転送）

1. **WP DB に生ログ・個別 IP・UA 原文・クエリ文字列・Cookie・Authorization・メールアドレス・ユーザー名を一切保存しない**。
2. **ブラウザ（管理画面および隔離 iframe）へ個別 IP やログ行原文を一切転送しない**。UI に届くのは「時間窓の匿名統計値」「閉じた経路カテゴリ別件数」「ステータス分類別件数」「データ品質フラグ」「助言文」のみ。
3. **ハッシュ化した IP すら WP DB やブラウザへ持ち込まない**。重複なし送信元数（`clients`）のカウントは、**集計境界内（ホスト側コレクタのメモリ、または PHP メモリ内の一時 `HyperLogLog`/連想集合）だけで完結し、件数整数だけを出力した直後に破棄する**。
4. **永続化は直近の匿名窓スナップショット（例：最大 24 窓分、各数 KB 程度）のみ** を `autoload=false` の専用オプション `wpctl_security_metrics` に保存可能（またはメモリ/短命 transient のみ。Step 3 既定は 1 時間 TTL の `transient`）。

### 4.2 2つの集計アダプタ設計

実運用構成の差を吸収しつつ最小原則を守るため、共通インターフェース `SecurityTrafficAdapter` の下に **2 アダプタ** を用意する。

```mermaid
flowchart LR
    subgraph A1["アダプタ①：ホスト側軽量ローカル集計コレクタ（推奨）"]
        L1["Nginx access_log<br/>(ホストローカル)"] --> C1["独立コレクタ<br/>(メモリ内集計 / PII 即破棄)"]
        C1 --> J1["匿名集計 JSON<br/>(制限パス・読取専用)"]
    end
    subgraph A2["アダプタ②：Nginx UI ログ読取 API メモリ内即時集計"]
        L2["Nginx UI 読取 API<br/>(GET / allowlist / 上限あり)"] --> P2["PHP メモリ内パーサ<br/>(1行ずつ集計・即破棄)"]
    end
    J1 --> V["共通スキーマ検証<br/>& 品質/整合性チェック"]
    P2 --> V
    V --> M["WPCTLSecurityModel.traffic<br/>+ 拡張異常判定ルール"]
    M --> U["セキュリティパネル / 隔離 iframe<br/>(limit_req_dry_run 試算提案)"]
```

#### アダプタ①：ホスト側軽量ローカル集計コレクタ（推奨）

- **配置と権限**：Nginx が稼働するホスト側で独立実行する軽量スクリプト／常駐処理（将来的に Step 4 の Watchdog ホストと共存可能な設計）。WordPress・PHP には生ログファイルの読取権限を与えない。
- **出力形式**：§4.3 の匿名集計 JSON を、`0600` または最小権限で、単一のローテートファイル（または認証付きローカル専用読取エンドポイント／Nginx UI 側の非公開静的 JSON 等）に周期書き出し（例：60 秒窓ごとに原子的置換 `tmp -> fsync -> rename`）。
- **利点**：
  - 高負荷・DoS 時にも WordPress / PHP へ生ログ転送の負荷をかけない。
  - IP 情報・生 URL・UA がサーバー外（WP 側）へ物理的に一切出ない。
  - 遅延・欠測・ログローテーションを `inotify`/inode 追跡で正確に検知し `quality` フラグを付与できる。
- **制約**：開発環境やマネージド環境でホスト側プロセスを置けない場合がある（その場合のみアダプタ②を選択）。

#### アダプタ②：Nginx UI ログ読取 API メモリ内即時集計（フォールバック）

- **適用条件**：開発専用（§2.2 全条件通過）かつアダプタ①が未配置の場合のみ。本番・高負荷時の常用は非推奨として UI に明記する。
- **取得制限**：
  - §2.4 の `security_read_api()`（`GET` 固定・allowlist・`redirection=0`・`timeout=8`）のみ使用。
  - 1 回の取得サイズ上限：**1 MiB**（`limit_response_size = 1048576`）、解析対象行数上限：**5,000 行**／回。
  - 上限に達し時間窓の先頭まで遡れなかった場合は、数値を無理に推定せず **`truncated: true` → 判定保留（`unknown`）** とする。
- **メモリ内即時集計と破棄**：
  - 1 行ずつ正規表現または構造化 JSON（Nginx `escape=json` ログ形式優先）でパース。
  - 個別 IP は時間窓ごとの一時キーにのみ入れて `count(distinct)` を算出し、クエリ文字列・UA・Referer は分類フラグ（例：検索巡回候補 UA フラグ等、ただし偽装可能前提）の加算だけに使って即 `unset()`。
  - **生行文字列を例外メッセージ・ログ・WP デバッグ出力・配列バッファへ保持しない**。
  - 処理完了時に `$ipSet = null; $line = null;` で即破棄。

> [!WARNING]
> **アダプタ共通のセキュリティ制約**：`User-Agent` や `Referer` による検索ボット・正規巡回判定は容易に偽装されるため、Step 3 では **単独の許可根拠に使わず**、「調査時の確認ヒント（誤遮断防止アラート）」としてのみ出力する。

### 4.3 `WPCTLSecurityModel.traffic` 互換＋経路別/ステータス別拡張スキーマ

既存の [security-model.js](../assets/security-model.js) の `traffic(input)` は **厳密なキー集合検査**（`Reflect.ownKeys(input).length === names.length`）を行っており、余分なフィールドがあると `unknown` を返す。したがって、互換性を 100% 保つため **既存入力キー（コア 7 項目）をそのまま分離維持し、拡張領域を別関数 `trafficExtended(input)`（または上位ラッパー）で扱う** 2 層スキーマとする。

#### 第1層：`WPCTLSecurityModel.traffic` 互換コア（必須・厳密 7 キー）

```json
{
  "windowSeconds": 60,
  "lagSeconds": 5,
  "baseline": 120,
  "requests": 650,
  "loginFailures": 110,
  "errors": 40,
  "clients": 190
}
```

#### 第2層：経路別・ステータス別・品質メタ拡張スキーマ（`wpctl_security_metrics_v1`）

```json
{
  "schema": "wpctl_security_metrics_v1",
  "adapter": "collector",
  "windowEnd": "2027-01-02T11:20:00Z",
  "core": {
    "windowSeconds": 60,
    "lagSeconds": 5,
    "baseline": 120,
    "requests": 650,
    "loginFailures": 110,
    "errors": 40,
    "clients": 190
  },
  "routes": {
    "public":        { "current": 380, "baseline": 90, "post": 4 },
    "wp_login":      { "current": 120, "baseline": 4,  "post": 116 },
    "wp_admin":      { "current": 18,  "baseline": 12, "post": 6 },
    "rest_api":      { "current": 42,  "baseline": 8,  "post": 15 },
    "forms_ajax":    { "current": 35,  "baseline": 3,  "post": 30 },
    "webhook":       { "current": 12,  "baseline": 2,  "post": 12 },
    "wp_cron":       { "current": 6,   "baseline": 1,  "post": 2 },
    "static_assets": { "current": 32,  "baseline": 0,  "post": 0 },
    "secret_probe":  { "current": 5,   "baseline": 0,  "post": 0 },
    "other":         { "current": 0,   "baseline": 0,  "post": 0 }
  },
  "status": {
    "s2xx": 430,
    "s3xx": 45,
    "s401_403": 115,
    "s404": 15,
    "s429": 5,
    "s4xx_other": 0,
    "s502_504": 35,
    "s5xx_other": 5
  },
  "signals": {
    "crawlerHintCount": 48,
    "topClientMaxRequests": 140,
    "sharedIpCandidate": true,
    "postRatioPermille": 285
  },
  "quality": {
    "truncated": false,
    "missingSamples": false,
    "clockSkewSeconds": 0,
    "logRotated": false,
    "parserDroppedLines": 0,
    "totalParsedLines": 650,
    "realIpTrusted": false
  }
}
```

- **閉じた語彙（Closed Vocabulary）の強制**：`routes` のキーは上記 10 カテゴリ固定とし、生 URL やクエリ、未知のパス文字列は一切入れない（例：`/wp-config.php`, `/.env`, `/.git` 等はすべて `secret_probe` へ集約）。
- **整合性検証（不整合時は即 `unknown`／判定保留）**：
  - 全フィールドが許可キーのみ、かつ非負整数（上限 `1e9`、`postRatioPermille` は `0..1000`）。アクセサ・余剰キーは拒否。
  - `sum(routes[*].current) === core.requests`
  - `sum(routes[*].baseline) === core.baseline`
  - `sum(status[*]) === core.requests`
  - `status.s502_504 + status.s5xx_other === core.errors`
  - `core.loginFailures <= routes.wp_login.current`（かつ `<= core.requests`）
  - 各経路で `post <= current`
  - `core.clients <= core.requests`（`core.requests > 0` なら `core.clients >= 1`）
  - `signals.topClientMaxRequests <= core.requests` かつ `signals.topClientMaxRequests * core.clients >= core.requests`

### 4.4 誤遮断防止ルールと保留判定（Fail-Closed）

#### A. 判定保留（`level: 'unknown'`）の強制条件

1. 整合性検証（§4.3）が 1 つでも失敗。
2. `core.lagSeconds > Math.min(core.windowSeconds, 120)`（既存 `WPCTLSecurityModel.traffic` 基準）。
3. `core.baseline < 20 || core.requests < 20`（低母数・欠測・停止の疑い）。
4. `quality.truncated === true`（取得上限到達により窓全体を網羅できていない）。
5. `quality.missingSamples === true` または `quality.parserDroppedLines > 0` かつ `parserDroppedLines * 20 >= totalParsedLines`（5% 以上のパース欠落）。
6. `Math.abs(quality.clockSkewSeconds) > 15`（窓境界の時刻ズレ）。
7. `quality.logRotated === true` かつ `core.requests < core.baseline / 2`（ローテート直後の見かけ低下）。

#### B. 誤遮断防止ルール（攻撃と断定せず調査・保護優先へ切り替える）

| 誤検知リスク要因 | 検出シグナル（匿名集計から推定） | 抑止・注意ルール（Step 3 出力） |
|---|---|---|
| **検索巡回（クローラー）** | `public` 増加・`s2xx`/`s404` 主体・`post` 極少・`crawlerHintCount` 比率が `>= 20%`（かつ `wp_login` 失敗は低水準） | 遮断候補から除外優先。`robots.txt` / 巡回頻度調整・正規 Bot 逆引き確認を案内。**UA 偽装可能なため許可設定は自動生成しない** |
| **共有 IP（企業/学校/携帯キャリア NAT）** | `clients` が少ない一方 `topClientMaxRequests` が突出、または `sharedIpCandidate === true` かつ `s2xx` が大半で `wp_login` 失敗率が低い | 「送信元 IP 単位の一括遮断は禁止」の警告を明示。経路・メソッド・セッション単位での緩和（`limit_req_dry_run` 試算）を優先 |
| **決済 / Webhook 再送** | `webhook` 経路の `post` が急増、または `s502_504` / `s429` に追随する再送スパイク | `webhook` 経路を一般フォーム制限と分離して警告。「応答遅延・5xx 解消が先。再送を 429/403 で止めると決済不整合を招く」と明示 |
| **正規告知スパイク（公開集中）** | `public` / `static_assets` が急増、`s2xx` 主体、`s401_403` / `loginFailures` / `s502_504` が低水準 | 優先度「要観察」どまりへ抑え、ページキャッシュ有効化・静的配信確認・CDN/上流帯域確認を先に案内 |
| **上流 502/504 障害（PHP/DB 詰まり）** | `status.s502_504` が `core.errors` の `>= 70%` かつ `core.errors * 20 >= core.requests`（5% 以上） | **「DoS ではなくオリジン障害・リソース枯渇の可能性大。エラーだけを根拠に拒否しないこと」** を最優先表示。PHP-FPM / DB / スロークエリ確認を指示 |
| **回線飽和（L3/L4 帯域限界）** | アプリ層集計が欠測・遅延増加・`lagSeconds` 急伸を伴うスパイク | 「Nginx 設定だけでは対処不能。上流事業者／ホスティング側の帯域制御を相談」と明示 |

- **既存互換レベルの統合ルール**：上記誤遮断防止ルールに該当する経路は、仮に `core` の件数増加が高くても「即時遮断候補」には分類せず、`level: 'watch'` または `level: 'high'`（優先調査）に付随する **保護ラベル（例：`guardrail: 'upstream_outage'` / `'webhook_retry'` / `'shared_ip'`）** として出力する。

### 4.5 `limit_req_dry_run on` 試算提案フォーマット

Step 3 では **実設定ファイルを生成・保存・反映せず**、管理者が隔離環境で検証するための **試算提案カード（コピー用の非適用スニペット＋検証手順）** のみ提示する。

```text
# 【試算提案のみ・自動適用されません】
# 対象経路カテゴリ: wp_login（/wp-login.php の POST に限定）
# 算出根拠（匿名集計）: 窓 60s / baseline 4 -> current 120 (POST 116) / loginFailures 110
# 保護対象: 管理者ログイン、共有 IP 環境、他サイトの共有 zone を汚染しないこと
# 注意: limit_req_zone は http {} コンテキストに配置すること（server/location 不可）

# --- http {} コンテキスト候補（手動確認用・未検証） ---
# limit_req_zone $binary_remote_addr zone=wpctl_login_dryrun:10m rate=10r/m;

# --- server { location = /wp-login.php { ... } } 候補（観測専用） ---
# limit_req zone=wpctl_login_dryrun burst=10 nodelay;
# limit_req_dry_run on;
# limit_req_status 429;
```

- **試算提案の構造化 JSON（UI 描画・将来 Step 4 連携用）**：
  - `proposalId`: 一時ハッシュ（永続化なし）
  - `routeCategory`: `'wp_login' | 'forms_ajax' | 'rest_api' | 'public'`（**`webhook` と `wp_admin`（GET）は既定で提案対象外**）
  - `dryRunRequired`: `true`（Step 3 では常に `true`）
  - `zoneContext`: `'http'`（`security-analysis.js` の `globalOnly` と整合させ、配置誤りを防ぐ）
  - `suggestedRatePerMin`: 算出値（`baseline` 基準 × 安全係数、最小下限あり）
  - `suggestedBurst`: 算出値（共有 IP 候補時は余裕幅を加算）
  - `verificationSteps`: 必須確認項目配列（① `nginx -t` 隔離試験、② `limit_req_dry_run on` で最低 24 時間相当の観測、③ 正常ログイン/フォーム送信/REST/Webhook/検索巡回の誤超過確認、④ Step 4 Watchdog 導入前まで本番遮断禁止）
  - `blockedReasons`: 提案を見送るべき理由（例：`upstream_outage`, `quality_unknown`, `missing_real_ip_trust`）

---

## 5. 4カテゴリ統合 UI への最小組み込み仕様

既存の管理画面は [workspace.php](../includes/workspace.php) と [admin.php](../includes/admin.php) により、以下の **4 カテゴリ** に統合されている。

1. キャッシュ運用（`#wc-local-home`）
2. **セキュリティ**（`#wc-local-security`）
3. 更新ルール（`#wc-local-rules`）
4. **接続・システム**（`#wc-local-system`）

Step 3 では **トップレベルメニューやカテゴリタブを一切増やさず**、既存の `.wc-stats` ステータスバー、`.wc-card`、`.wc-fold`（`<details>` 折りたたみ）、`.wc-sec-frame`（隔離 iframe）の内側だけに最小限で組み込む。

### 5.1 「4. 接続・システム」（`#wc-local-system`）の視覚的分離

既存 [connection.php](../includes/connection.php) の末尾にある注記：
`※ セキュリティ用の読み取り限定接続は通常のキャッシュ接続情報とは分離して管理します（本番誤用防止）。`
を具体化し、**「キャッシュ用接続」と「セキュリティ読取接続」を別カード・別折りたたみ・別バッジ色で視覚的に明確に分離**する。

- **既存 `connection_panel()`（キャッシュ運用接続）**：既存のまま維持（`wpctl_direct`）。
- **新規 `security_connection_panel()`（`wpctl_security_read`）**：`connection_panel()` の直後に **独立した `<details class="wc-fold">`（既定は閉じ）** として配置する。
  - **開発オプトイン未有効時（本番含む通常時）**：折りたたみサマリーに `セキュリティ読取接続（開発専用・無効）` と表示。展開しても URL・トークン入力フォームは**一切レンダリングせず**、無効化理由コード（例：`WPCTL_SECURITY_READ_DEV 未設定` / `環境種別が production` / `許可ホスト不一致`）と `WPCTL_SECURITY_DRY_RUN` の案内のみ表示する。
  - **開発オプトイン有効時**：サマリーを `セキュリティ読取接続（開発専用・読取限定／GET のみ）` とし、内側カードで以下を表示：
    - 対象ホスト照合状態・環境種別（`local`/`development`）のバッジ（既存 `.wc-state.is-muted` 系とは区別し、キャッシュ接続と混同しないラベル「読取限定」を明記）
    - Nginx UI URL / 読取専用トークン入力フォーム（`admin-post.php` の別 `op=security_connect`、別 nonce `wpctl_local_security_connect`）
    - 接続状態（設定先 `name` のみ、最終確認時刻、直近 `rev` 短縮表示 12 文字、未展開 `include` 件数）
    - アクセスログ集計アダプタ選択（`未設定` / `ホスト側コレクタ（推奨）` / `Nginx UI 読取 API（開発限定）`）
    - 接続再確認ボタン・解除ボタン（確認チェックボックス必須）
  - **CSS 方針**：既存 [admin.css](../assets/admin.css) のトーン（`#176b64` アクセント、角丸 6〜8px、`.wc-fold`）を踏襲し、セキュリティ読取カードには薄い中立境界と「書込不可・GET 固定」の小ラベルを添えてキャッシュ接続との誤認を防ぐ。

### 5.2 「2. セキュリティ」（`#wc-local-security`）への最小組み込み

既存 [security-admin.php](../includes/security-admin.php) の `.wc-stats.wc-sec-status`（3 指標ステータスバー）と POST 起動ボタンをそのまま維持し、**タブ数を増やさず**以下のようにステータス値とカード内容だけを拡張する。

| 既存 `.wc-sec-status` 指標 | ドライラン時（既存） | Step 3 読取接続有効時 |
|---|---|---|
| **管理 API** | `ドライラン（書込無効）` | `読取限定・接続済（GET のみ／書込無効）` または `未接続（開発ガード通過）` |
| **アクセスログ分析** | `手動集計（読取 API 未接続）` | `匿名集計（コレクタ）` / `匿名集計（読取 API）` / `判定保留（遅延・欠測）` |
| **独立 Watchdog** | `未接続` | `未接続（Step 4 実装まで封印）`（変更なし） |

- **ヘッダーバッジ（[workspace.php](../includes/workspace.php)）**：
  - 既存の `セキュリティ: 診断ドライラン` を、読取接続有効時のみ `セキュリティ: 読取診断（書込不可）` に切替（`is-muted` 維持。`is-ok` は実保護機能稼働まで使わない）。
- **起動前カード（`GET` 表示）**：
  - 既存の「セキュリティ診断パネルを開く」ボタン（`POST` + `wpctl_security_nonce`）の直下に、**開発オプトイン＆読取接続済のときのみ** 小さなチェックボックス `秘匿化済みの実設定スナップショットと匿名集計を読み込んで開く`（既定 OFF、あるいは明示的副ボタン `実設定を読み込んで診断を開く`）を 1 つだけ追加する。
  - これにより、通常のドライラン利用（合成例のみ）と実設定読取をワンアクションで明確に区別できる。
- **隔離 iframe 内（[security-panel.html](../includes/security-panel.html)）**：
  - 既存 3 タブ（「変更の診断」「復旧シミュレーション」「通信の集計」）を増やさない。
  - 「変更の診断」にデータ注入がある場合のみ、`#sample` 選択肢に `取得済み実設定（秘匿化済み）` を追加し、結果欄上部に `rev` 短縮ハッシュと `include` 展開サマリー（展開件数／未展開・拒否件数）を 1 行表示する。
  - 「通信の集計」に匿名集計 JSON の注入がある場合のみ、入力フォームの上に **経路別・ステータス別サマリー表と誤遮断防止ラベル・`limit_req_dry_run on` 試算提案 `<details>`** を表示する（手動入力による既存 `WPCTLSecurityModel.traffic` 検証経路も維持）。
  - **無通信 CSP の完全維持**：`connect-src 'none'`, `form-action 'none'`, `sandbox="allow-scripts"` を一切緩めない。

### 5.3 権限と CSRF / 遷移

- 既存 `security_authorize_open()` に準拠し、`manage_options` かつ非マルチサイトを必須とする。
- 新規操作 `op=security_connect`, `op=security_refresh`, `op=security_disconnect` は `admin-post.php` 経由とし、**`op=connect`（キャッシュ運用）と nonce・ハンドラ・エラー処理を完全分離**する。
- 操作後のリダイレクト先は `wpctl_security_connect` 系は `#wc-local-system`、診断起動系は `#wc-local-security` とする（既存 4 カテゴリ導線を維持）。

---

## 6. 検証計画と Step 4（独立 Watchdog）への受け渡しインターフェース

### 6.1 検証計画

既存テスト体系（[security-preview.md](security-preview.md) 記載の Node / PHP / WordPress CI）と並列に以下を追加・検証する。

#### 1. Node.js 単体テスト（`node --test tests/security-*.cjs`）
- 既存 `security-analysis.cjs` / `security-model.cjs` の全ケースが非回帰で通過すること。
- 新規追加テスト項目：
  - 拡張スキーマ（`wpctl_security_metrics_v1`）の厳密バリデーション：余剰キー、アクセサ、型不正、合計不一致（`routes` / `status` / `errors` / `loginFailures` / `topClientMaxRequests`）、負値、過大値で必ず `unknown`（判定保留）になること。
  - 品質フラグ欠陥（`truncated`, `missingSamples`, `clockSkewSeconds`, `logRotated`＋急減, 5% 超 `parserDroppedLines`）で判定保留になること。
  - 誤遮断防止ルール：検索巡回、共有 IP、Webhook 再送、正規告知スパイク、上流 502/504 障害（`errors` の 70% 以上）の各合成ケースで適切な抑止ラベルが出て、`webhook` / `wp_admin` が既定の `limit_req_dry_run` 提案対象に含まれないこと。
  - `limit_req_dry_run` 提案 JSON で常に `dryRunRequired === true`、`zoneContext === 'http'` であること。
  - 秘匿化済み実設定（`[REDACTED_*]` プレースホルダ入り）を `WPCTLSecurityAnalysis.analyze()` に通した際に構文エラーにならず、別ホスト検出・`acl` 順序/重複検査・継承検査が正常に動作すること。

#### 2. PHP CLI 単体テスト（`php tests/security-mode.php` ＋新規 `tests/security-step3.php`）
- **環境ガード（Fail-Closed）**：
  - `WPCTL_SECURITY_READ_DEV` 未定義 / `false` / `'true'` / `1`、`WPCTL_SECURITY_DRY_RUN === true`、`env=production` / `staging`、`WPCTL_SECURITY_ALLOWED_HOST` 不一致、マルチサイトの各組み合わせで確実に拒否されること。
- **暗号化・分離**：
  - `wpctl_security_read` の `SR1:` 暗号文が `wpctl_direct` の鍵では復号できないこと、また逆も不可であること。
  - サイト URL・環境種別・`salt` 変更で復号失敗し平文フォールバックしないこと。
  - 同一トークン登録の拒否（`hash_equals` 比較）。
- **HTTP クライアント強制**：
  - モックトランスポート（`pre_http_request`）を用い、`GET` 固定、`redirection=0`、`cookies=[]`、allowlist 外ルート（例：`sites/foo/delete`, `config?path=../../etc/passwd`, `POST` 試行）が送信前に例外となること。
  - サイズ上限（1 MiB）、タイムアウト（8 秒）、レート制限超過時の拒否。
- **マスキング・`include` 制御**：
  - 証明書鍵パス、Basic 認証ファイル、Bearer/API キー、RFC1918/loopback IP、コメント、`server_name` 混在、未知ディレクティブ値が不可逆に置換され、元秘密文字列が出力 JSON に 1 文字も含まれないこと。
  - `include` の `..`、ワイルドカード、変数、秘密ディレクトリ、循環参照、深さ 4 以上、合計 256 KiB 超過が適切に拒否・記録されること。
- **メモリ内ログ集計（アダプタ②）**：
  - 個別 IP・UA 原文・クエリ文字列・Authorization が戻り値にも例外にも含まれないこと。
  - 5,000 行超過で `truncated: true` になること。

#### 3. WordPress CI 統合テスト（隔離サイト、`wp eval-file`）
- `WPCTL_SECURITY_DRY_RUN === true` 環境で Step 3 の接続モジュールがロードされず、既存 `tests/security-wordpress.php` が全通過すること。
- 通常モード（`WPCTL_SECURITY_READ_DEV === true` + `local` + ホスト一致）で、非管理者および無効 nonce が `403` となること。
- `wpctl_direct` オプション、既存 `wpctl_jobs` テーブル、Cron イベント、キャッシュ設定が Step 3 の全操作前後で **バイト単位で不変** であること。
- 隔離 iframe の `CSP` ヘッダー（`connect-src 'none'`, `form-action 'none'`）および `sandbox="allow-scripts"` が維持され、ブラウザ実操作でフレームからの外部通信が **0 件** であること。

#### 4. 隔離 Nginx モック検証（ローカル／CI コンテナ）
- モック Nginx UI API（読取専用エンドポイントのみ応答、書込ルートは呼ばれると即テスト失敗させるスパイ実装）と使い捨て Nginx 設定ファイル群（正常、管理ロックアウト、ヘッダー継承消失、別サイト混在、`include` 循環/脱出、秘密文字列埋め込み、256 KiB 超過）でエンドツーエンド検証。
- `escape=json` の合成アクセスログ（検索巡回、共有 IP、Webhook 再送、502/504 障害、ログイン総当たり、ローテート直後欠測）を両アダプタ（コレクタ／読取 API）へ通し、同一の拡張スキーマと判定結果・`limit_req_dry_run` 提案が出ることを照合。
- テスト前後でモック Nginx の設定ハッシュと書込呼出回数 `0` を確認。

### 6.2 Step 4（独立 Watchdog：Refun `assist-guard` 知見の汎用化）への受け渡しインターフェース

Refun 本番保護（[README.md](../../refun-assist-011/ops/assist-guard/README.md) / [guard.py](../../refun-assist-011/ops/assist-guard/guard.py)）で確立した以下の **不変設計知見** を、Step 4 ではサイト非固有の汎用 Watchdog として継承する。

| Refun `assist-guard` の知見（`guard.py`） | Step 4 汎用 Watchdog での抽象化方針 |
|---|---|
| root 所有の独立状態ディレクトリ（`STATE = /opt/refun-assist`, `0700`） | WordPress / PHP 停止時にも生き残る独立ホストプロセス・最小権限ユーザー分離（`restrict` + 強制コマンド + ローカル Unix ソケット、追加 TCP ポートなし） |
| 排他ロック（`fcntl.flock(..., LOCK_EX \| LOCK_NB)`） | 書き込み処理とリカバリータイマーの競合防止（検証・反映中のロックは絶対に奪わない） |
| テンプレート／許可差分の厳密制限（`allowed()`） | 任意設定編集の禁止。サイト固有ハードコード（`SITE`, `PATHS`, `PRIVATE` 等）を署名済み・root 所有のマニフェスト JSON へ外出し |
| ステージ版 `preflight()`（稼働 `sites-enabled/*` 一覧を維持して対象だけ差し替え `nginx -t -c`） | サイト単体の構文検査ではなく、全有効サイトとの衝突を含めた隔離 `nginx -t` 検証 |
| 原子置換＋ディレクトリ同期（`atomic()` + `sync_directory()`） | `tempfile` → `flush` → `fchmod` → `fsync` → `os.replace` → 親ディレクトリ `fsync` によるクラッシュ耐性 |
| `PENDING` 永続化＋`finally` / `ExecStopPost` / 30 秒タイマー復帰 | 仮適用前に `backup-<expected>` と `pending` を永続化し、到達不能・期限超過時に自動復帰 |
| **第三者編集との競合停止**（稼働ハッシュが `old` / `new` のどちらとも異なれば上書きせず停止） | Step 3 の `rev` と一致しない並行変更を検出した場合、機械的上書きやコンテナ再起動を行わず人間へ委ねる |
| `reload_checked()`（master PID 維持＋新 worker 子プロセス生成確認） | `nginx -s reload` 後の無停止切替と実プロセス更新の照合 |
| 並列実応答 `healthy()`（`PATHS` のステータス・サイズ・リダイレクト先検証） | マニフェスト定義の公開/管理/ログイン/フォーム/REST/静的アセット経路へのプローブ |

#### Step 3 → Step 4 の受け渡し契約（JSON インターフェース仕様）

Step 3 は **生成・閲覧・検証のみ** を行い、将来の Step 4 Watchdog へ渡す入力バンドルの形を以下に固定する（Step 3 時点では送信先エンドポイントは未接続・送信機能なし）。

```json
{
  "schema": "wpctl_watchdog_handoff_v1",
  "site_id": "example.test",
  "expected_rev": "<64文字 lowercase hex: Step 3 §3.2 の rev>",
  "main_file": "sites-available/example.test",
  "includes": [
    { "path_norm": "snippets/security-headers.conf", "sha256": "<64文字 hex>", "status": "ok" }
  ],
  "static_diagnosis": {
    "analyzer_version": "step3-v1",
    "block_count": 0,
    "warn_count": 1,
    "has_unexpanded_include": false,
    "all_checks_passed": true
  },
  "traffic_baseline": {
    "schema": "wpctl_security_metrics_v1",
    "level": "normal",
    "lag_seconds": 5,
    "guardrails": []
  },
  "proposal": {
    "kind": "limit_req_dry_run",
    "route_category": "wp_login",
    "dry_run_required": true,
    "ttl_seconds": 120
  },
  "probes_required": [
    "home",
    "wp_admin_redirect",
    "wp_login",
    "forms_ajax",
    "rest_api",
    "static_css"
  ],
  "authorization": {
    "mode": "dry_run_only",
    "can_apply": false
  }
}
```

- **Step 4 側の受理条件（設計契約）**：
  1. `expected_rev` が Watchdog 自身がホスト上で再計算した現行版 SHA-256 と厳密一致すること（不一致は競合拒否）。
  2. `static_diagnosis.block_count === 0` かつ `has_unexpanded_include === false` であること。
  3. Step 3 が生成する `authorization.mode` は常に `'dry_run_only'`、`can_apply` は常に `false`。Step 4 側で独立した承認署名・`WPCTL_SITE_WRITER` 経由の検証・LKG 退避・`preflight`・`healthy` がすべて実装・合格して初めて適用経路を開放する。

---

## 7. 実装前確認事項・既知の前提

1. **Nginx UI のログ読取 API ルートと応答形式**：実装対象バージョンの Nginx UI で利用可能な読取専用ログ API の正確なエンドポイント名・クエリパラメータ・最大応答サイズを確認し、§2.4 の allowlist 定数を 1 本に確定させる。
2. **開発環境での HTTP loopback 例外の要否**：Nginx UI がローカル `http://127.0.0.1` のみで稼働する開発環境を許容するか、自己署名含む HTTPS 固定とするかを実装前に決定する（既定は HTTPS 固定）。
3. **手入力上限と自動読込上限の整合**：`security-panel.html` の `textarea maxlength="65536"` は維持しつつ、実設定スナップショット読込経路では `WPCTLSecurityAnalysis` の `MAX_SIZE = 262144` を活かす。65,536 文字超の実設定をユーザーが編集・再比較する場合の UI 制約（閲覧・診断のみ／手入力編集時は縮小抜粋が必要）を画面文言に明記する。
4. **既存 `wpctl_security_rate` とオブジェクトキャッシュ環境**：Persistent Object Cache が有効な環境でもレート制御が失われないよう、最小間隔判定は `set_transient` 失敗時も安全側（短時間ロックまたは明示エラー）へ倒す設計を実装時に確認する。
