# Site agent / サイト別連携サービス

Experimental Python 3.10+ service. Use a dedicated, unprivileged account per site. Keep the agent and its config outside the web root. Do not run as root.

For WordPress admin connections set domain to the exact WordPress hostname and ui to the external Nginx UI HTTPS URL. The site ID selects wpctl/<site>/<site>.conf. Mount only this site directory as managed_directory. Keep server_admin false and allow only status, preview, apply and optional purge. The UI token stays on the agent. Existing agents without domain keep their legacy path for external mappings.

1. Copy example.json outside the repository, restrict permissions to 0600, and supply a scoped Nginx UI token. The API URL includes /api. Use loopback or HTTPS. Create a private writable journal directory. Each operation in keys needs a unique random secret, generated separately with openssl rand -hex 32. Omit disallowed operations.
2. In an isolated Nginx configuration, create wpctl/example/example.conf under the config root, starting with the exact line `# wp-nginxui-ctl v1`. Include it once inside an existing cache-enabled location. Keep the cache zone and cache key in the host configuration. Do not duplicate cache directives or replace existing exclusions. The file must contain only this plugin's managed rules. Check upstream TTL headers and any custom cookies before using the template.
3. Set probe to a trusted executable that returns zero only when the site is healthy, including anonymous cache hits and authenticated bypass. Set purge to a trusted executable accepting two arguments (purge and a path) or one (purge_all). Limit it to the configured site, include all key variants and return nonzero on failure. Never map a path purge to a full flush. The agent does not ship a universal file deletion command.
4. Start with WPCTL_CONFIG=/absolute/config.json python3 control.py under a process supervisor with restart on failure. Proxy only the configured POST routes over HTTPS with an IP allowlist. Do not log Authorization. A pending journal triggers recovery on restart. External edits or failed recovery require operator review. Inspect the journal and deployed file before intervening. No concurrent editing during apply.
5. Verify status, preview and apply in staging. The agent calls GET /api/config?path=... and POST /api/config. Nginx UI must validate and reload on save. Check version compatibility before use. Each successful HTTP probe is only as strong as the operator-supplied checks. A runtime rollback cannot undo certificate revocation.

日本語版の要点。サイトごとに専用ユーザーで実行し、設定は公開ディレクトリの外に置きます。操作別の鍵と Nginx UI トークンを分離します。専用の設定断片をキャッシュ対象の location 内で読み込みます。既存の除外条件は維持してください。環境に応じて正常性の検査用コマンドと削除用コマンドを用意し、成功時のみ終了コード 0 を返します。再起動時に未完了の変更を復旧するため、プロセス監視が必要です。保存時の検証・再読み込みに対応する Nginx UI を使用してください。

## Optional mounted configuration

For installations where service tokens cannot save files through the config API, set `managed_directory` to an absolute directory containing the existing `<site>.conf` file. Mount only a dedicated directory writable by this site's agent. The Nginx UI config API must read the same file under `wpctl/<site>.conf`. Use a shared file owner and verify Nginx can read replacements. This mode performs atomic replacement, API readback, then POST nginx/test and nginx/reload, requiring level -1 for both. Verify those response conventions on your version before enabling it. The agent repeats both steps on rollback. A reload affects the entire Nginx instance.

Set `"mandatory_exclude": ["/contact", "/application"]` to preserve required path prefixes in previews and applies. Mirror them in WordPress to suppress warming. Upgrade the agent and plugin together for proposal digest checks. Existing integrations without the digest still use revision checks.

設定保存 API を使用できない環境では、専用ディレクトリを managed_directory で明示した場合だけファイルを直接置換します。検証と再読み込みには Nginx UI を使います。設定の共有範囲、ファイル所有者、読み取り権限を開発環境で確認してください。再読み込みはサーバー全体に影響します。

## Server operations

Use a separate administrator agent and connection for server-wide data. Set server_admin to true only there. Configure unique operation keys for each enabled action in both components. The API write token stays on the agent. The WordPress role editor does not create keys.

- sites, certificates, logs, nodes and upstreams provide filtered inventory. A page returns at most 25 records. Request a certificate or node by numeric item, or a managed upstream by name.
- log_report accepts kind access or error and a page number. Page zero requests the latest 128 KiB. Only counts leave the agent. Combined access logs are grouped by method and status. Partial lines may be counted as other.
- renewal requires a string ID allowlist such as "renewal_ids": ["123"]. Check eligibility and the selected certificate ID before changing automatic renewal. This operation updates metadata directly. It does not invoke the Nginx configuration rollback procedure.
- upstream_preview validates a name, method and up to 32 host:port entries using the Nginx UI preview API. Use the linked interactive UI for saving upstreams, pairing nodes and certificate issuance. This avoids user-session requirements on Nginx UI 3.0.6.
- When the mounted adapter receives HTTP 429 on reload it waits for Retry-After, verifies the managed file again and repeats validation. It makes at most three attempts. On persistent failure retain the journal for recovery.
