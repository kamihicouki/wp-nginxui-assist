# WP Nginx UI Assist MCP

Node.js 20 以上でこのディレクトリから `npm ci --ignore-scripts` を実行し、MCP クライアントの標準入出力サーバーに `node /absolute/path/to/mcp/server.mjs` を登録します。WordPress にはプラグイン ZIP をインストールしてください。アダプターの公開 HTTP ポートはありません。

クライアントの秘密情報管理から次の値をプロセスに渡します。プラグインの Nginx UI 接続情報とは別に管理します。

|項目|内容|
|---|---|
|ASSIST_SITE|WordPress の HTTPS ホーム URL。例 https://example.org |
|ASSIST_USER|操作専用の WordPress ユーザー名|
|ASSIST_APP_PASSWORD|このクライアント専用の WordPress アプリケーションパスワード|

管理画面の権限設定で、専用ロールに必要な操作だけを許可します。外側の Basic 認証が Authorization を占有するサイトではそのまま利用できません。サイトの認証を解除せず、別の認証済み経路を管理者と確認してください。

- cache_status、cache_jobs、cache_job は監視権限が必要です。
- cache_inspect、cache_rules、cache_update_rules はルール権限を使います。変更時には直前に取得した revision と config を渡します。
- cache_refresh、cache_verify、cache_retry は個別更新権限を使います。投稿には編集権限も必要です。cache_refresh は post_id または path の片方と新しい UUID の request_id を渡します。通信切断後の再送では同じ UUID を使います。受け付けた job を cache_job で確認します。cache_verify は実際に GET します。
- nginx_diagnose は接続状態の閲覧、nginx_preview は設定の検証権限を使います。保存時間の変更案を返します。サーバーへの反映・復元・任意の設定転送は提供しません。

通常の npm test はツール一覧、状態、ルール、履歴を確認します。テスト用の書き込みは隔離された localhost だけで実施します。

## 巡回とデプロイ連携

管理権限 manage_options と wpctl_local_purge が必要です。巡回を開始する前に対象環境を確認してください。

- crawl_start に毎回新しい UUID v4 の request_id を指定します。scope は all / popular / sitemap / paths、mode は missing（既定）または force。paths では同一サイトの絶対パスを最大500件指定します。
- crawl_status が返す run を指定し、crawl_control で pause / resume / cancel を実行します。操作ごとに別の request_id を使います。
- CI からは WordPress アプリケーションパスワードで認証し、HTTPS の /wp-json/wp-nginxui-assist/v1/crawl に JSON を POST できます。Idempotency-Key に UUID v4 を渡し、通信失敗時は同じ値で再送します。直近100件の再送は新しい巡回を起動しません。GET で状態を確認できます。
- 全削除後の送信例は {"command":"start","scope":"all","mode":"missing"} です。Nginx UI の削除を自動監視しないため、デプロイ完了後に呼び出してください。
- アクセス集計は同じ名前空間の /traffic に {"views":{"/news/":400},"adaptive":false} を PUT して置換できます。manage_options と wpctl_local_config が必要です。
