<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 通常版管理画面の「セキュリティ」カテゴリを担当する。
// 診断モード定数（WPCTL_SECURITY_PREVIEW_LOADED）は定義せず、ドライラン単独版とは分離する。
function security_allowed() {
    return !is_multisite() && current_user_can('manage_options');
}

function security_authorize_open() {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        return;
    }
    if (!security_allowed()) {
        wp_die('権限がありません。', '', ['response' => 403]);
    }
    $nonce = $_POST['wpctl_security_nonce'] ?? null;
    if (!is_string($nonce) || !wp_verify_nonce(wp_unslash($nonce), 'wpctl_security_open')) {
        wp_die('画面を開き直してください。', '', ['response' => 403]);
    }
}

function security_sandbox_html(?array $seed = null) {
    $root = dirname(__DIR__);
    // サイト設定・トークン・DB 情報はこの隔離ドキュメントに一切渡さない。
    $files = [
        'panel' => file_get_contents(__DIR__.'/security-panel.html'),
        'style' => file_get_contents($root.'/assets/security-preview.css'),
        'analysis' => file_get_contents($root.'/assets/security-analysis.js'),
        'model' => file_get_contents($root.'/assets/security-model.js'),
        'view' => file_get_contents($root.'/assets/security-preview.js'),
    ];
    if (in_array(false, $files, true)) {
        wp_die('診断用ファイルが不足しています。', '', ['response' => 500]);
    }
    $key = base64_encode(random_bytes(18));
    $policy = "default-src 'none'; script-src 'nonce-$key'; style-src 'nonce-$key'; ".
        "base-uri 'none'; connect-src 'none'; form-action 'none'; object-src 'none'";
    $html = '<!doctype html><html lang="ja"><head><meta charset="utf-8">'.
        '<meta http-equiv="Content-Security-Policy" content="'.$policy.'">'.
        '<meta name="viewport" content="width=device-width, initial-scale=1">'.
        '<title>セキュリティ診断</title><style nonce="'.$key.'">'.$files['style'].'</style>'.
        '</head><body>'.$files['panel'];
    foreach (['analysis', 'model'] as $script) {
        $html .= '<script nonce="'.$key.'">'.$files[$script].'</script>';
    }
    // 開発専用の明示オプトイン時のみ、秘匿化済みシード JSON を view スクリプトの前に埋め込む。
    if ($seed !== null) {
        $json = wp_json_encode($seed, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE);
        if (!is_string($json)) {
            $json = '{}';
        }
        $html .= '<script id="wpctl-security-seed" type="application/json" nonce="'.$key.'">'.$json.'</script>';
    }
    $html .= '<script nonce="'.$key.'">'.$files['view'].'</script>';
    $html .= '</body></html>';
    return '<iframe title="セキュリティ診断" sandbox="allow-scripts" referrerpolicy="no-referrer" '.
        'class="wc-sec-frame" srcdoc="'.
        htmlspecialchars($html, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'"></iframe>';
}

function security_panel($id) {
    if ($id !== 'local' || !security_allowed()) return;
    $status = function_exists(__NAMESPACE__.'\\security_read_status')
        ? security_read_status()
        : ['enabled' => false, 'connected' => false, 'log_adapter' => 'none', 'log_status' => 'none', 'log_status_label' => ''];
    $api_label = 'ドライラン（書込無効）';
    $log_label = '手動集計（読取 API 未接続）';
    $watchdog_label = '未接続';
    if (!empty($status['enabled'])) {
        $api_label = !empty($status['connected'])
            ? '読取限定・接続済（GET のみ／書込無効）'
            : '未接続（開発ガード通過）';
        if (!empty($status['connected'])) {
            $adapter = (string)($status['log_adapter'] ?? 'none');
            $log_status = (string)($status['log_status'] ?? 'none');
            if (function_exists(__NAMESPACE__.'\\security_log_status_label')) {
                $log_label = security_log_status_label($log_status, $adapter);
            } elseif (in_array($log_status, ['unknown', 'stale', 'pending', 'error'], true)) {
                $log_label = '判定保留（遅延・欠測）';
            } elseif ($adapter === 'collector') {
                $log_label = '匿名集計（コレクタ）';
            } elseif ($adapter === 'nginxui_api') {
                $log_label = '匿名集計（読取 API）';
            }
        }
        $watchdog_label = '未接続（Step 4 実装まで封印）';
    }
    panel($id, 'security');
    echo '<div class="wc-stats wc-sec-status">';
    metric('管理 API', $api_label);
    metric('アクセスログ分析', $log_label);
    metric('独立 Watchdog', $watchdog_label);
    echo '</div>';
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        security_authorize_open();
        // 明示チェックボックス付きで読取接続済のときだけライブシードを読み込む。
        $live_seed = (!empty($status['connected']) && !empty($_POST['wpctl_security_live']))
            ? security_build_live_seed()
            : null;
        $bar_text = $live_seed !== null
            ? '開発専用の読取診断パネルを開いています（GET 読取・秘匿化済み／外部通信・書込・実環境反映は行いません）。'
            : 'ドライラン診断パネルを開いています（外部通信・保存・実環境反映は行いません）。';
        echo '<div class="wc-sec-bar"><span>'.esc_html($bar_text).'</span>'.
            '<a class="button button-secondary" href="'.esc_url(admin_url('admin.php?page=wpctl#wc-local-security')).'">パネルを閉じる</a></div>';
        echo security_sandbox_html($live_seed);
        echo '</div>';
        return;
    }
    echo '<div class="wc-card"><h3>セキュリティ診断（ドライラン）</h3>';
    echo '<p>秘密・個人情報を取り除いた単一サイトの設定抜粋や合成集計を使い、ブラウザー内の隔離フレームでリスクを確認します。</p>';
    echo '<ul class="wc-sec-list">'.
        '<li><strong>クイック（フローティングドック）：</strong>初心者向けにコードを隠し、ON/OFF カードと右下のホバー・クリック展開プレビューで影響を確認します。</li>'.
        '<li><strong>スタンダード（右常駐インスペクター）：</strong>左の設定操作と独立した右固定パネルで、Unified Diff・生成コンフィグ・所見・ログ根拠を閲覧できます。</li>'.
        '<li><strong>アドバンス（下部ボトムドック）：</strong>直接編集エディタと下部リサイズ可能なワイドドックで、左右比較 Diff・全所見・ログ判定式・Watchdog 契約を確認します。</li>'.
        '</ul>';
    echo '<form method="post" action="'.esc_url(admin_url('admin.php?page=wpctl#wc-local-security')).'">';
    wp_nonce_field('wpctl_security_open', 'wpctl_security_nonce', false);
    if (!empty($status['connected'])) {
        echo '<p class="wc-sec-live-opt"><label><input type="checkbox" name="wpctl_security_live" value="1"> 秘匿化済みの実設定スナップショットと匿名集計を読み込んで開く（GET 読取のみ・書込不可）</label></p>';
    }
    submit_button('セキュリティ診断パネルを開く', 'primary', 'submit', false);
    echo '</form></div>';
    echo '</div>';
}
