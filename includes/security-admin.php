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

function security_sandbox_html() {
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
    foreach (['analysis', 'model', 'view'] as $script) {
        $html .= '<script nonce="'.$key.'">'.$files[$script].'</script>';
    }
    $html .= '</body></html>';
    return '<iframe title="セキュリティ診断" sandbox="allow-scripts" referrerpolicy="no-referrer" '.
        'class="wc-sec-frame" srcdoc="'.
        htmlspecialchars($html, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'"></iframe>';
}

function security_panel($id) {
    if ($id !== 'local' || !security_allowed()) return;
    panel($id, 'security');
    echo '<div class="wc-stats wc-sec-status">';
    metric('管理 API', 'ドライラン（書込無効）');
    metric('アクセスログ分析', '手動集計（読取 API 未接続）');
    metric('独立 Watchdog', '未接続');
    echo '</div>';
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        security_authorize_open();
        echo '<div class="wc-sec-bar"><span>ドライラン診断パネルを開いています（外部通信・保存・実環境反映は行いません）。</span>'.
            '<a class="button button-secondary" href="'.esc_url(admin_url('admin.php?page=wpctl#wc-local-security')).'">パネルを閉じる</a></div>';
        echo security_sandbox_html();
        echo '</div>';
        return;
    }
    echo '<div class="wc-card"><h3>セキュリティ診断（ドライラン）</h3>';
    echo '<p>秘密・個人情報を取り除いた単一サイトの設定抜粋や合成集計を使い、ブラウザー内の隔離フレームでリスクを確認します。</p>';
    echo '<ul class="wc-sec-list">'.
        '<li><strong>変更リスク診断：</strong>対象ホスト・管理経路・継承消失・配置誤りを照合し、値を伏せた差分を表示します。</li>'.
        '<li><strong>復旧シミュレーション：</strong>監視未接続・確定・期限超過・到達不能・競合の遷移を確認します。</li>'.
        '<li><strong>通信の集計：</strong>連続する2区間の匿名集計から DoS・認証異常の調査候補を提示します。</li>'.
        '</ul>';
    echo '<form method="post" action="'.esc_url(admin_url('admin.php?page=wpctl#wc-local-security')).'">';
    wp_nonce_field('wpctl_security_open', 'wpctl_security_nonce', false);
    submit_button('セキュリティ診断パネルを開く', 'primary', 'submit', false);
    echo '</form></div>';
    echo '</div>';
}
