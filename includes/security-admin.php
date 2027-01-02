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

// 単独プレビュー相当の隔離 iframe を生成するヘルパー（必要時の明示呼び出し用）。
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

// 通常管理画面向けに、iframe や起動フォームを挟まずダッシュボードを直接描画する。
function security_panel($id) {
    if ($id !== 'local' || !security_allowed()) return;
    $status = function_exists(__NAMESPACE__.'\\security_read_status')
        ? security_read_status()
        : ['enabled' => false, 'connected' => false, 'log_adapter' => 'none', 'log_status' => 'none', 'log_status_label' => ''];

    $live_seed = null;
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        security_authorize_open();
        if (!empty($status['connected']) && !empty($_POST['wpctl_security_live'])) {
            $live_seed = security_build_live_seed();
        }
    }

    $markup = file_get_contents(__DIR__.'/security-panel.html');
    if ($markup === false) {
        wp_die('診断用ファイルが不足しています。', '', ['response' => 500]);
    }
    // WordPress 管理画面統合時は二重ヘッダー・二重枠を避けるため is-wp-embedded を付与する。
    $markup = preg_replace('/class="wpctl-sec-app"/', 'class="wpctl-sec-app is-wp-embedded"', $markup, 1);

    panel($id, 'security');

    // 読取専用接続が有効かつ接続済みの開発環境のみ、実設定読込の明示アクションを1行で表示する。
    if (!empty($status['connected'])) {
        echo '<div class="wc-sec-live-bar">';
        if ($live_seed !== null) {
            echo '<span>秘匿化済みの実設定スナップショットを読み込んでいます（GET 読取のみ・書込不可）。</span>';
            echo '<a class="button button-secondary" href="'.esc_url(admin_url('admin.php?page=wpctl&view=dryrun#wc-local-security')).'">合成例に戻す</a>';
        } else {
            echo '<form method="post" action="'.esc_url(admin_url('admin.php?page=wpctl#wc-local-security')).'">';
            wp_nonce_field('wpctl_security_open', 'wpctl_security_nonce', false);
            echo '<input type="hidden" name="wpctl_security_live" value="1">';
            echo '<span>開発専用の読取接続が有効です（GET のみ）。</span>';
            submit_button('実設定（秘匿化済み）を読み込む', 'secondary', 'submit', false);
            echo '</form>';
        }
        echo '</div>';
    }

    echo $markup;

    if ($live_seed !== null) {
        $json = wp_json_encode($live_seed, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE);
        if (!is_string($json)) {
            $json = '{}';
        }
        echo '<script id="wpctl-security-seed" type="application/json">'.$json.'</script>';
    }

    echo '</div>';
}
