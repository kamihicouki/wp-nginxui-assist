<?php
namespace WPCTL\SecurityPreview;
defined('ABSPATH') || exit;

// May also be installed as a separate, self-contained preview in a development site.
if (defined('WPCTL_SECURITY_PREVIEW_LOADED')) {
    return;
}
define('WPCTL_SECURITY_PREVIEW_LOADED', true);

(function () {
    if (!is_admin() || is_multisite()) {
        return;
    }

    $authorize = static function () {
        if (!current_user_can('manage_options')) {
            wp_die('権限がありません。', '', ['response' => 403]);
        }
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            return;
        }
        $nonce = $_POST['wpctl_security_nonce'] ?? null;
        if (!is_string($nonce) || !wp_verify_nonce(wp_unslash($nonce), 'wpctl_security_open')) {
            wp_die('画面を開き直してください。', '', ['response' => 403]);
        }
    };
    $render = static function () use ($authorize) {
        $authorize();
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            echo '<div class="wrap"><h1>セキュリティ診断</h1>';
            echo '<p>ドライラン専用です。Nginx UI には接続しません。設定の反映やキャッシュ操作は行いません。</p>';
            echo '<p>合成例、または秘密・個人情報を取り除いた設定の抜粋を使ってください。</p>';
            echo '<form method="post" action="'.esc_url(admin_url('admin.php?page=wpctl-security')).'">';
            wp_nonce_field('wpctl_security_open', 'wpctl_security_nonce', false);
            submit_button('ドライランを開く');
            echo '</form></div>';
            return;
        }

        // No site data or credentials enter this isolated document.
        $files = [
            'panel' => file_get_contents(__DIR__.'/security-panel.html'),
            'style' => file_get_contents(dirname(__DIR__).'/assets/security-preview.css'),
            'analysis' => file_get_contents(dirname(__DIR__).'/assets/security-analysis.js'),
            'model' => file_get_contents(dirname(__DIR__).'/assets/security-model.js'),
            'view' => file_get_contents(dirname(__DIR__).'/assets/security-preview.js'),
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
        echo '<div class="wrap"><h1 class="screen-reader-text">セキュリティ診断</h1>';
        echo '<iframe title="セキュリティ診断" sandbox="allow-scripts" referrerpolicy="no-referrer" '.
            'style="width:100%;height:calc(100vh - 92px);min-height:560px;border:0" srcdoc="'.
            htmlspecialchars($html, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'"></iframe></div>';
    };
    add_action('admin_menu', static function () use ($render, $authorize) {
        $hook = add_menu_page('セキュリティ診断', 'Nginx 診断', 'manage_options', 'wpctl-security',
            $render, 'dashicons-shield-alt');
        // Reject invalid submissions before WordPress sends the admin header.
        if ($hook) add_action('load-'.$hook, $authorize);
    });
})();
