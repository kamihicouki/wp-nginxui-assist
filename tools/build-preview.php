<?php
// php tools/build-preview.php > wp-nginxui-assist-preview.php
// Build only from the fixed, local preview sources. Never bootstrap WordPress.
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) exit(1);

function preview_source($path) {
    $file = dirname(__DIR__).'/'.$path;
    $contents = is_file($file) && !is_link($file) ? file_get_contents($file) : false;
    if ($contents === false || trim($contents) === '') {
        throw new RuntimeException('Missing or empty source: '.$path);
    }
    return $contents;
}

try {
    $template = preview_source('includes/security-preview.php');
    $assets = [
        'panel' => 'includes/security-panel.html',
        'style' => 'assets/security-preview.css',
        'analysis' => 'assets/security-analysis.js',
        'model' => 'assets/security-model.js',
        'view' => 'assets/security-preview.js',
    ];
    if (substr($template, 0, 5) !== '<?php' || substr_count($template, 'file_get_contents') !== count($assets)) {
        throw new RuntimeException('Unexpected preview template');
    }
    $replacements = [];
    foreach ($assets as $name => $path) {
        $expr = $name === 'panel' ? "__DIR__.'/security-panel.html'" : "dirname(__DIR__).'/$path'";
        $call = "file_get_contents($expr)";
        if (substr_count($template, "'$name' => $call") !== 1) {
            throw new RuntimeException('Unexpected asset reference: '.$name);
        }
        // PHP literals preserve quotes, backslashes and dollar signs in the embedded scripts.
        $replacements[$call] = var_export(preview_source($path), true);
    }
    if (!preg_match('/^ \* Version: ([0-9]+(?:\.[0-9]+){2}(?:-[A-Za-z0-9.-]+)?)\r?$/m',
        preview_source('wp-nginxui-assist.php'), $version)) {
        throw new RuntimeException('Missing plugin version');
    }
    $header = "<?php\n/**\n".
        " * Plugin Name: WP Nginx UI Assist Security Preview\n".
        " * Description: Offline dry-run diagnostics for a single WordPress development site.\n".
        " * Version: ".$version[1]."\n".
        " * Requires PHP: 7.4\n * Requires at least: 5.9\n".
        " * License: GPL-2.0-or-later\n * Update URI: false\n */";
    // strtr performs a single pass without reinterpreting text inside injected literals.
    $plugin = $header.strtr(substr($template, 5), $replacements);
    if (fwrite(STDOUT, $plugin) !== strlen($plugin)) throw new RuntimeException('Incomplete build output');
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage()."\n");
    exit(1);
}
