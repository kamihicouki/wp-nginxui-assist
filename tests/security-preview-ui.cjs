'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const analysis = require('../assets/security-analysis.js');

const root = path.resolve(__dirname, '..');
const panelHtml = fs.readFileSync(path.join(root, 'includes/security-panel.html'), 'utf8');
const previewCss = fs.readFileSync(path.join(root, 'assets/security-preview.css'), 'utf8');
const previewJs = fs.readFileSync(path.join(root, 'assets/security-preview.js'), 'utf8');

test('サンドボックス5資産に禁止文字列・インライン属性が含まれないこと', () => {
    const targets = [
        ['includes/security-panel.html', panelHtml],
        ['assets/security-preview.css', previewCss],
        ['assets/security-preview.js', previewJs],
        ['assets/security-analysis.js', fs.readFileSync(path.join(root, 'assets/security-analysis.js'), 'utf8')],
        ['assets/security-model.js', fs.readFileSync(path.join(root, 'assets/security-model.js'), 'utf8')],
    ];
    for (const [name, content] of targets) {
        assert.equal(content.includes('file_get_contents'), false, `${name} must not contain file_get_contents`);
        assert.equal(content.includes('__DIR__'), false, `${name} must not contain __DIR__`);
        assert.equal(content.includes('innerHTML'), false, `${name} must not contain innerHTML`);
    }
    assert.equal(panelHtml.includes('<form '), false, 'security-panel.html must not contain <form ');
    assert.equal(panelHtml.includes('admin-post.php'), false, 'security-panel.html must not contain admin-post.php');
    assert.equal(/\sstyle\s*=/i.test(panelHtml), false, 'security-panel.html must not contain inline style attributes');
    assert.equal(/\son[a-z]+\s*=/i.test(panelHtml), false, 'security-panel.html must not contain inline event handlers');
    assert.equal(/\bclass="[^"]*(?<![a-z-])notice(?![a-z-])[^"]*"/i.test(panelHtml), false, 'security-panel.html must not use WP reserved .notice class');
});

test('ドライラン表記・3モード・3レイアウト・モーダル必須要素が揃っていること', () => {
    assert.ok(panelHtml.includes('ドライラン専用'), 'must keep ドライラン専用 label');
    for (const mode of ['quick', 'standard', 'advanced']) {
        assert.ok(panelHtml.includes(`data-mode="${mode}"`), `missing mode button for ${mode}`);
        assert.ok(previewCss.includes(`.wpctl-sec-app[data-mode="${mode}"]`), `missing CSS rule for mode ${mode}`);
    }
    assert.ok(panelHtml.includes('class="wpctl-sec-app"'), 'missing wpctl-sec-app root class');
    assert.ok(previewCss.includes('.wpctl-sec-app.is-wp-embedded'), 'missing WP embedded style');
    for (const layout of ['floating', 'right', 'bottom']) {
        assert.ok(previewCss.includes(`[data-layout="${layout}"]`), `missing CSS rule for layout ${layout}`);
    }
    assert.ok(previewCss.startsWith('[hidden] { display: none !important; }'), 'CSS must start with [hidden] guard');
    for (const id of [
        'status-api', 'status-watchdog', 'status-rev', 'status-apply',
        'seed-error', 'sample', 'snapshot-meta', 'host', 'current', 'candidate',
        'inspect', 'clear', 'result', 'review', 'findings', 'changes-title', 'changes',
        'to-recovery', 'outcome', 'ttl', 'simulate', 'simulation', 'events',
        'handoff-preview', 'handoff-note', 'handoff-json',
        'metrics-seed-error', 'metrics-summary', 'metrics',
        'windowSeconds', 'lagSeconds', 'baseline', 'requests', 'loginFailures', 'errors', 'clients',
        'analyze', 'signal-result', 'advice',
        'output-dock', 'float-trigger', 'dock-resize-handle', 'preview-modal',
    ]) {
        assert.ok(panelHtml.includes(`id="${id}"`), `missing required element id="${id}"`);
    }
});

test('6トグル生成の代表パターンと危険例が static analysis で期待どおり判定されること', () => {
    const base = [
        'server {',
        '    listen 443 ssl;',
        '    server_name example.test;',
        '    location / {',
        '        try_files $uri $uri/ /index.php?$args;',
        '    }',
        '}',
    ].join('\n');
    const standard = [
        'server {',
        '    listen 443 ssl;',
        '    server_name example.test;',
        '    add_header X-Content-Type-Options nosniff always;',
        '    add_header X-Frame-Options SAMEORIGIN always;',
        '    add_header Referrer-Policy strict-origin-when-cross-origin always;',
        '    location = /.env {',
        '        deny all;',
        '    }',
        '    location ^~ /.git/ {',
        '        deny all;',
        '    }',
        '    location = /wp-config.php {',
        '        deny all;',
        '    }',
        '    location ~* /wp-content/uploads/.*\\.php$ {',
        '        deny all;',
        '    }',
        '    location / {',
        '        try_files $uri $uri/ /index.php?$args;',
        '    }',
        '}',
    ].join('\n');
    const normalReport = analysis.analyze(base, standard, 'example.test');
    assert.equal(normalReport.findings.some(f => f.severity === 'block'), false, 'standard preset should have no blocking findings');
    assert.ok(normalReport.summary.added > 0, 'standard preset should have additions');

    const strict = standard.replace(
        '    location / {',
        [
            '    location = /wp-login.php {',
            '        limit_req_dry_run on;',
            '        try_files $uri /index.php?$args;',
            '    }',
            '    location = /wp-admin/admin-ajax.php {',
            '        limit_req_dry_run on;',
            '        try_files $uri /index.php?$args;',
            '    }',
            '    location / {',
        ].join('\n')
    );
    assert.equal(analysis.analyze(base, strict, 'example.test').findings.some(f => f.severity === 'block'), false, 'strict dry-run preset should have no blocking findings');

    const lockout = base.replace('    location / {', '    location /wp-admin/ { deny all; }\n    location = /wp-admin/admin-ajax.php { return 403; }\n    location / {');
    assert.equal(analysis.analyze(base, lockout, 'example.test').findings.some(f => f.severity === 'block'), true);

    const boundary = base.replace('example.test', 'example.test other.test');
    assert.equal(analysis.analyze(base, boundary, 'example.test').findings.some(f => f.severity === 'block'), true);

    const context = base.replace('    location / {', '    limit_req_zone $binary_remote_addr zone=sample:1m rate=2r/s;\n    location / {');
    assert.equal(analysis.analyze(base, context, 'example.test').findings.some(f => f.severity === 'block'), true);
});
