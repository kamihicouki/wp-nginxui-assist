'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const {analyze} = require('../assets/security-analysis.js');

const host = 'example.test';
const site = content => 'server {\n listen 443 ssl;\n server_name example.test;\n ' + content + '\n}';
const valid = site('location / { try_files $uri $uri/ /index.php?$args; }');
const check = (candidate, current = valid) => analyze(current, candidate, host);
const blocks = result => result.findings.filter(row => row.severity === 'block');
const has = (result, code) => result.findings.some(row => row.code === code);

test('UMD loads in a browser without a DOM, network or dependencies', () => {
    const sandbox = {window: {}};
    vm.runInNewContext(fs.readFileSync(require.resolve('../assets/security-analysis.js'), 'utf8'), sandbox);
    const result = sandbox.window.WPCTLSecurityAnalysis.analyze(valid, valid, host);
    assert.deepEqual(JSON.parse(JSON.stringify(result)), check(valid));
    assert.equal(blocks(result).length, 0);
    assert.ok(has(result, 'static_only'));
    assert.ok(has(check(valid, ''), 'current_missing_server'));
});

test('both the current and proposed files must belong entirely to the declared host', () => {
    const mismatch = valid.replace(host, 'unrelated.invalid');
    const http = valid.replace('443 ssl', '80');
    for (const bad of ['# no site', mismatch, valid + mismatch.replace('443 ssl', '80'),
        valid.replace(host, host + ' unrelated.invalid'), valid.replace(host, '*.test'),
        valid.replace(host, '$host'), valid.replace(host, '~^example'),
        valid.replace('443 ssl', '443 ssl default_server'), valid + valid.replace('443 ssl', '*:443 ssl'),
        valid + ' upstream extra {}', site('location /private { server_name unrelated.invalid; }')]) {
        const from = check(valid, bad), to = check(bad, valid);
        assert.ok(blocks(from).some(f => f.code.startsWith('current_')), bad);
        assert.ok(blocks(to).some(f => !f.code.startsWith('current_')), bad);
        assert.ok(!JSON.stringify([from, to]).includes('unrelated.invalid'));
    }
    assert.ok(has(check(valid, mismatch), 'current_site_host'));
    assert.equal(blocks(analyze(http + valid, http + valid, 'EXAMPLE.TEST')).length, 0);
    for (const invalid of [undefined, '', '*', '_', '$host', '*.test', 'example.test:443', 'https://example.test', 'a..test']) {
        assert.ok(has(analyze(valid, valid, invalid), 'current_site_host'));
    }
});

test('unresolved configuration dependencies and boundary changes cannot silently qualify', () => {
    const include = site('include private.conf;');
    assert.ok(blocks(check(valid, include)).some(f => f.code === 'current_include_unknown'));
    assert.ok(blocks(check(include, include)).some(f => f.code === 'include_unknown'));
    assert.ok(blocks(check(valid.replace('443 ssl', '80'))).some(f => f.code === 'listener_boundary'));
    assert.ok(blocks(check(site('location / { proxy_pass http://$host; }'))).some(f => f.code === 'upstream_change'));
    assert.ok(blocks(check(site('js_content app;'))).some(f => f.code === 'unknown'));
});

test('comments, quoted separators, escaped characters, braced variables and multi-line arguments', () => {
    const text = site('set $x "secret;#{}"; set $y \'quoted value\'; set $z escaped\\;semicolon;\ntry_files ${uri} /index.php;');
    const result = check(text.replace('try_files ', '# } deny all;\ntry_files\n  '), text);
    assert.deepEqual(result.summary, {added: 0, removed: 0});
    assert.equal(blocks(result).length, 0);
    assert.deepEqual(result.changes, []);
});

test('only safe names and classifications leave the analyzer, even in unusual directive positions', () => {
    const secret = 'sensitive_token_0593';
    const current = site('set $key "' + secret + '";');
    const result = check(site('location /' + secret + ' {\n ' + secret + ' 192.0.2.99;\n include /private/' + secret + ';\n}'), current);
    const output = JSON.stringify(result);
    for (const hidden of [host, secret, '192.0.2.99', 'private', '$key']) assert.ok(!output.includes(hidden));
    assert.ok(has(result, 'include_unknown'));
    assert.ok(has(result, 'unknown'));
    assert.deepEqual(result.summary, {added: 3, removed: 1});
    assert.deepEqual(result.changes.map(x => x.line), [4, 4, 5, 6]);
    assert.ok(result.changes.every(x => ['add', 'remove'].includes(x.kind)));
    assert.ok(!JSON.stringify(check(site('set $key "' + secret))).includes(secret));
});

test('duplicate statements are counted and ACL order changes remain visible', () => {
    const original = site('allow 192.0.2.1; deny all;');
    const reordered = check(site('deny all; allow 192.0.2.1;'), original);
    assert.ok(has(reordered, 'acl_order'));
    assert.deepEqual(reordered.summary, {added: 1, removed: 1});
    assert.deepEqual(check(site('set $x a; set $x a;'), site('set $x a;')).summary, {added: 1, removed: 0});
});

test('invalid syntax, out-of-scope settings, ambiguous hosts and conflicting locations block', () => {
    for (const input of ['', valid + '}', site('return 403'), site('set $x "oops;'), site('location / {'),
        site('location / { listen 81; }'), site('location ~ {}'), site('limit_req_zone $binary_remote_addr zone=test:1m rate=1r/s;'),
        site('location /a {} location /a {}'), site('server_name extra.test;'), valid.replace(host, 'other.test'),
        valid.replace(host, host + ' other.test'), valid.replace('443', '443 default_server'), valid + valid]) {
        assert.ok(blocks(check(input)).length > 0, input);
    }
    assert.ok(has(check(valid, 'server {'), 'syntax'));
    assert.ok(has(analyze(valid, valid, ''), 'site_host'));
    assert.ok(has(analyze(valid, valid.replace(host, '*.test'), '*.test'), 'site_host'));
});

test('nested policy replacement is separate for access, headers and each type of limit', () => {
    for (const [parent, child, code] of [
        ['deny all;', 'allow 192.0.2.1;', 'inherit_acl'],
        ['add_header X-Frame-Options deny;', 'add_header X-Test test;', 'inherit_add_header'],
        ['proxy_set_header Host $host;', 'proxy_set_header X-Test test;', 'inherit_proxy_set_header'],
        ['fastcgi_param KEY value;', 'fastcgi_param OTHER test;', 'inherit_fastcgi_param'],
        ['limit_req zone=one;', 'limit_req zone=two;', 'inherit_limit_req'],
        ['limit_conn one 10;', 'limit_conn two 10;', 'inherit_limit_conn'],
        ['limit_conn one 10;', 'limit_conn one 100;', 'inherit_limit_conn'],
        ['limit_req zone=one burst=1;', 'limit_req zone=one burst=80;', 'inherit_limit_req'],
        ['add_header X-Frame-Options deny always;', 'add_header X-Frame-Options deny;', 'inherit_add_header'],
        ['deny 192.0.2.1; allow 192.0.2.0/24;', 'allow 192.0.2.0/24; deny 192.0.2.1;', 'inherit_acl'],
        ['auth_basic "Restricted";', 'auth_basic off;', 'inherit_auth'],
    ]) {
        const result = check(site(parent + ' location /path { location /path/a { ' + child + ' } }'));
        assert.ok(blocks(result).some(f => f.code === code), code);
    }
    assert.ok(!has(check(site('add_header X-Frame-Options deny; location / {add_header_inherit merge; add_header X-Test yes;}')), 'inherit_add_header'));
    assert.ok(has(check(site('limit_req zone=one; limit_req zone=one burst=10;')), 'limit_conflict'));
});

test('a parent cache can also cover a critical path unless disabled there', () => {
    const inherited = site('fastcgi_cache shared; location /wp-login.php { }');
    assert.ok(blocks(check(inherited, inherited)).some(f => f.code === 'cache_private'));
    assert.ok(!has(check(site('fastcgi_cache shared; location /wp-login.php { fastcgi_cache off; }')), 'cache_private'));
    assert.ok(blocks(check(site('location /wp-admin/ { allow 192.0.2.1; deny all; }'))).some(f => f.code === 'route_access'));
});

test('removing protections cannot be offset by another positive change', () => {
    for (const rule of ['deny 192.0.2.1;', 'auth_basic "Restricted";', 'add_header X-Frame-Options deny;', 'limit_req zone=main;', 'return 403;']) {
        const result = check(site('add_header X-Content-Type-Options nosniff;'), site(rule));
        assert.ok(blocks(result).some(f => f.code === 'protection_removed'));
    }
});

test('WordPress critical paths retain risk findings and classified diffs', () => {
    for (const [path, kind] of [['/', '公開全体'], ['/wp-admin/', '管理画面'], ['/wp-login.php', 'ログイン'],
        ['/wp-admin/admin-ajax.php', 'フォーム'], ['/wp-json/', 'REST'], ['/contact/', 'フォーム'], ['/wp-cron.php', '定期処理']]) {
        const result = check(site('location ' + path + ' { return 403; }'));
        assert.ok(blocks(result).some(f => f.code === 'route_access'));
        assert.ok(result.changes.some(change => change.text.includes(kind)));
    }
    assert.ok(blocks(check(site('location ~ ^/.+$ { deny all; }'))).some(f => f.code === 'regex_access'));
    assert.ok(blocks(check(site('location / { try_files $uri =404; }'))).some(f => f.code === 'route_fallback'));
});

test('generic PHP denials and early successes cannot mask broken WordPress actions or bypass access checks', () => {
    for (const directive of ['deny all;', 'return 403;', 'internal;']) {
        assert.ok(blocks(check(site('location ~ \\.php$ { ' + directive + ' }'))).some(f => f.code === 'regex_access'));
    }
    for (const rule of [
        'location = /wp-login.php { return 200; }',
        'location = /wp-cron.php { return 204; }',
        'location ~* \\.php$ { return 202; }',
        'location /wp-json/ { if ($request_method = POST) { return 201; } }',
        'auth_basic "Restricted"; location /private { return 200; }',
        'location /private { deny all; return 200; }',
    ]) assert.ok(blocks(check(site(rule))).some(f => f.code === 'route_short_circuit'), rule);
    assert.equal(blocks(check(site('location = /healthz { return 200; }'))).length, 0);
    assert.equal(blocks(check(site('location ~* /uploads/.*\\.php$ { deny all; }'))).length, 0);
});

test('sensitive paths, execution, logs, real IP trust and cache controls', () => {
    for (const [rule, code] of [
        ['location ~* /uploads/.*\\.php$ { fastcgi_pass backend; }', 'unsafe_execution'],
        ['location /uploads/ { location ~ \\.php$ { fastcgi_pass backend; } }', 'unsafe_execution'],
        ['location = /wp-config.php { allow all; }', 'secret_access'],
        ['location ~ \\.php$ { fastcgi_pass backend; }', 'php_execution'],
        ['access_log off;', 'log_disabled'],
        ['limit_req_dry_run on;', 'limit_dry_run'],
        ['set_real_ip_from ::/0;', 'trusted_all'],
        ['proxy_cache shared;', 'cache_exclusions'],
        ['location /wp-admin/ { fastcgi_cache shared; }', 'cache_private'],
        ['proxy_ignore_headers Set-Cookie;', 'cache_override'],
    ]) assert.ok(has(check(site(rule)), code), code);
});

test('limits bound work and never hide a late blocking finding', () => {
    for (const input of ['a'.repeat(262145), '\n'.repeat(8192), site('set $x a;'.repeat(4097)),
        site('location / {'.repeat(33) + '}'.repeat(33)), null, 42]) {
        assert.ok(has(check(input), 'input_limit'));
    }
    const result = check(site('include private;\n'.repeat(300) + 'deny all;'));
    assert.equal(result.changes.length, 200);
    assert.equal(result.findings.length, 100);
    assert.ok(has(result, 'finding_limit'));
    assert.ok(has(result, 'static_only'));
    assert.ok(has(result, 'route_access'));
    assert.equal(result.findings[0].severity, 'block');
    assert.equal(result.summary.added, 301);
});
