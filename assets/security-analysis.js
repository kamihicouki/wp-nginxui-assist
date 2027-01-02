/* Static checks for one site's configuration. No include expansion or regex execution. */
(function (factory) {
    'use strict';
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else if (typeof window !== 'undefined') window.WPCTLSecurityAnalysis = factory();
})(function () {
    'use strict';

    const MAX_SIZE = 262144, MAX_LINES = 8192, MAX_ROWS = 4096, MAX_DEPTH = 32;
    const MAX_CHANGES = 200, MAX_FINDINGS = 100;
    const names = list => new Set(list.trim().split(/\s+/));
    const blocks = names('server location if limit_except');
    const globalOnly = names('http stream events upstream map geo log_format limit_req_zone limit_conn_zone proxy_cache_path fastcgi_cache_path worker_processes load_module');
    // Output labels must come from a closed vocabulary, even for malformed input.
    const visible = names(`
        listen server_name include root alias index try_files error_page rewrite return set
        access_log error_log autoindex allow deny satisfy auth_basic auth_basic_user_file auth_request internal
        limit_req limit_conn limit_req_status limit_conn_status limit_req_dry_run limit_conn_dry_run
        add_header add_header_inherit proxy_set_header proxy_pass fastcgi_pass fastcgi_param
        proxy_cache fastcgi_cache proxy_cache_key fastcgi_cache_key proxy_cache_bypass fastcgi_cache_bypass
        proxy_no_cache fastcgi_no_cache proxy_ignore_headers fastcgi_ignore_headers
        ssl_certificate ssl_certificate_key ssl_protocols client_max_body_size real_ip_header set_real_ip_from
    `);
    const siteOnly = names('server_name listen');
    const locationOnly = names('alias internal proxy_pass fastcgi_pass limit_except');
    const inherited = ['add_header', 'proxy_set_header', 'fastcgi_param', 'acl', 'limit_req', 'limit_conn'];
    const protectedHeaders = names('strict-transport-security content-security-policy x-frame-options x-content-type-options referrer-policy permissions-policy');
    const highImpact = names('管理画面 ログイン REST フォーム 定期処理 公開全体');
    const group = name => name === 'allow' || name === 'deny' ? 'acl' : name;

    function route(value) {
        const s = value.toLowerCase().replace(/\\/g, '');
        if (s.includes('wp-config') || s.includes('.env') || s.includes('.git') || s.includes('.htpasswd') || s.includes('.htaccess')) return '機密ファイル';
        if (s.includes('uploads')) return 'アップロード';
        if (s.includes('admin-ajax') || s.includes('admin-post') || s.includes('contact') ||
            s.includes('inquiry') || s.includes('application') || s.includes('form') || s.includes('checkout')) return 'フォーム';
        if (s.includes('wp-admin')) return '管理画面';
        if (s.includes('wp-login')) return 'ログイン';
        if (s.includes('wp-json') || s.includes('rest_route')) return 'REST';
        if (s.includes('wp-cron')) return '定期処理';
        if (s.includes('php')) return 'PHP';
        if (s === '/' || s === '^/' || s === '^/.*$') return '公開全体';
        return 'その他';
    }

    // Statement identities are private. Interning scope IDs avoids copying an entire
    // location expression into each descendant's key.
    function parse(text, ids) {
        let line = 1, start = 1, quote = '', token = '', active = false, words = [], count = 0;
        const rows = [];
        const scope = (name, id, parent, path, line) =>
            ({name, id, parent, path, line, fields: new Map(), children: [], seen: new Map()});
        const root = scope('site', 0, null, '公開全体', 1);
        let parent = root, depth = 0;
        const fail = (reason = 'syntax') => { throw {reason, line}; };
        if (typeof text !== 'string' || text.length > MAX_SIZE) fail('limit');
        function flush() {
            if (!active) return;
            if (++count > 32768 || words.length >= 512) fail('limit');
            words.push(token);
            token = '';
            active = false;
        }
        function finish(open) {
            flush();
            if (!words.length || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(words[0])) fail();
            if (rows.length >= MAX_ROWS || (open && depth >= MAX_DEPTH)) fail('limit');
            const name = words[0], args = words.slice(1);
            const key = JSON.stringify([parent.id, words, open]);
            const row = {name, args, index: rows.length, line: start, parent, key, open, path: parent.path};
            if (open) {
                const ordinal = parent.seen.get(key) || 0;
                parent.seen.set(key, ordinal + 1);
                const identity = key + '#' + ordinal;
                if (!ids.has(identity)) ids.set(identity, ids.size + 1);
                if (name === 'location' || name === 'if') {
                    const target = route(name === 'location' ? args[args.length - 1] || '' : args.join(' '));
                    if (target !== 'その他' || name === 'location') row.path = target;
                    if (parent.path === 'アップロード' || parent.path === '機密ファイル') row.path = parent.path;
                }
                row.duplicate = ordinal > 0;
                row.child = scope(name, ids.get(identity), parent, row.path, start);
                row.child.regex = parent.regex || (name === 'location' && args[0]?.startsWith('~'));
                parent.children.push(row.child);
                parent = row.child;
                depth++;
            } else {
                const field = group(name);
                if (!parent.fields.has(field)) parent.fields.set(field, []);
                parent.fields.get(field).push(row);
            }
            rows.push(row);
            words = [];
        }
        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            if (ch === '\0') fail();
            if (ch === '\n' && ++line > MAX_LINES) fail('limit');
            if (!quote) {
                if (ch === '#' && !active) {
                    while (i + 1 < text.length && text[i + 1] !== '\n') i++;
                    continue;
                }
                if (/\s/.test(ch)) { flush(); continue; }
                if (ch === '}') {
                    if (active || words.length || !depth) fail();
                    parent = parent.parent;
                    depth--;
                    continue;
                }
                if (ch === '{' || ch === ';') { finish(ch === '{'); continue; }
            }
            if (!active && !words.length) start = line;
            active = true;
            if (ch === '\\') {
                if (++i >= text.length) fail();
                if (text[i] === '\n' && ++line > MAX_LINES) fail('limit');
                token += ch + text[i];
            } else if (quote) {
                if (ch === quote) quote = '';
                else token += ch;
            } else if (ch === '"' || ch === "'") {
                quote = ch;
            } else if (ch === '$' && text[i + 1] === '{') {
                const end = text.indexOf('}', i + 2);
                if (end < 0 || !/^[A-Za-z0-9_]+$/.test(text.slice(i + 2, end))) fail();
                token += text.slice(i, end + 1);
                i = end;
            } else token += ch;
        }
        if (depth || active || words.length || quote) fail();
        return {root, rows};
    }

    // Pair equal statements by occurrence, then retain a longest ordered subset.
    // Changes of ACL priority must stay visible even when all lines are present.
    function compare(before, after) {
        const queues = new Map(), tails = [];
        for (const row of before) {
            if (!queues.has(row.key)) queues.set(row.key, []);
            queues.get(row.key).push(row);
        }
        for (let i = after.length - 1; i >= 0; i--) {
            const row = after[i], old = queues.get(row.key)?.pop();
            if (!old) continue;
            let lo = 0, hi = tails.length;
            while (lo < hi) {
                const mid = (lo + hi) >>> 1;
                if (tails[mid].index > old.index) lo = mid + 1;
                else hi = mid;
            }
            tails[lo] = {old, row, prev: tails[lo - 1], index: old.index};
        }
        for (let link = tails[tails.length - 1]; link; link = link.prev) {
            link.old.same = link.row.same = true;
        }
        const changes = [];
        let removed = 0, added = 0;
        function record(row, kind) {
            if (row.same) return;
            if (kind === 'remove') removed++;
            else added++;
            if (changes.length >= MAX_CHANGES) return;
            const name = visible.has(row.name) || blocks.has(row.name) || globalOnly.has(row.name) ? row.name : 'その他の設定';
            const context = blocks.has(row.parent.name) ? row.parent.name : 'サイト';
            changes.push({kind, line: row.line, text: context + ' ／ ' + row.path + ' ／ ' + name});
        }
        before.forEach(row => record(row, 'remove'));
        after.forEach(row => record(row, 'add'));
        return {changes, summary: {added, removed}};
    }

    const fields = (scope, name) => scope.fields.get(name) || [];
    const value = (scope, name) => fields(scope, name)[0]?.args[0] || '';
    const zone = row => row.name === 'limit_conn' ? row.args[0] :
        row.args.find(arg => arg.startsWith('zone='))?.slice(5);
    function literalHost(name) {
        if (typeof name !== 'string' || !name || name.length > 253) return '';
        return name.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))
            ? name.toLowerCase() : '';
    }

    // The current file is also the rollback source. A different host or an
    // unexpanded include in either input cannot establish that site's boundary.
    function boundary(tree, host, previous, report) {
        const block = (code, row, title, detail) => report('block', (previous ? 'current_' : '') + code,
            row.line, (previous ? '現行設定で' : '候補設定で') + title, detail);
        const listeners = new Set();
        if (!tree.root.children.some(scope => scope.name === 'server')) {
            block('missing_server', tree.root, 'サイトの定義が見つかりません', '対象サイトの server ブロック全体を入力してください。');
        }
        for (const row of tree.rows) {
            const {name, args, parent, open} = row;
            if (globalOnly.has(name) || (parent === tree.root && name !== 'server') ||
                (siteOnly.has(name) && (parent.name !== 'server' || open || !args[0])) ||
                (name === 'server' && (!open || parent !== tree.root || args.length))) {
                block('site_scope', row, 'サイトの範囲を確認できません', 'サイト外の設定や、異なる階層の待受先とホスト指定がないか確認してください。');
            }
            if (name === 'server' && open) {
                const domains = fields(row.child, 'server_name');
                if (!host || domains.length !== 1 || domains[0].args.length !== 1 || literalHost(domains[0].args[0]) !== host) {
                    block('site_host', domains[0] || row, '対象サイトを一意に照合できません', 'すべての server で公開ホストと単独の server_name が一致するか確認してください。');
                }
                const bindings = fields(row.child, 'listen');
                for (const binding of bindings.length ? bindings : [null]) {
                    const key = (binding?.args[0] || '80').replace(/^(?:\*|0\.0\.0\.0):/, '');
                    if (listeners.has(key)) block('listen_conflict', binding || row, '待受先が重複しています', '同じ公開ホストで意図した設定が選ばれない可能性があります。');
                    listeners.add(key);
                }
            }
            if (name === 'listen' && args.some(x => x === 'default_server' || x === 'default')) {
                block('default_server', row, '既定の受け口が指定されています', '他のホスト向けの通信に影響するため、共有の待受設定を確認してください。');
            }
            if (name === 'listen' && (!row.same || args[0]?.includes('$'))) {
                block('listener_boundary', row, '待受範囲を照合できません', '待受先や通信方式の変更が他サイトと管理経路に影響しないか、構成全体を確認してください。');
            }
            if (name === 'include') {
                block('include_unknown', row, '読み込み先が未確認です', '外部ファイルを展開できません。対象ホストや保護規則を含め、展開後の構成全体を確認してください。');
            }
        }
    }

    function inspectScope(scope, inheritedFields, report) {
        const block = (code, row, title, detail) => report('block', code, row.line, title, detail);
        const warn = (code, row, title, detail) => report('warn', code, row.line, title, detail);
        const effective = new Map(inheritedFields);
        for (const field of inherited) {
            const rows = fields(scope, field), parent = inheritedFields.get(field);
            if (!rows.length) continue;
            // Repeating a header name or zone alone does not preserve its value.
            // ACL order matters, including where a new allow is inserted.
            const keys = rows.map(row => JSON.stringify([row.name, row.args]));
            const merge = field === 'add_header' && scope.headerMode === 'merge';
            if (parent && !merge && parent.some((key, i) => keys[i] !== key)) {
                if (field === 'acl') block('inherit_acl', rows[0], '親のアクセス制御が変わります', '子に allow または deny があると親の許可・拒否ルールを継承しません。順序も確認してください。');
                else if (field.startsWith('limit_')) block('inherit_' + field, rows[0], '親の制限が引き継がれません', '同種の制限を子に指定すると親の制限は引き継がれません。領域としきい値を確認してください。');
                else block('inherit_' + field, rows[0], '親のヘッダーまたは引数が変わります', '子の設定と親の設定が一致しません。必要な値と適用条件が保たれるか確認してください。');
            }
            effective.set(field, merge && parent ? keys.concat(parent) : keys);
        }
        for (const field of ['auth_basic', 'auth_request']) {
            const rule = fields(scope, field)[0];
            if (!rule) continue;
            if (rule.args[0] === 'off' && inheritedFields.get(field)) {
                block('inherit_auth', rule, '子の経路で親の認証が無効になります', '例外の範囲と代替の認証手段を確認してください。');
            }
            effective.set(field, rule.args[0] !== 'off');
        }
        // A rewrite-phase success can preempt both access checks and WordPress.
        const guarded = effective.has('acl') || effective.get('auth_basic') || effective.get('auth_request');
        if (guarded || highImpact.has(scope.path) || scope.path === 'PHP' || (scope.regex && scope.path === 'その他')) {
            for (const row of fields(scope, 'return')) {
                if (/^2\d\d$/.test(row.args[0])) {
                    block('route_short_circuit', row, '処理前に成功応答を返す可能性があります', '認証や WordPress の処理を通らず成功に見えるため、ログイン、送信、定期処理の実行結果を確認してください。');
                }
            }
        }
        let finalRule = false;
        const addresses = new Set();
        for (const row of fields(scope, 'acl')) {
            const address = row.args[0];
            if (finalRule || addresses.has(address)) block('acl_order', row, '到達できないアクセス規則があります', '先に一致した規則が優先されます。全件一致と重複する条件の順序を確認してください。');
            addresses.add(address);
            if (address === 'all') finalRule = true;
        }
        for (const field of ['limit_req', 'limit_conn']) {
            const used = new Set();
            for (const row of fields(scope, field)) {
                const id = zone(row);
                if (!id || used.has(id)) block('limit_conflict', row, '制限の指定が不明または重複しています', '同じ階層で同じ領域を二重に指定できません。領域と引数を確認してください。');
                used.add(id);
            }
        }
        for (const field of ['proxy_cache', 'fastcgi_cache']) {
            const cache = fields(scope, field)[0];
            if (cache) effective.set(field, cache.args[0] !== 'off');
            if (!effective.get(field)) continue;
            const prefix = field.split('_')[0];
            if (cache && (!fields(scope, prefix + '_cache_bypass').length || !fields(scope, prefix + '_no_cache').length)) {
                warn('cache_exclusions', cache, '共有キャッシュの除外を確認してください', '認証済み通信と動的な経路について、読み出しと保存の両方の除外を確認してください。');
            }
            if (highImpact.has(scope.path) && scope.path !== '公開全体') {
                block('cache_private', cache || scope, '動的な経路に共有キャッシュが適用される可能性があります', '親の設定も含め、ログイン、管理画面、フォーム、REST、定期処理を共有対象から除外してください。');
            }
        }
        for (const child of scope.children) {
            child.headerMode = value(child, 'add_header_inherit') || scope.headerMode;
            inspectScope(child, effective, report);
        }
    }

    function inspect(tree, report) {
        const block = (code, row, title, detail) => report('block', code, row.line, title, detail);
        const warn = (code, row, title, detail) => report('warn', code, row.line, title, detail);
        for (const row of tree.rows) {
            const {name, args, parent, path, open} = row;
            const arg = args[0] || '';
            const changed = !row.same;
            if (globalOnly.has(name) || parent === tree.root || siteOnly.has(name)) continue;
            if (blocks.has(name) !== open ||
                (locationOnly.has(name) && parent.name !== 'location' && parent.name !== 'if') ||
                ((name === 'location' || name === 'if') && !['server', 'location'].includes(parent.name)) ||
                (!args.length && name !== 'server' && name !== 'internal' && visible.has(name)) ||
                (open && name !== 'server' && !args.length)) {
                block('context', row, '設定の位置または引数を確認してください', 'ブロックの種類、引数、配置できる階層が合っていません。');
            }
            if (name === 'location' && open) {
                const modifier = ['~', '~*', '^~', '='].includes(arg);
                if (args.length !== (modifier ? 2 : 1) || !args[args.length - 1]) {
                    block('location_syntax', row, '経路の条件が不完全です', 'location の修飾子、経路、引用符の範囲を確認してください。');
                }
                if (row.duplicate) block('location_conflict', row, '同じ経路が重複しています', '同一階層の location の条件と優先順位を確認してください。');
                if (arg.startsWith('~')) warn('regex_scope', row, '正規表現の優先順位を確認してください', '正規表現は実行しません。既存の規則との重なりを隔離環境で確認してください。');
                if (changed && highImpact.has(path) && path !== '公開全体') warn('route_change', row, path + 'の経路が変わります', '認証、送信、転送の動作を実際の入口で確認してください。');
            }
            if (!visible.has(name) && !blocks.has(name)) {
                const critical = /^(?:js_|perl|lua_|auth_|limit_|ssl_|real_ip_|more_)/.test(name) ||
                    name.includes('_by_lua') || name.endsWith('_pass');
                (critical ? block : warn)('unknown', row, '個別検査の対象外の設定があります', '利用中のモジュールと設定の意味を管理者が確認してください。');
            }
            const denied = (name === 'deny' && arg === 'all') || name === 'internal' ||
                (name === 'return' && !/^(?:2\d\d)$/.test(arg));
            const restricted = name === 'allow' || name === 'deny' || name === 'auth_basic' || name === 'auth_request' ||
                name === 'limit_req' || name === 'limit_conn' || name === 'rewrite' || name === 'client_max_body_size';
            if (parent.regex && (path === 'その他' || path === 'PHP') && denied) {
                block('regex_access', row, '遮断対象の経路を確定できません', '正規表現がログインや定期処理を含む PHP、管理画面、送信先に一致する可能性があります。実際の経路を検証してください。');
            }
            if (highImpact.has(path) && (denied || restricted)) {
                const redirect = name === 'return' && /^30[1278]$/.test(arg);
                const risk = denied && !redirect ? block : warn;
                risk('route_access', row, path + 'の到達性に影響します', '管理者、ログイン、フォーム送信、REST、定期処理の正常な通信が通るか確認してください。');
            }
            if (name === 'limit_req' || name === 'limit_conn') {
                warn('limit_zone', row, '制限の共有領域としきい値は未確認です', '上位の領域定義、実際のクライアント識別、通常時の負荷と拒否時の応答を確認してください。');
            }
            if (name === 'try_files' && highImpact.has(path) && /^=(?:4|5)\d{2}$/.test(args[args.length - 1])) {
                block('route_fallback', row, '動的な経路でエラー応答になる可能性があります', '実ファイルのない公開ページや REST への振り分けを確認してください。');
            }
            if (name === 'fastcgi_pass' || name === 'proxy_pass') {
                if (path === 'アップロード' || path === '機密ファイル') block('unsafe_execution', row, '非公開ファイルを転送する可能性があります', 'アップロード先での実行や機密ファイルの取得を防いでください。');
                else if (name === 'fastcgi_pass') warn('php_execution', row, '実行対象のファイルを確認してください', '実在する許可済みのスクリプトに限定し、アップロード先の実行を拒否してください。');
                if (changed || arg.includes('$')) block('upstream_change', row, '転送先を照合できません', '変更された転送先や変数を使う転送先が、対象サイトのオリジンに限定されるか確認してください。');
            }
            if (path === '機密ファイル' && ((name === 'allow' && arg === 'all') || ['alias', 'root', 'try_files'].includes(name))) {
                block('secret_access', row, '機密ファイルの公開を確認してください', '設定ファイルと認証情報の取得を拒否してください。');
            }
            if (name === 'autoindex' && arg === 'on') block('directory_listing', row, 'ディレクトリ一覧が公開されます', '公開を意図していないファイル名が見える場合があります。');
            if (name === 'set_real_ip_from' && ['0.0.0.0/0', '::/0'].includes(arg)) block('trusted_all', row, 'すべての送信元を信頼しています', '送信元の判定と制限には信頼できる中継元だけを使ってください。');
            if (name === 'access_log' && arg === 'off') warn('log_disabled', row, 'アクセス記録が無効です', 'この経路の異常を検知できなくなる可能性があります。');
            if (changed && (name === 'limit_req_dry_run' || name === 'limit_conn_dry_run') && arg === 'on') {
                warn('limit_dry_run', row, '制限は観測専用です', '超過を記録しても拒否は行いません。適用する経路と移行時期を確認してください。');
            }
            if (name === 'access_log' && changed && arg !== 'off') warn('log_change', row, 'アクセス記録の出力が変わります', 'サイト専用の出力先、保存期間、個人情報の除外を確認してください。');
            if (name === 'add_header_inherit' && arg === 'off') block('header_off', row, 'ヘッダーの継承が無効です', '必要な保護ヘッダーが子の応答から失われないか確認してください。');
            if (changed && ((['auth_basic', 'auth_request'].includes(name) && arg === 'off') ||
                (name === 'satisfy' && arg === 'any') || (name === 'allow' && arg === 'all'))) {
                block('access_weakened', row, 'アクセス制限が緩む可能性があります', '認証が必要な経路とアクセス制御の適用順を確認してください。');
            }
            if (['fastcgi_ignore_headers', 'proxy_ignore_headers'].includes(name) &&
                args.some(x => ['set-cookie', 'cache-control', 'vary'].includes(x.toLowerCase()))) {
                block('cache_override', row, 'キャッシュの保護指定が無視されます', '個人向けの応答を共有しないよう、配信元の除外指定を尊重してください。');
            }
        }
        inspectScope(tree.root, new Map(), report);
    }

    function analyze(current, candidate, expectedHost) {
        const findings = [], seen = new Set(), ids = new Map();
        let diff = {changes: [], summary: {added: 0, removed: 0}};
        function report(severity, code, line, title, detail) {
            const key = severity + ':' + code + ':' + line;
            if (seen.has(key)) return;
            seen.add(key);
            findings.push({severity, code, line, title, detail});
        }
        report('info', 'static_only', 1, '静的検査の範囲', '差分は設定文単位で値を伏せています。完全な構文検証や動作保証はできません。隔離環境で構文試験と疎通確認を行ってください。');
        function read(text, previous) {
            try { return parse(text, ids); }
            catch (error) {
                const line = Number.isInteger(error?.line) ? error.line : 1;
                const limit = error?.reason === 'limit';
                report('block', limit ? 'input_limit' : 'syntax', line,
                    (previous ? '現行設定' : '候補設定') + (limit ? 'が解析上限を超えました' : 'を解析できません'),
                    limit ? '文字数、行数、設定数、入れ子の深さを確認してください。' : '引用符、区切り、ブロックの対応を確認してください。');
                return null;
            }
        }
        const before = read(current, true), after = read(candidate, false);
        if (before && after) {
            diff = compare(before.rows, after.rows);
            for (const row of before.rows) {
                if (row.same) continue;
                const arg = row.args[0] || '';
                if ((['deny', 'limit_req', 'limit_conn', 'internal', 'proxy_cache_bypass', 'fastcgi_cache_bypass', 'proxy_no_cache', 'fastcgi_no_cache'].includes(row.name)) ||
                    (['auth_basic', 'auth_request'].includes(row.name) && arg !== 'off') ||
                    (row.name === 'return' && ['401', '403', '404', '444'].includes(arg)) ||
                    (row.name === 'add_header' && protectedHeaders.has(arg.toLowerCase()))) {
                    report('block', 'protection_removed', row.line, '既存の保護設定が削除または変更されます', '現行設定の該当行について、適用範囲と代替の保護が維持されているか確認してください。');
                }
                if (row.name === 'access_log' || row.name === 'include' || row.name === 'listen') {
                    report('warn', 'dependency_removed', row.line, '既存の設定が削除または変更されます', '待受先、ログや読み込み先の欠落がないか現行設定と照合してください。');
                }
            }
            if (diff.summary.added + diff.summary.removed > MAX_CHANGES) {
                report('warn', 'diff_limit', 1, '差分の表示を省略しました', '変更数は全体の件数です。表示は最初の200件までです。');
            }
        }
        const host = literalHost(expectedHost);
        if (before) boundary(before, host, true, report);
        if (after) {
            boundary(after, host, false, report);
            inspect(after, report);
        }
        const rank = {block: 0, warn: 1, info: 2};
        findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.line - b.line);
        if (findings.length > MAX_FINDINGS) {
            const note = findings.find(f => f.code === 'static_only');
            // Keep one example of every blocking condition before showing duplicates.
            const first = new Set(), priority = [], repeat = [];
            for (const finding of findings) {
                if (finding === note) continue;
                const key = finding.severity + ':' + finding.code;
                (first.has(key) ? repeat : priority).push(finding);
                first.add(key);
            }
            const shown = priority.concat(repeat).sort((a, b) => rank[a.severity] - rank[b.severity]);
            findings.length = 0;
            findings.push(...shown.slice(0, MAX_FINDINGS - 2));
            findings.push({severity: 'warn', code: 'finding_limit', line: 1, title: '所見の一部を省略しました', detail: '重大な所見を優先して表示しています。設定を分けて確認してください。'}, note);
        }
        return {findings, ...diff};
    }

    return {analyze};
});
