(function () {
    'use strict';

    const TEXTAREA_MAX = 65536;
    const DIFF_LINE_LIMIT = 360;
    const byId = id => document.getElementById(id);
    if (!byId('app')) return;
    const model = window.WPCTLSecurityModel;
    const analysisApi = window.WPCTLSecurityAnalysis;

    const MODE_CONFIG = {
        quick: {
            layout: 'floating',
            badge: 'プレビュー（案B）',
            title: 'Nginx 出力',
            desc: '初心者向け：コードを隠し、ON/OFF カードと右下のフローティングドックで静かに影響を確認します。',
            tierLabel: '簡易表示（コード・パス非表示）',
            configHint: '閲覧専用プレビュー'
        },
        standard: {
            layout: 'right',
            badge: '閲覧専用・編集ロック中（案A）',
            title: 'Nginx 出力インスペクター',
            desc: '中級者向け：左の操作と独立した右常駐パネルで、Diff・生成コンフィグ・所見・ログ根拠を閲覧できます。',
            tierLabel: '根拠サマリー表示',
            configHint: '閲覧専用（編集ロック中）'
        },
        advanced: {
            layout: 'bottom',
            badge: '直接編集連携（案C）',
            title: 'Nginx 出力ボトムドック',
            desc: '上級者向け：直接編集エディタと下部リサイズ可能なワイドドックで、左右比較 Diff・判定式・Watchdog 契約を確認します。',
            tierLabel: '詳細メタ・判定式表示',
            configHint: 'エディタとリアルタイム同期（直接編集は上部エディタで操作）'
        }
    };

    const DOCK_HEIGHT_PRESETS = {
        min: 44,
        sm: 200,
        md: 290,
        lg: 420
    };

    const TOGGLE_DEFS = [
        {
            id: 'secret_files',
            title: '機密ファイル保護',
            desc: '.env・.git・wp-config.php など外部から見えてはいけないファイルへのアクセスを拒否します。',
            block: 'location (機密ファイル)',
            markers: ['wp-config.php', '.env', 'secret_files', '機密ファイル'],
            defaultOn: true
        },
        {
            id: 'sec_headers',
            title: 'HTTP 保護ヘッダー',
            desc: 'MIME 誤認防止・埋め込み防止・リファラ制御の 3 つの基本保護ヘッダーを応答に付与します。',
            block: 'server { add_header }',
            markers: ['X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy', 'sec_headers'],
            defaultOn: true
        },
        {
            id: 'uploads_php',
            title: 'アップロード領域の PHP 実行禁止',
            desc: '画像や PDF の保存領域で意図しないスクリプトが実行されないよう遮断します。',
            block: 'location (uploads PHP)',
            markers: ['wp-content/uploads', 'uploads_php'],
            defaultOn: true
        },
        {
            id: 'login_limit',
            title: 'ログイン総当たり緩和（観測）',
            desc: '/wp-login.php への連続 POST を観測専用（limit_req_dry_run on）で記録し、誤遮断を防ぎつつ調査します。',
            block: 'location = /wp-login.php',
            markers: ['wp-login.php', 'wpctl_login_dryrun', 'login_limit'],
            defaultOn: false
        },
        {
            id: 'forms_limit',
            title: 'フォーム / AJAX 過負荷緩和（観測）',
            desc: 'admin-ajax.php の急増を観測専用で把握します。Webhook や正規送信を即座に止めません。',
            block: 'location = /wp-admin/admin-ajax.php',
            markers: ['admin-ajax.php', 'wpctl_forms_dryrun', 'forms_limit'],
            defaultOn: false
        },
        {
            id: 'admin_guard',
            title: '管理画面ロックアウト防止チェック',
            desc: '/wp-admin/・ログイン・REST・フォームの遮断がないか静的検査で常時見守ります。',
            block: 'guard (管理経路検査)',
            markers: ['wp-admin', 'admin_guard'],
            defaultOn: true
        }
    ];

    const PRESETS = {
        minimal: {secret_files: true, sec_headers: false, uploads_php: false, login_limit: false, forms_limit: false, admin_guard: true},
        standard: {secret_files: true, sec_headers: true, uploads_php: true, login_limit: false, forms_limit: false, admin_guard: true},
        strict: {secret_files: true, sec_headers: true, uploads_php: true, login_limit: true, forms_limit: true, admin_guard: true}
    };

    const state = {
        mode: 'quick',
        activeTab: 'compare',
        dockTab: 'diff',
        diffFilter: 'changes',
        diffStyle: 'split',
        dockSize: 'md',
        dockHeight: DOCK_HEIGHT_PRESETS.md,
        floatExpanded: false,
        activePreset: 'standard',
        focusedToggleId: null,
        toggles: {
            secret_files: true,
            sec_headers: true,
            uploads_php: true,
            login_limit: false,
            forms_limit: false,
            admin_guard: true
        },
        baselineToggles: {
            secret_files: false,
            sec_headers: false,
            uploads_php: false,
            login_limit: false,
            forms_limit: false,
            admin_guard: true
        },
        currentText: '',
        candidateText: '',
        host: 'example.test',
        lastReport: null,
        lastDiff: {rows: [], added: 0, removed: 0, fallback: false},
        lastMetricsResult: null,
        lastRawMetrics: null,
        lastHandoff: null,
        lastSimulation: null,
        liveSnapshot: null,
        editTimer: null
    };

    const item = (tag, value, className) => {
        const node = document.createElement(tag);
        if (value !== undefined && value !== null) node.textContent = String(value);
        if (className) node.className = className;
        return node;
    };

    const badge = (id, level, text) => {
        const el = byId(id);
        if (el) el.replaceChildren(item('p', text, 'sec-notice ' + level));
    };

    function sanitizeHost(value) {
        const cleaned = String(value || '').trim().toLowerCase();
        return /^[a-z0-9.-]{1,253}$/.test(cleaned) ? cleaned : 'example.test';
    }

    function buildConfigFromToggles(host, toggles) {
        const safeHost = sanitizeHost(host);
        const lines = [
            'server {',
            '    listen 443 ssl;',
            '    server_name ' + safeHost + ';'
        ];
        if (toggles.sec_headers) {
            lines.push(
                '    add_header X-Content-Type-Options nosniff always;',
                '    add_header X-Frame-Options SAMEORIGIN always;',
                '    add_header Referrer-Policy strict-origin-when-cross-origin always;'
            );
        }
        if (toggles.secret_files) {
            lines.push(
                '    location = /.env {',
                '        deny all;',
                '    }',
                '    location ^~ /.git/ {',
                '        deny all;',
                '    }',
                '    location = /wp-config.php {',
                '        deny all;',
                '    }'
            );
        }
        if (toggles.uploads_php) {
            lines.push(
                '    location ~* /wp-content/uploads/.*\\.php$ {',
                '        deny all;',
                '    }'
            );
        }
        if (toggles.login_limit) {
            lines.push(
                '    location = /wp-login.php {',
                '        limit_req_dry_run on;',
                '        try_files $uri /index.php?$args;',
                '    }'
            );
        }
        if (toggles.forms_limit) {
            lines.push(
                '    location = /wp-admin/admin-ajax.php {',
                '        limit_req_dry_run on;',
                '        try_files $uri /index.php?$args;',
                '    }'
            );
        }
        lines.push(
            '    location / {',
            '        try_files $uri $uri/ /index.php?$args;',
            '    }',
            '}'
        );
        return lines.join('\n');
    }

    function detectMatchingPreset(toggles) {
        for (const [name, cfg] of Object.entries(PRESETS)) {
            if (TOGGLE_DEFS.every(def => Boolean(toggles[def.id]) === Boolean(cfg[def.id]))) {
                return name;
            }
        }
        return 'custom';
    }

    function lineMatchesToggle(text, toggleId) {
        if (!toggleId || !text) return false;
        const def = TOGGLE_DEFS.find(t => t.id === toggleId);
        if (!def) return false;
        return def.markers.some(marker => text.includes(marker));
    }

    // LCS ベースの行単位 Diff エンジン（大規模入力時は凍結防止の簡易フォールバック）。
    function computeLineDiff(beforeText, afterText) {
        const a = String(beforeText || '').split('\n');
        const b = String(afterText || '').split('\n');
        if (beforeText === afterText) {
            return {
                rows: a.map((text, idx) => ({kind: 'ctx', oldLine: idx + 1, newLine: idx + 1, text})),
                added: 0,
                removed: 0,
                fallback: false
            };
        }
        if (a.length > DIFF_LINE_LIMIT || b.length > DIFF_LINE_LIMIT) {
            const rows = [];
            let added = 0;
            let removed = 0;
            const maxLen = Math.max(a.length, b.length);
            for (let i = 0; i < maxLen; i++) {
                if (i < a.length && i < b.length && a[i] === b[i]) {
                    rows.push({kind: 'ctx', oldLine: i + 1, newLine: i + 1, text: a[i]});
                } else {
                    if (i < a.length) {
                        rows.push({kind: 'del', oldLine: i + 1, newLine: null, text: a[i]});
                        removed++;
                    }
                    if (i < b.length) {
                        rows.push({kind: 'add', oldLine: null, newLine: i + 1, text: b[i]});
                        added++;
                    }
                }
            }
            return {rows, added, removed, fallback: true};
        }

        const n = a.length;
        const m = b.length;
        const dp = new Array(n + 1);
        for (let i = 0; i <= n; i++) dp[i] = new Int32Array(m + 1);
        for (let i = n - 1; i >= 0; i--) {
            const ai = a[i];
            const row = dp[i];
            const next = dp[i + 1];
            for (let j = m - 1; j >= 0; j--) {
                row[j] = ai === b[j] ? next[j + 1] + 1 : (next[j] >= row[j + 1] ? next[j] : row[j + 1]);
            }
        }
        const rows = [];
        let i = 0;
        let j = 0;
        let added = 0;
        let removed = 0;
        while (i < n || j < m) {
            if (i < n && j < m && a[i] === b[j]) {
                rows.push({kind: 'ctx', oldLine: i + 1, newLine: j + 1, text: a[i]});
                i++;
                j++;
            } else if (i < n && (j === m || dp[i + 1][j] >= dp[i][j + 1])) {
                rows.push({kind: 'del', oldLine: i + 1, newLine: null, text: a[i]});
                removed++;
                i++;
            } else {
                rows.push({kind: 'add', oldLine: null, newLine: j + 1, text: b[j]});
                added++;
                j++;
            }
        }
        return {rows, added, removed, fallback: false};
    }

    function countChangesForToggle(toggleId) {
        let added = 0;
        let removed = 0;
        for (const r of state.lastDiff.rows) {
            if (r.kind === 'ctx') continue;
            if (lineMatchesToggle(r.text, toggleId)) {
                if (r.kind === 'add') added++;
                else removed++;
            }
        }
        return {added, removed};
    }

    // モード切替（案B / 案A / 案C に1対1連動）
    function setMode(nextMode) {
        if (!MODE_CONFIG[nextMode]) return;
        state.mode = nextMode;
        const cfg = MODE_CONFIG[nextMode];
        const app = byId('app');
        const ws = byId('workspace');
        app.dataset.mode = nextMode;
        app.dataset.layout = cfg.layout;
        ws.dataset.mode = nextMode;
        ws.dataset.layout = cfg.layout;

        document.querySelectorAll('.mode-btn').forEach(btn => {
            btn.setAttribute('aria-pressed', String(btn.dataset.mode === nextMode));
        });
        byId('mode-desc').textContent = cfg.desc;
        byId('dock-mode-badge').textContent = cfg.badge;
        byId('dock-title').textContent = cfg.title;
        byId('signal-tier-badge').textContent = cfg.tierLabel;
        byId('dock-config-hint').textContent = cfg.configHint;

        // アドバンス以外で handoff サブタブが開いていたら diff へ戻す（モード切替時のみ）。
        if (nextMode !== 'advanced' && state.dockTab === 'handoff') {
            setDockTab('diff');
        }
        if (nextMode === 'advanced') {
            applyDockHeight(state.dockSize === 'min' ? 'min' : state.dockSize, state.dockHeight);
        }
        if (nextMode !== 'quick') {
            setFloatExpanded(false);
        }
        renderAllOutputs();
    }

    function setFloatExpanded(expanded) {
        state.floatExpanded = Boolean(expanded);
        byId('output-dock').classList.toggle('is-expanded', state.floatExpanded);
        byId('float-trigger').setAttribute('aria-expanded', String(state.floatExpanded));
    }

    function applyDockHeight(size, pxHeight) {
        state.dockSize = size;
        const app = byId('app');
        const ws = byId('workspace');
        app.dataset.dockSize = size;
        ws.dataset.dockSize = size;
        if (size !== 'min' && Number.isFinite(pxHeight)) {
            const maxH = Math.max(200, Math.min(580, Math.floor(window.innerHeight * 0.72)));
            const clamped = Math.max(150, Math.min(maxH, Math.round(pxHeight)));
            state.dockHeight = clamped;
            document.documentElement.style.setProperty('--dock-height', clamped + 'px');
            byId('app').style.setProperty('--dock-height', clamped + 'px');
        }
        document.querySelectorAll('.size-btn').forEach(btn => {
            btn.setAttribute('aria-pressed', String(btn.dataset.dockSize === size));
        });
    }

    function openTab(tab) {
        state.activeTab = tab;
        document.querySelectorAll('[data-tab]').forEach(btn => {
            const active = btn.dataset.tab === tab;
            byId(btn.dataset.tab).hidden = !active;
            btn.setAttribute('aria-pressed', String(active));
        });
    }

    function setDockTab(tab) {
        state.dockTab = tab;
        document.querySelectorAll('[data-dock-tab]').forEach(btn => {
            btn.setAttribute('aria-selected', String(btn.dataset.dockTab === tab));
        });
        document.querySelectorAll('[data-dock-pane]').forEach(pane => {
            pane.hidden = pane.dataset.dockPane !== tab;
        });
    }

    // 入力側の6トグルカード描画
    function renderToggleGrid() {
        const grid = byId('toggle-grid');
        const cards = TOGGLE_DEFS.map(def => {
            const isOn = Boolean(state.toggles[def.id]);
            const diffStats = countChangesForToggle(def.id);
            const changed = diffStats.added > 0 || diffStats.removed > 0 || isOn !== Boolean(state.baselineToggles[def.id]);
            const card = item('div', '', 'toggle-card' + (isOn ? ' is-on' : '') + (changed ? ' is-changed' : '') + (state.focusedToggleId === def.id ? ' is-focused' : ''));

            const top = item('div', '', 'toggle-card-top');
            top.append(item('span', def.title, 'toggle-card-title'));

            const sw = item('button', '', 'toggle-switch');
            sw.type = 'button';
            sw.setAttribute('aria-pressed', String(isOn));
            sw.setAttribute('aria-label', def.title + 'を' + (isOn ? 'オフ' : 'オン') + 'にする');
            sw.append(item('span', '', 'toggle-thumb'));
            sw.addEventListener('click', () => {
                state.toggles[def.id] = !state.toggles[def.id];
                state.focusedToggleId = def.id;
                state.activePreset = detectMatchingPreset(state.toggles);
                const generated = buildConfigFromToggles(byId('host').value, state.toggles);
                state.candidateText = generated;
                byId('candidate').value = generated;
                byId('sample').value = 'custom';
                renderSnapshotMeta();
                // 出力タブは切り替えず、スクロールも一切動かさずに静かに更新する。
                runDiagnostics({keepDockTab: true});
            });
            top.append(sw);
            card.append(top);
            card.append(item('p', def.desc, 'toggle-card-desc'));

            // スタンダード・アドバンスのみ影響ブロック名・差分バッジ・強調ボタンを表示
            const meta = item('div', '', 'toggle-card-meta tier-std');
            const left = item('span', def.block, 'toggle-block-tag');
            const right = item('div', '', 'inline-badges');
            if (diffStats.added > 0 || diffStats.removed > 0) {
                right.append(item('span', '+' + diffStats.added + ' / -' + diffStats.removed, 'toggle-diff-chip'));
            }
            const focusBtn = item('button', state.focusedToggleId === def.id ? '強調中' : '該当箇所を強調', 'focus-btn');
            focusBtn.type = 'button';
            focusBtn.addEventListener('click', () => {
                state.focusedToggleId = state.focusedToggleId === def.id ? null : def.id;
                renderToggleGrid();
                renderDockDiff();
            });
            right.append(focusBtn);
            meta.append(left, right);
            card.append(meta);
            return card;
        });
        grid.replaceChildren(...cards);

        document.querySelectorAll('.preset-btn').forEach(btn => {
            btn.setAttribute('aria-pressed', String(btn.dataset.preset === state.activePreset));
        });
    }

    function clearSimulation() {
        byId('events').replaceChildren();
        byId('simulation').replaceChildren();
    }

    function resetReview() {
        clearSimulation();
        byId('review').hidden = true;
        byId('result').replaceChildren();
        byId('findings').replaceChildren();
        byId('changes').replaceChildren();
        byId('changes-title').parentElement.open = false;
        byId('changes-title').textContent = '差分';
    }

    function includeCounts(includes) {
        const ok = Number.isInteger(includes?.ok) ? includes.ok : 0;
        const denied = Number.isInteger(includes?.denied) ? includes.denied : 0;
        const cycle = Number.isInteger(includes?.cycle) ? includes.cycle : 0;
        const limit = Number.isInteger(includes?.limit) ? includes.limit : 0;
        const missing = Number.isInteger(includes?.missing) ? includes.missing : 0;
        const unexpandedField = Number.isInteger(includes?.unexpanded) ? includes.unexpanded : 0;
        const unexpanded = Math.max(unexpandedField, denied + cycle + limit + missing);
        return {ok, denied, cycle, limit, missing, unexpanded};
    }

    function renderSnapshotMeta() {
        const box = byId('snapshot-meta');
        const ls = state.liveSnapshot;
        if (!ls || byId('sample').value !== 'live_snapshot') {
            box.hidden = true;
            box.replaceChildren();
            return;
        }
        const counts = includeCounts(ls.includes);
        const bar = item('p', '', 'snapshot-summary');
        bar.append(
            item('span', '版: ' + (ls.shortRev || '未取得'), 'meta-pill'),
            item('span', '全文: ' + ls.length.toLocaleString('ja-JP') + ' 文字', 'meta-pill'),
            item('span', 'include 展開済: ' + counts.ok + ' 件', 'meta-pill'),
            item('span', '未展開・拒否: ' + counts.unexpanded + ' 件', counts.unexpanded > 0 ? 'meta-pill is-warn' : 'meta-pill')
        );
        const nodes = [bar];
        if (ls.length > TEXTAREA_MAX) {
            nodes.push(item('p', 'この実設定は ' + ls.length.toLocaleString('ja-JP') + ' 文字のため手入力欄の上限（65,536 文字）を超えています。診断時はメモリ上の全文を解析します。', 'sec-notice warn'));
        }
        if (counts.unexpanded > 0) {
            nodes.push(item('p', '注意: 未展開または拒否された include が ' + counts.unexpanded + ' 件あります（拒否 ' + counts.denied + ' / 循環 ' + counts.cycle + ' / 上限 ' + counts.limit + ' / 不在 ' + counts.missing + '）。', 'sec-notice warn'));
        }
        if (Array.isArray(ls.includes?.items) && ls.includes.items.length > 0) {
            const det = document.createElement('details');
            det.append(item('summary', 'include 展開一覧（匿名 ID・' + ls.includes.items.length + ' 件）'));
            const list = document.createElement('ul');
            for (const entry of ls.includes.items) {
                list.append(item('li', String(entry.id || '') + ' [' + String(entry.status || 'unknown') + '] (' + String(entry.scope || 'site') + ')'));
            }
            det.append(list);
            nodes.push(det);
        }
        if (Array.isArray(ls.globalRefs) && ls.globalRefs.length > 0) {
            const det = document.createElement('details');
            det.className = 'global-refs';
            det.append(item('summary', 'conf.d/ グローバル参照（別枠・' + ls.globalRefs.length + ' 件）'));
            const list = document.createElement('ul');
            for (const ref of ls.globalRefs) {
                const lenText = Number.isInteger(ref.length) ? ' / ' + ref.length.toLocaleString('ja-JP') + ' 文字' : '';
                list.append(item('li', String(ref.id || '') + ' [' + String(ref.status || 'unknown') + ']' + lenText));
            }
            det.append(list);
            nodes.push(det);
        }
        if (Array.isArray(ls.warnings) && ls.warnings.length > 0) {
            nodes.push(item('p', '秘匿化時の注意: ' + ls.warnings.map(String).join(' / '), 'meta-note'));
        }
        box.replaceChildren(...nodes);
        box.hidden = false;
    }

    function applyLiveSnapshot() {
        const ls = state.liveSnapshot;
        if (!ls) return;
        byId('host').value = ls.host || '';
        state.host = ls.host || '';
        const text = ls.length > TEXTAREA_MAX ? '' : ls.redacted;
        byId('current').value = text;
        byId('candidate').value = text;
        state.currentText = ls.redacted;
        state.candidateText = ls.redacted;
        renderSnapshotMeta();
    }

    function loadSample(mode) {
        resetReview();
        state.focusedToggleId = null;
        if (mode === 'live_snapshot' && state.liveSnapshot) {
            applyLiveSnapshot();
            runDiagnostics({keepDockTab: true});
            return;
        }
        renderSnapshotMeta();
        if (mode === 'custom') return;
        const host = 'example.test';
        const base = buildConfigFromToggles(host, state.baselineToggles);
        const variants = {
            normal: buildConfigFromToggles(host, PRESETS.standard),
            lockout: base.replace('    location / {', '    location /wp-admin/ { deny all; }\n    location = /wp-admin/admin-ajax.php { return 403; }\n    location / {'),
            inherit: buildConfigFromToggles(host, PRESETS.standard).replace('        try_files', '        add_header X-Lab preview;\n        try_files'),
            boundary: base.replace('example.test', 'example.test other.test'),
            context: base.replace('    location / {', '    limit_req_zone $binary_remote_addr zone=sample:1m rate=2r/s;\n    location / {')
        };
        byId('host').value = host;
        state.host = host;
        if (mode === 'normal') {
            state.toggles = {...PRESETS.standard};
            state.activePreset = 'standard';
        } else {
            state.toggles = {...state.baselineToggles};
            state.activePreset = 'custom';
        }
        const curText = mode === 'inherit' ? buildConfigFromToggles(host, PRESETS.standard) : base;
        const candText = variants[mode] || base;
        state.currentText = curText;
        state.candidateText = candText;
        byId('current').value = curText;
        byId('candidate').value = candText;
        runDiagnostics({keepDockTab: true});
    }

    function runDiagnostics() {
        const isLive = byId('sample').value === 'live_snapshot' && Boolean(state.liveSnapshot);
        const host = isLive ? (state.liveSnapshot.host || byId('host').value) : byId('host').value;
        const current = isLive ? state.liveSnapshot.redacted : byId('current').value;
        const candidate = isLive ? state.liveSnapshot.redacted : byId('candidate').value;
        state.host = host.trim() || 'example.test';
        state.currentText = current;
        state.candidateText = candidate;

        state.lastDiff = computeLineDiff(current, candidate);

        resetReview();
        if (!host.trim() || !current.trim() || !candidate.trim()) {
            state.lastReport = {findings: [{severity: 'block', code: 'missing_input', line: 1, title: '入力不足', detail: '対象ホスト、現行の設定、変更候補のすべてが必要です。'}], changes: [], summary: {added: 0, removed: 0}};
            badge('result', 'block', '対象ホスト、現行の設定、変更候補のすべてが必要です。');
            renderToggleGrid();
            renderAllOutputs();
            return true;
        }

        const report = analysisApi.analyze(current, candidate, host.trim());
        state.lastReport = report;
        const {added, removed} = report.summary;
        const blocked = report.findings.some(f => f.severity === 'block');
        const warn = report.findings.some(f => f.severity === 'warn');
        const same = !added && !removed;

        if (blocked) {
            badge('result', 'block', isLive && same
                ? '単体実設定診断: 重大な所見あり ・ 実環境への反映は不可'
                : '重大な所見あり ・ 仮適用の模擬も停止します');
        } else if (same && isLive) {
            badge('result', warn ? 'warn' : 'info', warn
                ? '単体実設定診断: 確認が必要な項目あり ・ 実環境への反映は不可'
                : '単体実設定診断: 検査範囲で重大な所見なし ・ 実環境への反映は不可');
        } else if (same) {
            badge('result', 'warn', '比較できる変更がありません。トグルまたは候補を見直してください。');
        } else if (warn) {
            badge('result', 'warn', '確認が必要な項目があります ・ 実環境への反映は不可');
        } else {
            badge('result', 'info', '検査範囲で重大な所見なし ・ 実環境への反映は不可');
        }

        const labels = {block: '停止', warn: '要確認', info: '補足'};
        for (const f of report.findings) {
            const card = item('article', '', f.severity);
            card.append(item('strong', labels[f.severity] + '　' + f.title),
                item('p', (f.severity === 'info' ? '' : f.line + ' 行目　') + f.detail));
            byId('findings').append(card);
        }
        if (isLive && state.liveSnapshot.includes) {
            const counts = includeCounts(state.liveSnapshot.includes);
            if (counts.unexpanded > 0) {
                const card = item('article', '', 'warn');
                card.append(
                    item('strong', '要確認　未展開または拒否された include があります'),
                    item('p', '展開済み ' + counts.ok + ' 件／未展開・拒否 ' + counts.unexpanded + ' 件です。')
                );
                byId('findings').append(card);
            }
        }
        const omitted = added + removed > report.changes.length;
        byId('changes-title').textContent = '差分（値は非表示）　追加 ' + added + ' ／ 削除 ' + removed + (omitted ? ' ・ 一部のみ表示' : '');
        for (const change of report.changes) {
            const source = change.kind === 'add' ? '＋ 候補 ' : '− 現行 ';
            byId('changes').append(item('li', source + change.line + ' 行目　' + change.text));
        }
        byId('review').hidden = false;

        renderToggleGrid();
        renderAllOutputs();
        return blocked || same;
    }

    function findingCounts() {
        const list = state.lastReport?.findings || [];
        return {
            block: list.filter(f => f.severity === 'block').length,
            warn: list.filter(f => f.severity === 'warn').length,
            info: list.filter(f => f.severity === 'info').length
        };
    }

    function renderAllOutputs() {
        const fc = findingCounts();
        const diff = state.lastDiff;
        const diffLabel = '+' + diff.added + ' / -' + diff.removed;
        const shortRev = state.liveSnapshot?.shortRev || '未取得';

        // ヘッダーメタ＆入力バッジ
        byId('meta-api').textContent = byId('status-api').textContent;
        byId('meta-watchdog').textContent = byId('status-watchdog').textContent;
        byId('meta-rev').textContent = shortRev;
        byId('meta-host').textContent = state.host;
        byId('meta-includes').textContent = state.liveSnapshot
            ? ('include 展開 ' + includeCounts(state.liveSnapshot.includes).ok + ' / 未展開 ' + includeCounts(state.liveSnapshot.includes).unexpanded)
            : '合成例';

        byId('dock-host-rev').textContent = state.host + ' ・ rev: ' + shortRev;
        byId('dock-diff-stat').textContent = diffLabel;
        byId('dock-block-stat').textContent = '停止 ' + fc.block;
        byId('dock-block-stat').className = 'dock-stat' + (fc.block > 0 ? ' is-risk' : '');
        byId('dock-warn-stat').textContent = '要確認 ' + fc.warn;
        byId('dock-warn-stat').className = 'dock-stat' + (fc.warn > 0 ? ' is-warn' : '');

        byId('input-change-pill').textContent = (diff.added === 0 && diff.removed === 0) ? '変更なし' : ('差分 ' + diffLabel);
        const riskPill = byId('input-risk-pill');
        if (fc.block > 0) {
            riskPill.textContent = '停止 ' + fc.block + ' 件';
            riskPill.className = 'pill is-block';
        } else if (fc.warn > 0) {
            riskPill.textContent = '要確認 ' + fc.warn + ' 件';
            riskPill.className = 'pill is-warn';
        } else {
            riskPill.textContent = '重大所見なし';
            riskPill.className = 'pill is-ok';
        }

        // 案B フローティングドック
        byId('float-diff-stat').textContent = diffLabel;
        byId('float-risk-stat').textContent = fc.block > 0 ? ('停止 ' + fc.block) : (fc.warn > 0 ? ('要確認 ' + fc.warn) : '重大なし');
        byId('float-risk-stat').className = 'dock-stat' + (fc.block > 0 ? ' is-risk' : (fc.warn > 0 ? ' is-warn' : ''));
        byId('float-dot').className = 'float-dot' + (fc.block > 0 ? ' is-block' : (fc.warn > 0 ? ' is-warn' : ''));
        byId('float-status-text').textContent = fc.block > 0
            ? ('停止すべき所見が ' + fc.block + ' 件あります。反映前に内容を確認してください。')
            : (diff.added === 0 && diff.removed === 0
                ? '現在の設定は現行と一致しています。'
                : ('合計 +' + diff.added + ' 行 / -' + diff.removed + ' 行の変更プレビューがあります（実反映は封印中）。'));
        const impactList = byId('float-impact-list');
        const impacts = TOGGLE_DEFS.filter(def => {
            const st = countChangesForToggle(def.id);
            return st.added > 0 || st.removed > 0 || Boolean(state.toggles[def.id]) !== Boolean(state.baselineToggles[def.id]);
        }).map(def => {
            const row = item('div', '', 'float-impact-item');
            const st = countChangesForToggle(def.id);
            row.append(
                item('span', def.title),
                item('span', state.toggles[def.id] ? 'ON' : 'OFF', 'pill' + (state.toggles[def.id] ? ' is-ok' : '')),
                item('span', st.added || st.removed ? ('+' + st.added + ' / -' + st.removed) : '変化確認', 'dock-hint')
            );
            return row;
        });
        if (impacts.length === 0) {
            impactList.replaceChildren(item('p', '変更のある設定項目はありません。', 'dock-hint'));
        } else {
            impactList.replaceChildren(...impacts);
        }

        renderDockDiff();
        renderDockConfig();
        renderDockFindings();
        renderDockEvidence();
        renderDockHandoff();
    }

    function renderDockDiff() {
        const view = byId('dock-diff-view');
        const focusLabel = byId('dock-focus-label');
        const focusedDef = TOGGLE_DEFS.find(t => t.id === state.focusedToggleId);
        focusLabel.textContent = focusedDef ? ('強調表示中: ' + focusedDef.title) : '';

        const allRows = state.lastDiff.rows;
        const rows = state.diffFilter === 'changes'
            ? allRows.filter(r => r.kind !== 'ctx')
            : allRows;

        document.querySelectorAll('[data-diff-filter]').forEach(btn => {
            btn.setAttribute('aria-pressed', String(btn.dataset.diffFilter === state.diffFilter));
        });
        document.querySelectorAll('[data-diff-style]').forEach(btn => {
            btn.setAttribute('aria-pressed', String(btn.dataset.diffStyle === state.diffStyle));
        });

        if (rows.length === 0) {
            view.replaceChildren(item('p', state.diffFilter === 'changes' ? '差分はありません。「全文」に切り替えると現在の構成を確認できます。' : '表示できる設定がありません。', 'diff-empty-note'));
            return;
        }

        const useSplit = state.mode === 'advanced' && state.diffStyle === 'split';
        if (useSplit) {
            const table = document.createElement('table');
            table.className = 'split-table';
            const thead = document.createElement('thead');
            const htr = document.createElement('tr');
            ['行', '現行の設定', '行', '変更候補'].forEach(t => htr.append(item('th', t)));
            thead.append(htr);
            const tbody = document.createElement('tbody');

            // 連続する del / add を左右ペアに整列
            for (let idx = 0; idx < rows.length; idx++) {
                const r = rows[idx];
                const tr = document.createElement('tr');
                const next = rows[idx + 1];
                if (r.kind === 'ctx') {
                    const f = lineMatchesToggle(r.text, state.focusedToggleId);
                    tr.append(
                        item('td', r.oldLine, 'ln'),
                        item('td', r.text, f ? 'cell-focus' : ''),
                        item('td', r.newLine, 'ln'),
                        item('td', r.text, f ? 'cell-focus' : '')
                    );
                } else if (r.kind === 'del' && next && next.kind === 'add') {
                    const fL = lineMatchesToggle(r.text, state.focusedToggleId);
                    const fR = lineMatchesToggle(next.text, state.focusedToggleId);
                    tr.append(
                        item('td', r.oldLine, 'ln'),
                        item('td', r.text, 'cell-del' + (fL ? ' cell-focus' : '')),
                        item('td', next.newLine, 'ln'),
                        item('td', next.text, 'cell-add' + (fR ? ' cell-focus' : ''))
                    );
                    idx++;
                } else if (r.kind === 'del') {
                    const f = lineMatchesToggle(r.text, state.focusedToggleId);
                    tr.append(
                        item('td', r.oldLine, 'ln'),
                        item('td', r.text, 'cell-del' + (f ? ' cell-focus' : '')),
                        item('td', '', 'ln'),
                        item('td', '', 'cell-empty')
                    );
                } else {
                    const f = lineMatchesToggle(r.text, state.focusedToggleId);
                    tr.append(
                        item('td', '', 'ln'),
                        item('td', '', 'cell-empty'),
                        item('td', r.newLine, 'ln'),
                        item('td', r.text, 'cell-add' + (f ? ' cell-focus' : ''))
                    );
                }
                tbody.append(tr);
            }
            table.append(thead, tbody);
            view.replaceChildren(table);
            return;
        }

        // Unified Diff
        const table = document.createElement('table');
        table.className = 'diff-table';
        const tbody = document.createElement('tbody');
        for (const r of rows) {
            const focused = lineMatchesToggle(r.text, state.focusedToggleId);
            const cls = 'diff-row ' + (r.kind === 'add' ? 'diff-add' : (r.kind === 'del' ? 'diff-del' : 'diff-ctx')) + (focused ? ' diff-focus' : '');
            const tr = item('tr', '', cls);
            const sig = r.kind === 'add' ? '+' : (r.kind === 'del' ? '-' : ' ');
            tr.append(
                item('td', r.oldLine ?? '', 'ln'),
                item('td', r.newLine ?? '', 'ln'),
                item('td', sig, 'sig'),
                item('td', r.text, 'code')
            );
            tbody.append(tr);
        }
        table.append(tbody);
        view.replaceChildren(table);
    }

    function renderDockConfig() {
        const view = byId('dock-config-view');
        const lines = String(state.candidateText || '').split('\n');
        const table = document.createElement('table');
        table.className = 'diff-table';
        const tbody = document.createElement('tbody');
        lines.forEach((line, idx) => {
            const focused = lineMatchesToggle(line, state.focusedToggleId);
            const tr = item('tr', '', 'diff-row' + (focused ? ' diff-focus' : ''));
            tr.append(item('td', idx + 1, 'ln'), item('td', line, 'code'));
            tbody.append(tr);
        });
        table.append(tbody);
        view.replaceChildren(table);
    }

    function renderDockFindings() {
        const summary = byId('dock-findings-summary');
        const list = byId('dock-findings-list');
        const report = state.lastReport;
        const fc = findingCounts();
        summary.replaceChildren(
            item('span', '停止 ' + fc.block + ' 件', 'pill' + (fc.block > 0 ? ' is-block' : ' is-ok')),
            item('span', '要確認 ' + fc.warn + ' 件', 'pill' + (fc.warn > 0 ? ' is-warn' : '')),
            item('span', '補足 ' + fc.info + ' 件', 'pill')
        );
        const labels = {block: '停止', warn: '要確認', info: '補足'};
        const cards = (report?.findings || []).map(f => {
            const card = item('article', '', f.severity);
            card.append(
                item('strong', labels[f.severity] + '　' + f.title),
                item('p', (f.severity === 'info' ? '' : f.line + ' 行目　') + f.detail)
            );
            return card;
        });
        list.replaceChildren(...(cards.length ? cards : [item('p', 'まだ診断結果がありません。', 'dock-hint')]));

        const changes = report?.changes || [];
        const added = report?.summary?.added || 0;
        const removed = report?.summary?.removed || 0;
        byId('dock-struct-title').textContent = '値を伏せた構造差分（追加 ' + added + ' ／ 削除 ' + removed + '）';
        byId('dock-struct-list').replaceChildren(...changes.map(c => item('li', (c.kind === 'add' ? '＋ 候補 ' : '− 現行 ') + c.line + ' 行目　' + c.text)));
    }

    function readMetricValues() {
        const values = {};
        byId('metrics').querySelectorAll('input').forEach(input => {
            values[input.id] = input.valueAsNumber;
        });
        return values;
    }

    function renderSignalInsights() {
        const values = readMetricValues();
        const result = model.traffic(values);
        state.lastMetricsResult = result;

        // クイック用 KPI
        const kpis = byId('quick-signal-kpis');
        const ratio = values.baseline > 0 ? (values.requests / values.baseline).toFixed(1) + '倍' : '―';
        kpis.replaceChildren(
            makeMiniKpi('状態判定', result.label),
            makeMiniKpi('直前比', ratio),
            makeMiniKpi('ログイン失敗', Number.isFinite(values.loginFailures) ? values.loginFailures + ' 件' : '―'),
            makeMiniKpi('サーバー 5xx', Number.isFinite(values.errors) ? values.errors + ' 件' : '―')
        );
        byId('quick-signal-text').textContent = result.advice[0] || '集計値を確認しました。';

        // スタンダード・アドバンス用 根拠メタ & バー
        const meta = byId('signal-evidence-meta');
        const adapterText = state.lastRawMetrics?.adapter || '手動入力（合成集計）';
        const windowEndText = state.lastRawMetrics?.windowEnd || '手動実行（時刻未指定）';
        const realIpText = state.lastRawMetrics?.quality ? (state.lastRawMetrics.quality.realIpTrusted ? '信頼済' : '未確認') : '未接続';
        meta.replaceChildren(
            makeMiniKpi('取得元アダプタ', adapterText),
            makeMiniKpi('窓終端時刻', windowEndText),
            makeMiniKpi('窓長さ / 遅延', (values.windowSeconds || 0) + 's / ' + (values.lagSeconds || 0) + 's'),
            makeMiniKpi('real_ip 信頼', realIpText)
        );

        const maxVal = Math.max(1, values.baseline || 0, values.requests || 0, values.loginFailures || 0, values.errors || 0);
        const bars = byId('signal-bars');
        bars.replaceChildren(
            makeBarRow('直前の総件数', values.baseline || 0, maxVal, ''),
            makeBarRow('現在の総件数', values.requests || 0, maxVal, result.level === 'high' ? 'is-block' : (result.level === 'watch' ? 'is-warn' : '')),
            makeBarRow('ログイン失敗', values.loginFailures || 0, maxVal, (values.loginFailures || 0) >= 10 ? 'is-warn' : ''),
            makeBarRow('5xx エラー', values.errors || 0, maxVal, (values.errors || 0) >= 5 ? 'is-block' : '')
        );

        renderDockEvidence();
    }

    function makeMiniKpi(label, val) {
        const box = item('div', '', 'kpi-mini');
        box.append(item('span', label), item('strong', val));
        return box;
    }

    function makeBarRow(label, value, maxVal, cls) {
        const row = item('div', '', 'bar-row');
        row.append(item('span', label));
        const track = item('div', '', 'bar-track');
        const fill = item('div', '', 'bar-fill' + (cls ? ' ' + cls : ''));
        const pct = Math.max(2, Math.min(100, Math.round((value / Math.max(1, maxVal)) * 100)));
        fill.setAttribute('data-pct', String(pct));
        track.append(fill);
        row.append(track, item('span', value.toLocaleString('ja-JP'), 'bar-val'));
        // CSP に抵触しないよう CSSOM で幅のみ設定
        fill.style.width = pct + '%';
        return row;
    }

    function renderDockEvidence() {
        const view = byId('dock-evidence-view');
        const values = readMetricValues();
        const result = state.lastMetricsResult || model.traffic(values);
        const nodes = [];
        const adapterText = state.lastRawMetrics?.adapter || '手動入力（合成集計）';
        const windowEndText = state.lastRawMetrics?.windowEnd || '手動実行';
        const grid = item('div', '', 'evidence-meta-grid');
        grid.append(
            makeMiniKpi('判定レベル', result.label),
            makeMiniKpi('取得元', adapterText),
            makeMiniKpi('窓終端', windowEndText),
            makeMiniKpi('窓 / 遅延', (values.windowSeconds || 0) + 's / ' + (values.lagSeconds || 0) + 's')
        );
        nodes.push(grid);

        if (state.mode === 'advanced') {
            const formula = [
                '【判定式（security-model.js 準拠）】',
                '・lagSeconds <= min(windowSeconds, 120) でないと判定保留',
                '・surge: requests >= baseline * 2 && (requests - baseline) >= 50',
                '・login: loginFailures >= 10 && loginFailures * 10 >= requests',
                '・server: errors >= 5 && errors * 20 >= requests',
                '・high: (requests >= baseline * 8 && inc >= 500) || (requests >= baseline * 4 && inc >= 200 && (login || server || concentrated))',
                '・個別 IP / URL / ログ原文は一切保持しません'
            ].join('\n');
            nodes.push(item('pre', formula, 'code-box'));
        }
        const ul = document.createElement('ul');
        for (const text of (result.advice || [])) ul.append(item('li', text));
        nodes.push(ul);
        view.replaceChildren(...nodes);
    }

    function renderDockHandoff() {
        const view = byId('dock-handoff-view');
        const nodes = [];
        const handoff = state.lastHandoff || {
            schema: 'wpctl_watchdog_handoff_v1',
            authorization: {mode: 'dry_run_only', can_apply: false},
            target_host: state.host,
            rev: state.liveSnapshot?.shortRev || null,
            static_diagnosis: {
                block_count: findingCounts().block,
                warn_count: findingCounts().warn
            },
            note: 'Step 4 独立 Watchdog 未接続（プレビュー契約）'
        };
        nodes.push(item('p', '権限モード: dry_run_only（can_apply: false）。外部送信・自動適用はできません。', 'meta-note'));
        nodes.push(item('pre', JSON.stringify(handoff, null, 2), 'code-box'));
        if (state.lastSimulation) {
            const simBox = item('div', '', 'snapshot-meta');
            simBox.append(item('strong', '最新の復旧シミュレーション: ' + state.lastSimulation.label));
            const ol = document.createElement('ol');
            for (const ev of state.lastSimulation.events) ol.append(item('li', '+' + ev.at + '秒　' + ev.text));
            simBox.append(ol);
            nodes.push(simBox);
        }
        view.replaceChildren(...nodes);
    }

    function buildTable(captionText, headers, rows) {
        const table = document.createElement('table');
        table.className = 'metrics-table';
        const caption = item('caption', captionText);
        const thead = document.createElement('thead');
        const headRow = document.createElement('tr');
        for (const h of headers) headRow.append(item('th', h));
        thead.append(headRow);
        const tbody = document.createElement('tbody');
        for (const cells of rows) {
            const tr = document.createElement('tr');
            cells.forEach((cell, idx) => tr.append(item(idx === 0 ? 'th' : 'td', String(cell))));
            tbody.append(tr);
        }
        table.append(caption, thead, tbody);
        return table;
    }

    function renderMetricsSeed(metrics) {
        state.lastRawMetrics = metrics;
        const summary = byId('metrics-summary');
        const extended = model.trafficExtended(metrics);
        const proposalResult = model.proposeDryRunLimit(metrics);
        const nodes = [];

        if (extended.core) {
            for (const [key, val] of Object.entries(extended.core)) {
                const input = byId(key);
                if (input) input.value = String(val);
            }
        }
        const header = item('p', '', 'snapshot-summary');
        header.append(
            item('span', 'アダプタ: ' + (extended.adapter || '不明'), 'meta-pill'),
            item('span', '窓終端: ' + (extended.windowEnd || '不明'), 'meta-pill'),
            item('span', 'real_ip 信頼: ' + (extended.realIpTrusted ? '確認済' : '未確認'), extended.realIpTrusted ? 'meta-pill' : 'meta-pill is-warn')
        );
        nodes.push(header);
        if (extended.guardrailDetails.length > 0) {
            const wrap = item('div', '', 'guardrail-list');
            for (const g of extended.guardrailDetails) {
                wrap.append(item('span', g.label + '（' + g.code + '）', g.code === 'upstream_outage' ? 'guardrail-chip is-block' : 'guardrail-chip'));
            }
            nodes.push(wrap);
        }
        if (extended.routes) {
            const routeLabels = {
                public: '公開ページ (public)', wp_login: 'ログイン (wp_login)', wp_admin: '管理画面 (wp_admin)',
                rest_api: 'REST API (rest_api)', forms_ajax: 'フォーム/AJAX (forms_ajax)', webhook: 'Webhook (webhook)',
                wp_cron: '定期処理 (wp_cron)', static_assets: '静的資源 (static_assets)', secret_probe: '機密探査 (secret_probe)', other: 'その他 (other)'
            };
            const routeRows = Object.entries(extended.routes).map(([k, v]) => [routeLabels[k] || k, v.baseline, v.current, v.post]);
            const statusLabels = {s2xx: '2xx', s3xx: '3xx', s401_403: '401/403', s404: '404', s429: '429', s4xx_other: '4xx その他', s502_504: '502/504', s5xx_other: '5xx その他'};
            const statusRows = Object.entries(extended.status).map(([k, v]) => [statusLabels[k] || k, v]);
            const grid = item('div', '', 'metrics-tables');
            grid.append(
                buildTable('経路別サマリー（匿名集計）', ['経路カテゴリ', '直前', '現在', 'POST'], routeRows),
                buildTable('ステータス別サマリー', ['区分', '件数'], statusRows)
            );
            nodes.push(grid);
        }
        const propDetails = document.createElement('details');
        propDetails.className = 'dryrun-proposal tier-adv';
        propDetails.append(item('summary', 'limit_req_dry_run on 試算提案（自動適用不可・' + proposalResult.proposals.length + ' 件）'));
        if (proposalResult.blockedReasons.length > 0) {
            propDetails.append(item('p', '注意・抑止理由: ' + proposalResult.blockedReasons.join(', ') + '（webhook・wp_admin は常に除外）', 'sec-notice warn'));
        }
        if (proposalResult.proposals.length === 0) {
            propDetails.append(item('p', '現時点では試算提案を生成していません。', 'meta-note'));
        } else {
            for (const prop of proposalResult.proposals) {
                const card = item('article', '', 'info');
                card.append(
                    item('strong', prop.routeCategory + ' ・ 推奨 rate=' + prop.suggestedRatePerMin + 'r/m / burst=' + prop.suggestedBurst),
                    item('p', '提案 ID: ' + prop.proposalId + '（自動適用不可）'),
                    item('pre', prop.snippet, 'code-box')
                );
                propDetails.append(card);
            }
        }
        const steps = document.createElement('ol');
        for (const step of proposalResult.verificationSteps) steps.append(item('li', step));
        propDetails.append(item('strong', '確認手順（必須 4 段階）'), steps);
        nodes.push(propDetails);

        summary.replaceChildren(...nodes);
        summary.hidden = false;
        badge('signal-result', extended.level === 'normal' ? 'info' : 'warn', extended.label);
        byId('advice').replaceChildren(...extended.advice.map(text => item('li', text)));
        state.lastMetricsResult = extended;
        renderSignalInsights();
    }

    // モーダル制御
    function openPreviewModal() {
        const fc = findingCounts();
        const banner = byId('modal-summary-banner');
        banner.className = 'sec-notice ' + (fc.block > 0 ? 'block' : (fc.warn > 0 ? 'warn' : 'info'));
        banner.textContent = fc.block > 0
            ? ('停止すべき所見が ' + fc.block + ' 件あります。この変更は仮適用もできません。')
            : (fc.warn > 0
                ? ('確認が必要な項目が ' + fc.warn + ' 件あります。内容と復元手順を確認してください。')
                : '静的検査の範囲で重大な所見は検出されていません（実環境反映は封印中）。');

        const routes = [
            {path: '/wp-admin/', key: '管理画面'},
            {path: '/wp-login.php', key: 'ログイン'},
            {path: '/wp-admin/admin-ajax.php', key: 'フォーム'},
            {path: '/wp-json/', key: 'REST'}
        ];
        const routeGrid = byId('modal-route-checks');
        const findings = state.lastReport?.findings || [];
        routeGrid.replaceChildren(...routes.map(r => {
            const hitBlock = findings.some(f => f.severity === 'block' && (f.title.includes(r.key) || f.detail.includes(r.key) || f.detail.includes(r.path)));
            const card = item('div', '', 'route-check-card ' + (hitBlock ? 'is-block' : 'is-ok'));
            card.append(item('strong', r.path), item('span', hitBlock ? '遮断・停止リスクあり' : '検査範囲で遮断なし'));
            return card;
        }));

        byId('modal-diff-summary').textContent = '追加 ' + state.lastDiff.added + ' 行 ／ 削除 ' + state.lastDiff.removed + ' 行（対象ホスト: ' + state.host + '）';
        const mList = byId('modal-findings-list');
        mList.replaceChildren(...findings.filter(f => f.severity !== 'info').slice(0, 6).map(f => {
            const c = item('article', '', f.severity);
            c.append(item('strong', f.title), item('p', f.line + ' 行目　' + f.detail));
            return c;
        }));

        byId('preview-modal').hidden = false;
    }

    function closePreviewModal() {
        byId('preview-modal').hidden = true;
    }

    function resetToBaseline() {
        state.focusedToggleId = null;
        if (state.liveSnapshot) {
            byId('sample').value = 'live_snapshot';
            applyLiveSnapshot();
            runDiagnostics();
            return;
        }
        state.toggles = {...state.baselineToggles};
        state.activePreset = detectMatchingPreset(state.toggles);
        const base = buildConfigFromToggles(byId('host').value, state.baselineToggles);
        state.currentText = base;
        state.candidateText = base;
        byId('current').value = base;
        byId('candidate').value = base;
        byId('sample').value = 'custom';
        renderSnapshotMeta();
        runDiagnostics();
    }

    function applySeed() {
        const seedNode = byId('wpctl-security-seed');
        if (!seedNode) return false;
        let seed;
        try {
            seed = JSON.parse(seedNode.textContent || '');
        } catch {
            badge('seed-error', 'block', 'シードデータの形式が不正なため、ドライラン合成例モードで起動しました。');
            byId('seed-error').hidden = false;
            return false;
        }
        if (!seed || typeof seed !== 'object' || seed.schema !== 'wpctl_security_seed_v1') {
            badge('seed-error', 'block', '未知のシードスキーマのため、ドライラン合成例モードで起動しました。');
            byId('seed-error').hidden = false;
            return false;
        }
        byId('status-api').textContent = '読取限定（GET のみ）';
        byId('status-watchdog').textContent = '未接続（Step 4 封印）';
        byId('status-rev').textContent = typeof seed.shortRev === 'string' && seed.shortRev ? seed.shortRev : '未取得';
        byId('status-apply').textContent = '不可';

        if (typeof seed.error === 'string' && seed.error) {
            badge('seed-error', 'warn', '実設定データの取得に失敗しました（エラーコード: ' + seed.error + '）。');
            byId('seed-error').hidden = false;
        }
        let usedSnapshot = false;
        if (seed.snapshot && typeof seed.snapshot === 'object' && typeof seed.snapshot.redacted === 'string') {
            state.liveSnapshot = {
                host: typeof seed.host === 'string' ? seed.host : '',
                redacted: seed.snapshot.redacted,
                length: Number.isInteger(seed.snapshot.length) ? seed.snapshot.length : seed.snapshot.redacted.length,
                warnings: Array.isArray(seed.snapshot.warnings) ? seed.snapshot.warnings : [],
                includes: seed.snapshot.includes && typeof seed.snapshot.includes === 'object' ? seed.snapshot.includes : {},
                globalRefs: Array.isArray(seed.snapshot.globalRefs) ? seed.snapshot.globalRefs : [],
                rev: typeof seed.rev === 'string' ? seed.rev : null,
                shortRev: typeof seed.shortRev === 'string' ? seed.shortRev : null,
                checkedAt: Number.isInteger(seed.checkedAt) ? seed.checkedAt : 0
            };
            const opt = document.createElement('option');
            opt.value = 'live_snapshot';
            opt.textContent = '取得済み実設定（秘匿化済み）';
            byId('sample').prepend(opt);
            byId('sample').value = 'live_snapshot';
            applyLiveSnapshot();
            runDiagnostics();
            usedSnapshot = true;
        }
        if (typeof seed.metricsError === 'string' && seed.metricsError) {
            badge('metrics-seed-error', 'warn', '匿名集計の取得に失敗しました（エラーコード: ' + seed.metricsError + '）。');
            byId('metrics-seed-error').hidden = false;
        }
        if (seed.metrics && typeof seed.metrics === 'object') {
            renderMetricsSeed(seed.metrics);
        }
        if (seed.handoff && typeof seed.handoff === 'object') {
            state.lastHandoff = seed.handoff;
            const safe = seed.handoff.authorization && seed.handoff.authorization.can_apply === false;
            byId('handoff-note').textContent = safe
                ? 'スキーマ: ' + String(seed.handoff.schema || 'wpctl_watchdog_handoff_v1') + ' ／ 権限: 読取・確認専用（can_apply: false）。'
                : '警告: 受け渡し契約の can_apply が false ではありません。';
            byId('handoff-json').textContent = JSON.stringify(seed.handoff, null, 2);
            byId('handoff-preview').hidden = false;
        }
        return usedSnapshot;
    }

    // イベント結線
    document.querySelectorAll('.mode-btn').forEach(btn => btn.addEventListener('click', () => setMode(btn.dataset.mode)));
    document.querySelectorAll('[data-tab]').forEach(btn => btn.addEventListener('click', () => openTab(btn.dataset.tab)));
    document.querySelectorAll('[data-dock-tab]').forEach(btn => btn.addEventListener('click', () => setDockTab(btn.dataset.dockTab)));
    byId('to-recovery').addEventListener('click', () => openTab('recovery'));

    document.querySelectorAll('.preset-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const p = PRESETS[btn.dataset.preset];
            if (!p) return;
            state.toggles = {...p};
            state.activePreset = btn.dataset.preset;
            state.focusedToggleId = null;
            const generated = buildConfigFromToggles(byId('host').value, state.toggles);
            state.candidateText = generated;
            byId('candidate').value = generated;
            byId('sample').value = 'custom';
            renderSnapshotMeta();
            runDiagnostics();
        });
    });

    byId('apply-toggles').addEventListener('click', () => {
        const generated = buildConfigFromToggles(byId('host').value, state.toggles);
        state.candidateText = generated;
        byId('candidate').value = generated;
        byId('sample').value = 'custom';
        renderSnapshotMeta();
        runDiagnostics();
    });

    byId('reset-baseline').addEventListener('click', resetToBaseline);
    byId('dock-reset-btn').addEventListener('click', resetToBaseline);

    ['host', 'current', 'candidate'].forEach(id => {
        byId(id).addEventListener('input', () => {
            byId('sample').value = 'custom';
            renderSnapshotMeta();
            clearTimeout(state.editTimer);
            state.editTimer = setTimeout(() => runDiagnostics(), 180);
        });
    });
    byId('sample').addEventListener('change', event => loadSample(event.target.value));
    byId('inspect').addEventListener('click', () => runDiagnostics());
    byId('clear').addEventListener('click', () => {
        byId('sample').value = 'custom';
        renderSnapshotMeta();
        ['host', 'current', 'candidate'].forEach(id => { byId(id).value = ''; });
        runDiagnostics();
    });

    document.querySelectorAll('[data-diff-filter]').forEach(btn => {
        btn.addEventListener('click', () => {
            state.diffFilter = btn.dataset.diffFilter;
            renderDockDiff();
        });
    });
    document.querySelectorAll('[data-diff-style]').forEach(btn => {
        btn.addEventListener('click', () => {
            state.diffStyle = btn.dataset.diffStyle;
            renderDockDiff();
        });
    });

    byId('copy-config-btn').addEventListener('click', async () => {
        const btn = byId('copy-config-btn');
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(state.candidateText || '');
                btn.textContent = 'コピー完了';
            } else {
                btn.textContent = '手動で選択してください';
            }
        } catch {
            btn.textContent = '手動で選択してください';
        }
        setTimeout(() => { btn.textContent = 'コンフィグをコピー'; }, 1600);
    });

    // 案B フローティングドック
    const floatTrigger = byId('float-trigger');
    floatTrigger.addEventListener('click', () => setFloatExpanded(!state.floatExpanded));
    floatTrigger.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setFloatExpanded(!state.floatExpanded);
        }
    });
    byId('dock-close-float').addEventListener('click', () => setFloatExpanded(false));
    byId('dock-pin-btn').addEventListener('click', () => setMode('standard'));
    byId('float-to-standard').addEventListener('click', () => setMode('standard'));

    // 案C ボトムドック 高さ切替 & ドラッグリサイズ
    document.querySelectorAll('.size-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const size = btn.dataset.dockSize;
            applyDockHeight(size, DOCK_HEIGHT_PRESETS[size]);
        });
    });

    const resizeHandle = byId('dock-resize-handle');
    let dragging = false;
    let startY = 0;
    let startH = DOCK_HEIGHT_PRESETS.md;
    resizeHandle.addEventListener('pointerdown', e => {
        if (state.mode !== 'advanced') return;
        dragging = true;
        startY = e.clientY;
        startH = state.dockSize === 'min' ? 180 : state.dockHeight;
        resizeHandle.setPointerCapture(e.pointerId);
    });
    resizeHandle.addEventListener('pointermove', e => {
        if (!dragging) return;
        const delta = startY - e.clientY;
        applyDockHeight('custom', startH + delta);
    });
    const stopDrag = () => { dragging = false; };
    resizeHandle.addEventListener('pointerup', stopDrag);
    resizeHandle.addEventListener('pointercancel', stopDrag);
    resizeHandle.addEventListener('keydown', e => {
        if (e.key === 'ArrowUp') {
            e.preventDefault();
            applyDockHeight('custom', state.dockHeight + 28);
        } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            applyDockHeight('custom', state.dockHeight - 28);
        }
    });

    // シミュレーション & 集計
    ['ttl', 'outcome'].forEach(id => byId(id).addEventListener('input', clearSimulation));
    byId('simulate').addEventListener('click', () => {
        if (runDiagnostics()) {
            badge('simulation', 'block', '模擬開始不可 ・ 「セキュリティ設定」で入力と所見を確認してください。');
            return;
        }
        const result = model.simulate({outcome: byId('outcome').value, ttl: byId('ttl').valueAsNumber, blocked: false});
        state.lastSimulation = result;
        badge('simulation', result.state === 'confirmed' ? 'info' : 'warn', result.label);
        byId('events').replaceChildren(...result.events.map(ev => item('li', '+' + ev.at + '秒　' + ev.text)));
        renderDockHandoff();
    });

    byId('metrics').addEventListener('input', () => {
        byId('advice').replaceChildren();
        byId('signal-result').replaceChildren();
        renderSignalInsights();
    });
    byId('analyze').addEventListener('click', () => {
        const values = readMetricValues();
        const result = model.traffic(values);
        state.lastMetricsResult = result;
        badge('signal-result', result.level === 'normal' ? 'info' : 'warn', result.label);
        byId('advice').replaceChildren(...result.advice.map(text => item('li', text)));
        renderSignalInsights();
    });
    byId('load-sample-metrics').addEventListener('click', () => {
        byId('windowSeconds').value = '60';
        byId('lagSeconds').value = '0';
        byId('baseline').value = '120';
        byId('requests').value = '650';
        byId('loginFailures').value = '110';
        byId('errors').value = '40';
        byId('clients').value = '190';
        const result = model.traffic(readMetricValues());
        state.lastMetricsResult = result;
        badge('signal-result', result.level === 'normal' ? 'info' : 'warn', result.label);
        byId('advice').replaceChildren(...result.advice.map(text => item('li', text)));
        renderSignalInsights();
    });

    // 安全チェックモーダル
    document.querySelectorAll('.open-preview-btn').forEach(btn => btn.addEventListener('click', openPreviewModal));
    byId('close-preview-modal').addEventListener('click', closePreviewModal);
    byId('modal-back-btn').addEventListener('click', closePreviewModal);
    byId('preview-modal').addEventListener('click', e => {
        if (e.target === byId('preview-modal')) closePreviewModal();
    });
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
            if (!byId('preview-modal').hidden) closePreviewModal();
            else if (state.floatExpanded) setFloatExpanded(false);
        }
    });

    // 初期化
    setMode('quick');
    if (!applySeed()) {
        loadSample('normal');
    }
    renderSignalInsights();
})();
