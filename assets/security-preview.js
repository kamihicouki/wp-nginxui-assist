(function () {
    'use strict';
    const TEXTAREA_MAX = 65536;
    const byId = id => document.getElementById(id);
    const model = window.WPCTLSecurityModel;
    const item = (tag, value, className) => {
        const node = document.createElement(tag);
        node.textContent = value;
        if (className) node.className = className;
        return node;
    };
    const badge = (id, level, text) => byId(id).replaceChildren(item('p', text, 'notice ' + level));
    const tabs = document.querySelectorAll('[data-tab]');
    function openTab(tab) {
        tabs.forEach(button => {
            const active = button.dataset.tab === tab;
            byId(button.dataset.tab).hidden = !active;
            button.setAttribute('aria-pressed', String(active));
            if (active) button.focus();
        });
    }
    tabs.forEach(button => button.addEventListener('click', () => openTab(button.dataset.tab)));
    byId('to-recovery').addEventListener('click', () => openTab('recovery'));

    let liveSnapshot = null;

    function clearSimulation() {
        byId('events').replaceChildren();
        byId('simulation').replaceChildren();
    }
    function reset() {
        clearSimulation();
        byId('review').hidden = true;
        byId('result').replaceChildren();
        byId('findings').replaceChildren();
        byId('changes').replaceChildren();
        byId('changes-title').parentElement.open = false;
        byId('changes-title').textContent = '差分';
    }
    // include 展開サマリーの件数を正規化する（unexpanded が内訳合計のとき二重計上しない）。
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
        if (!liveSnapshot || byId('sample').value !== 'live_snapshot') {
            box.hidden = true;
            box.replaceChildren();
            return;
        }
        const {shortRev, length, includes, globalRefs, warnings} = liveSnapshot;
        const counts = includeCounts(includes);
        const incOk = counts.ok;
        const incDenied = counts.denied;
        const incCycle = counts.cycle;
        const incLimit = counts.limit;
        const incMissing = counts.missing;
        const unexpandedTotal = counts.unexpanded;

        const bar = item('p', '', 'snapshot-summary');
        bar.append(
            item('span', '版: ' + (shortRev || '未取得'), 'meta-pill'),
            item('span', '全文: ' + length.toLocaleString('ja-JP') + ' 文字', 'meta-pill'),
            item('span', 'include 展開済: ' + incOk + ' 件', 'meta-pill'),
            item('span', '未展開・拒否: ' + unexpandedTotal + ' 件', unexpandedTotal > 0 ? 'meta-pill is-warn' : 'meta-pill')
        );
        const nodes = [bar];

        if (length > TEXTAREA_MAX) {
            nodes.push(item(
                'p',
                'この実設定は ' + length.toLocaleString('ja-JP') + ' 文字のため手入力欄の上限（65,536 文字）を超えています。編集・再比較には縮小抜粋を使ってください。診断ボタンではメモリ上の全文を切り詰めなしで解析します。',
                'notice warn'
            ));
        }

        if (unexpandedTotal > 0) {
            nodes.push(item(
                'p',
                '注意: 未展開または拒否された include が ' + unexpandedTotal + ' 件あります（拒否 ' + incDenied + ' / 循環 ' + incCycle + ' / 上限 ' + incLimit + ' / 不在 ' + incMissing + '）。完全な境界確認はできません。',
                'notice warn'
            ));
        }

        if (Array.isArray(includes?.items) && includes.items.length > 0) {
            const det = document.createElement('details');
            det.append(item('summary', 'include 展開一覧（匿名 ID・' + includes.items.length + ' 件）'));
            const list = document.createElement('ul');
            for (const entry of includes.items) {
                const label = String(entry.id || '') + ' [' + String(entry.status || 'unknown') + '] (' + String(entry.scope || 'site') + ')';
                list.append(item('li', label));
            }
            det.append(list);
            nodes.push(det);
        }

        if (Array.isArray(globalRefs) && globalRefs.length > 0) {
            const det = document.createElement('details');
            det.className = 'global-refs';
            det.append(item('summary', 'conf.d/ グローバル参照（別枠・サイト本体には非結合・' + globalRefs.length + ' 件）'));
            const list = document.createElement('ul');
            for (const ref of globalRefs) {
                const lenText = Number.isInteger(ref.length) ? ' / ' + ref.length.toLocaleString('ja-JP') + ' 文字' : '';
                list.append(item('li', String(ref.id || '') + ' [' + String(ref.status || 'unknown') + ']' + lenText));
            }
            det.append(list);
            nodes.push(det);
        }

        if (Array.isArray(warnings) && warnings.length > 0) {
            nodes.push(item('p', '秘匿化時の注意: ' + warnings.map(String).join(' / '), 'meta-note'));
        }

        box.replaceChildren(...nodes);
        box.hidden = false;
    }

    function applyLiveSnapshot() {
        if (!liveSnapshot) return;
        byId('host').value = liveSnapshot.host || '';
        // 65,536 文字超の場合は手入力欄を切り詰めデータで埋めず、メモリ上の全文で直接診断する。
        const text = liveSnapshot.length > TEXTAREA_MAX ? '' : liveSnapshot.redacted;
        byId('current').value = text;
        byId('candidate').value = text;
        renderSnapshotMeta();
    }

    function sample(mode) {
        reset();
        if (mode === 'live_snapshot' && liveSnapshot) {
            applyLiveSnapshot();
            return;
        }
        renderSnapshotMeta();
        if (mode === 'custom') return;
        const base = [
            'server {', '    listen 443 ssl;', '    server_name example.test;',
            '    location / {', '        try_files $uri $uri/ /index.php?$args;', '    }', '}'
        ].join('\n');
        const header = '    add_header X-Content-Type-Options nosniff always;\n';
        const normal = base.replace('    location', header + '    location');
        const variants = {
            normal,
            lockout: base.replace('    location', '    location /wp-admin/ { deny all; }\n' +
                '    location = /wp-admin/admin-ajax.php { return 403; }\n    location'),
            inherit: normal.replace('        try_files', '        add_header X-Lab preview;\n        try_files'),
            boundary: base.replace('example.test', 'example.test other.test'),
            context: base.replace('    location', '    limit_req_zone $binary_remote_addr zone=sample:1m rate=2r/s;\n    location')
        };
        byId('host').value = 'example.test';
        byId('current').value = mode === 'inherit' ? normal : base;
        byId('candidate').value = variants[mode];
    }
    const fields = ['host', 'current', 'candidate'];
    fields.forEach(id => byId(id).addEventListener('input', () => {
        byId('sample').value = 'custom';
        renderSnapshotMeta();
        reset();
    }));
    byId('sample').addEventListener('change', event => sample(event.target.value));
    byId('clear').addEventListener('click', () => {
        sample('custom');
        byId('sample').value = 'custom';
        renderSnapshotMeta();
        fields.forEach(id => { byId(id).value = ''; });
        byId('host').focus();
    });

    function inspect() {
        reset();
        const isLiveSnapshot = byId('sample').value === 'live_snapshot' && Boolean(liveSnapshot);
        const host = isLiveSnapshot ? (liveSnapshot.host || byId('host').value) : byId('host').value;
        const current = isLiveSnapshot ? liveSnapshot.redacted : byId('current').value;
        const candidate = isLiveSnapshot ? liveSnapshot.redacted : byId('candidate').value;
        if (!host.trim() || !current.trim() || !candidate.trim()) {
            badge('result', 'block', '対象ホスト、現行の設定、変更候補のすべてが必要です。');
            return true;
        }
        const report = window.WPCTLSecurityAnalysis.analyze(current, candidate, host.trim());
        const {added, removed} = report.summary;
        const blocked = report.findings.some(f => f.severity === 'block');
        const warn = report.findings.some(f => f.severity === 'warn');
        const same = !added && !removed;
        if (blocked) {
            badge('result', 'block', isLiveSnapshot && same
                ? '単体実設定診断: 重大な所見あり ・ 実環境への反映は不可'
                : '重大な所見あり ・ 仮適用の模擬も停止します');
        } else if (same && isLiveSnapshot) {
            badge('result', warn ? 'warn' : 'info', warn
                ? '単体実設定診断: 確認が必要な項目あり ・ 実環境への反映は不可'
                : '単体実設定診断: 検査範囲で重大な所見なし ・ 実環境への反映は不可');
        } else if (same) {
            badge('result', 'warn', '比較できる変更がありません。候補を見直してください。');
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
        if (isLiveSnapshot && liveSnapshot.includes) {
            const counts = includeCounts(liveSnapshot.includes);
            if (counts.unexpanded > 0) {
                const card = item('article', '', 'warn');
                card.append(
                    item('strong', '要確認　未展開または拒否された include があります'),
                    item('p', '展開済み ' + counts.ok + ' 件／未展開・拒否 ' + counts.unexpanded + ' 件です。外部ファイルをすべて確認できていないため、結果だけで安全と断定しないでください。')
                );
                byId('findings').append(card);
            }
        }
        const omitted = added + removed > report.changes.length;
        byId('changes-title').textContent = '差分（値は非表示）　追加 ' + added + ' ／ 削除 ' + removed +
            (omitted ? ' ・ 一部のみ表示' : '');
        for (const change of report.changes) {
            const source = change.kind === 'add' ? '＋ 候補 ' : '− 現行 ';
            byId('changes').append(item('li', source + change.line + ' 行目　' + change.text));
        }
        byId('review').hidden = false;
        return blocked || same;
    }
    byId('inspect').addEventListener('click', inspect);
    ['ttl', 'outcome'].forEach(id => byId(id).addEventListener('input', clearSimulation));
    byId('simulate').addEventListener('click', () => {
        if (inspect()) {
            badge('simulation', 'block', '模擬開始不可 ・ 「変更の診断」で入力と所見を確認してください。');
            return;
        }
        const result = model.simulate({outcome: byId('outcome').value, ttl: byId('ttl').valueAsNumber, blocked: false});
        badge('simulation', result.state === 'confirmed' ? 'info' : 'warn', result.label);
        for (const event of result.events) {
            byId('events').append(item('li', '+' + event.at + '秒　' + event.text));
        }
    });
    byId('metrics').addEventListener('input', () => {
        byId('advice').replaceChildren();
        byId('signal-result').replaceChildren();
    });
    byId('analyze').addEventListener('click', () => {
        const values = {};
        byId('metrics').querySelectorAll('input').forEach(input => { values[input.id] = input.valueAsNumber; });
        const result = model.traffic(values);
        badge('signal-result', result.level === 'normal' ? 'info' : 'warn', result.label);
        byId('advice').replaceChildren(...result.advice.map(text => item('li', text)));
    });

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
                public: '公開ページ (public)',
                wp_login: 'ログイン (wp_login)',
                wp_admin: '管理画面 (wp_admin)',
                rest_api: 'REST API (rest_api)',
                forms_ajax: 'フォーム/AJAX (forms_ajax)',
                webhook: 'Webhook (webhook)',
                wp_cron: '定期処理 (wp_cron)',
                static_assets: '静的資源 (static_assets)',
                secret_probe: '機密探査 (secret_probe)',
                other: 'その他 (other)'
            };
            const routeRows = Object.entries(extended.routes).map(([k, v]) => [
                routeLabels[k] || k, v.baseline, v.current, v.post
            ]);
            const statusLabels = {
                s2xx: '2xx', s3xx: '3xx', s401_403: '401/403', s404: '404',
                s429: '429', s4xx_other: '4xx その他', s502_504: '502/504', s5xx_other: '5xx その他'
            };
            const statusRows = Object.entries(extended.status).map(([k, v]) => [statusLabels[k] || k, v]);
            const grid = item('div', '', 'metrics-tables');
            grid.append(
                buildTable('経路別サマリー（匿名集計）', ['経路カテゴリ', '直前', '現在', 'POST'], routeRows),
                buildTable('ステータス別サマリー', ['区分', '件数'], statusRows)
            );
            nodes.push(grid);
        }

        // limit_req_dry_run on 試算提案の折りたたみカード
        const propDetails = document.createElement('details');
        propDetails.className = 'dryrun-proposal';
        propDetails.append(item(
            'summary',
            'limit_req_dry_run on 試算提案（自動適用不可・' + proposalResult.proposals.length + ' 件）'
        ));
        if (proposalResult.blockedReasons.length > 0) {
            propDetails.append(item(
                'p',
                '注意・抑止理由: ' + proposalResult.blockedReasons.join(', ') + '（webhook・wp_admin は常に除外）',
                'notice warn'
            ));
        }
        if (proposalResult.proposals.length === 0) {
            propDetails.append(item(
                'p',
                '現時点では試算提案を生成していません（品質保留・上流障害による抑止、または閾値未満）。',
                'meta-note'
            ));
        } else {
            for (const prop of proposalResult.proposals) {
                const card = item('article', '', 'info');
                card.append(
                    item('strong', prop.routeCategory + ' ・ 推奨 rate=' + prop.suggestedRatePerMin + 'r/m / burst=' + prop.suggestedBurst + '（zoneContext: ' + prop.zoneContext + ' / dryRunRequired: true）'),
                    item('p', '提案 ID: ' + prop.proposalId + '（実環境への自動適用不可）'),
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

        // 上部ステータス欄を読取限定モードへ更新（実環境反映は常に不可）。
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
            liveSnapshot = {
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
            inspect();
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
            const safe = seed.handoff.authorization && seed.handoff.authorization.can_apply === false;
            byId('handoff-note').textContent = safe
                ? 'スキーマ: ' + String(seed.handoff.schema || 'wpctl_watchdog_handoff_v1') + ' ／ 権限: 読取・確認専用（can_apply: false）。外部送信機能は未接続です。'
                : '警告: 受け渡し契約の can_apply が false ではありません。Step 3 では実反映できません。';
            byId('handoff-json').textContent = JSON.stringify(seed.handoff, null, 2);
            byId('handoff-preview').hidden = false;
        }

        return usedSnapshot;
    }

    if (!applySeed()) {
        sample('normal');
    }
})();
