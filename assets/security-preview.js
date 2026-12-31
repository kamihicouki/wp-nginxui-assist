(function () {
    'use strict';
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
    function sample(mode) {
        reset();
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
        reset();
    }));
    byId('sample').addEventListener('change', event => sample(event.target.value));
    byId('clear').addEventListener('click', () => {
        sample('custom');
        byId('sample').value = 'custom';
        fields.forEach(id => { byId(id).value = ''; });
        byId('host').focus();
    });

    function inspect() {
        reset();
        const [host, current, candidate] = fields.map(id => byId(id).value);
        if (!host.trim() || !current.trim() || !candidate.trim()) {
            badge('result', 'block', '対象ホスト、現行の設定、変更候補のすべてが必要です。');
            return true;
        }
        const report = window.WPCTLSecurityAnalysis.analyze(current, candidate, host.trim());
        const {added, removed} = report.summary;
        const blocked = report.findings.some(f => f.severity === 'block');
        const warn = report.findings.some(f => f.severity === 'warn');
        const same = !added && !removed;
        if (blocked) badge('result', 'block', '重大な所見あり ・ 仮適用の模擬も停止します');
        else if (same) badge('result', 'warn', '比較できる変更がありません。候補を見直してください。');
        else if (warn) badge('result', 'warn', '確認が必要な項目があります ・ 実環境への反映は不可');
        else badge('result', 'info', '検査範囲で重大な所見なし ・ 実環境への反映は不可');
        const labels = {block: '停止', warn: '要確認', info: '補足'};
        for (const f of report.findings) {
            const card = item('article', '', f.severity);
            card.append(item('strong', labels[f.severity] + '　' + f.title),
                item('p', (f.severity === 'info' ? '' : f.line + ' 行目　') + f.detail));
            byId('findings').append(card);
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
    sample('normal');
})();
