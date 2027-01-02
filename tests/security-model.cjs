const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const model = require('../assets/security-model.js');
const analysis = require('../assets/security-analysis.js');
const {simulate, traffic, trafficExtended, proposeDryRunLimit} = model;

const change = Object.freeze({outcome: 'confirmed', blocked: false, ttl: 120});
const sample = Object.freeze({
    baseline: 100, requests: 100, loginFailures: 0, errors: 0,
    clients: 20, windowSeconds: 60, lagSeconds: 0
});
const assess = overrides => traffic({...sample, ...overrides});

// テスト用の有効な wpctl_security_metrics_v1 フィクスチャを生成する。
function makeRoutes(overrides = {}) {
    const base = {
        public: {current: 80, baseline: 80, post: 0},
        wp_login: {current: 5, baseline: 5, post: 2},
        wp_admin: {current: 5, baseline: 5, post: 1},
        rest_api: {current: 5, baseline: 5, post: 1},
        forms_ajax: {current: 0, baseline: 0, post: 0},
        webhook: {current: 0, baseline: 0, post: 0},
        wp_cron: {current: 5, baseline: 5, post: 0},
        static_assets: {current: 0, baseline: 0, post: 0},
        secret_probe: {current: 0, baseline: 0, post: 0},
        other: {current: 0, baseline: 0, post: 0}
    };
    for (const [k, v] of Object.entries(overrides)) base[k] = {...base[k], ...v};
    return base;
}

function makeExtended(overrides = {}) {
    const base = {
        schema: 'wpctl_security_metrics_v1',
        adapter: 'collector',
        windowEnd: '2027-01-02T11:20:00Z',
        core: {...sample},
        routes: makeRoutes(),
        status: {
            s2xx: 95, s3xx: 5, s401_403: 0, s404: 0,
            s429: 0, s4xx_other: 0, s502_504: 0, s5xx_other: 0
        },
        signals: {
            crawlerHintCount: 0,
            topClientMaxRequests: 10,
            sharedIpCandidate: false,
            postRatioPermille: 40
        },
        quality: {
            truncated: false,
            missingSamples: false,
            clockSkewSeconds: 0,
            logRotated: false,
            parserDroppedLines: 0,
            totalParsedLines: 100,
            realIpTrusted: true
        }
    };
    return {
        ...base,
        ...overrides,
        core: {...base.core, ...(overrides.core || {})},
        routes: overrides.routes ? makeRoutes(overrides.routes) : base.routes,
        status: {...base.status, ...(overrides.status || {})},
        signals: {...base.signals, ...(overrides.signals || {})},
        quality: {...base.quality, ...(overrides.quality || {})}
    };
}

test('browser and CommonJS agree without DOM, storage, timers or network', () => {
    const context = {window: {}};
    vm.runInNewContext(fs.readFileSync(require.resolve('../assets/security-model.js'), 'utf8'), context);
    const browser = context.window.WPCTLSecurityModel;
    assert.deepEqual(Object.keys(browser).sort(), ['proposeDryRunLimit', 'simulate', 'traffic', 'trafficExtended']);
    assert.ok(Object.isFrozen(browser));
    assert.ok(Object.isFrozen(model));
    const extSample = makeExtended();
    for (const [method, input] of [
        ['simulate', change],
        ['traffic', sample],
        ['trafficExtended', extSample],
        ['proposeDryRunLimit', extSample]
    ]) {
        assert.deepEqual(JSON.parse(JSON.stringify(browser[method](input))), model[method](input));
    }
});

test('all simulations are deterministic and cannot authorize an actual change', () => {
    for (const outcome of ['confirmed','timeout','unreachable','conflict','unmonitored']) {
        for (const ttl of [30, 120, 900]) {
            const input = Object.freeze({...change, outcome, ttl});
            const result = simulate(input);
            assert.deepEqual(simulate(input), result);
            assert.equal(result.canApply, false);
            assert.equal(result.events[0].at, 0);
            assert.ok(result.events.every(({at,text}, i, all) =>
                Number.isInteger(at) && at >= 0 && (i === 0 || at >= all[i - 1].at) && text.length > 0));
            const blocked = simulate({...input, blocked: true});
            assert.equal(blocked.state, 'blocked');
            assert.equal(blocked.canApply, false);
            assert.equal(blocked.events.length, 1);
            assert.doesNotMatch(blocked.events[0].text, /仮適用/);
        }
    }
});

test('confirmation precedes the deadline and recovery requires the original provisional version', () => {
    const confirmed = simulate(change);
    assert.equal(confirmed.state, 'confirmed');
    assert.ok(confirmed.events.at(-1).at < change.ttl);
    assert.match(confirmed.events.at(-1).text, /確定/);
    const timeout = simulate({...change, outcome:'timeout'});
    assert.equal(timeout.state, 'rolled_back');
    assert.ok(timeout.events.some(event => event.at === change.ttl && /LKG/.test(event.text)));
    const lost = simulate({...change, outcome:'unreachable'});
    assert.equal(lost.state, 'rolled_back');
    assert.ok(lost.events.at(-1).at < change.ttl);
    assert.match(lost.events.at(-2).text, /版との一致.*LKG/);
    const conflict = simulate({...change, outcome:'conflict'});
    assert.equal(conflict.state, 'conflict');
    assert.match(conflict.events.at(-1).text, /自動復帰を止め/);
    assert.ok(conflict.events.every(({text}) => !text.includes('戻します')));
    const noMonitor = simulate({...change, outcome:'unmonitored'});
    assert.equal(noMonitor.state, 'unmonitored');
    assert.equal(noMonitor.events.length, 1);
    assert.doesNotMatch(noMonitor.events[0].text, /仮適用/);
});

test('malformed, missing or additional values never start a simulation', () => {
    for (const input of [null, undefined, [], 'confirmed', {}, {...change, outcome:'apply'},
        {...change, blocked:0}, {...change, blocked:'false'}, {...change, canApply:true},
        ...[29,901,60.1,'120',null,NaN,Infinity].map(ttl => ({...change, ttl}))]) {
        const result = simulate(input);
        assert.equal(result.state, 'invalid');
        assert.equal(result.canApply, false);
        assert.equal(result.events.length, 1);
    }
});

test('raw logs, getters and unreadable input are not read or echoed', () => {
    const extra = {...sample, log:'RAW_LOG_SAMPLE'};
    const accessor = {...sample};
    let read = false;
    Object.defineProperty(accessor, 'errors', {get() { read = true; return 5; }});
    const hidden = Object.defineProperty({...sample}, 'log', {value:'RAW_LOG_SAMPLE'});
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    for (const input of ['RAW_LOG_SAMPLE', ['RAW_LOG_SAMPLE'], null, extra, hidden,
        Object.create(sample), {...sample, [Symbol()]:1}, accessor, revoked.proxy]) {
        const result = traffic(input);
        assert.equal(result.level, 'unknown');
        assert.doesNotMatch(JSON.stringify(result), /RAW_LOG_SAMPLE/);
    }
    assert.equal(read, false);
    assert.equal(simulate(revoked.proxy).state, 'invalid');
});

test('each measurement must be present, integral and within bounds', () => {
    for (const field of Object.keys(sample)) {
        const missing = {...sample};
        delete missing[field];
        assert.equal(traffic(missing).level, 'unknown');
        for (const value of [true, '30', -1, 0.5, Infinity, NaN, null, 1e9 + 1]) {
            assert.equal(assess({[field]:value}).level, 'unknown');
        }
    }
    for (const windowSeconds of [9,3601]) assert.equal(assess({windowSeconds}).level, 'unknown');
    for (const windowSeconds of [10,3600]) assert.equal(assess({windowSeconds}).level, 'normal');
    for (const key of ['clients','errors','loginFailures']) assert.equal(assess({[key]:101}).level,'unknown');
    assert.equal(assess({clients:0}).level, 'unknown');
    assert.equal(assess({baseline:1e9, requests:1e9, clients:1e9}).level, 'normal');
});

test('stale or low-volume windows take precedence over apparent spikes', () => {
    for (const data of [{baseline:19,requests:9999}, {requests:19,clients:1}, {requests:0,clients:0},
        {lagSeconds:61, requests:800}, {windowSeconds:600, lagSeconds:121}, {lagSeconds:86400}]) {
        assert.equal(assess(data).level,'unknown');
    }
    assert.equal(assess({baseline:20, requests:20, lagSeconds:60}).level, 'normal');
    assert.equal(assess({windowSeconds:600, lagSeconds:120}).level, 'normal');
});

test('watch uses absolute and relative thresholds, with route-specific guidance', () => {
    assert.equal(traffic(sample).level,'normal');
    assert.equal(assess({requests:199, loginFailures:19, errors:9}).level,'normal');
    assert.equal(assess({baseline:20, requests:69, loginFailures:9, errors:4}).level,'normal');
    assert.equal(assess({baseline:20, requests:70}).level,'watch');
    assert.equal(assess({requests:200}).level,'watch');
    const login = assess({loginFailures:10});
    assert.equal(login.level,'watch');
    assert.match(login.advice.join(' '), /wp-login\.php/);
    const server = assess({errors:5});
    assert.equal(server.level,'watch');
    assert.match(server.advice.join(' '), /5xx.*DB/);
    assert.doesNotMatch(server.advice.join(' '), /wp-login\.php/);
});

test('high priority needs an extreme surge or corroboration and retains uncertainty', () => {
    assert.equal(assess({requests:400}).level,'watch');
    assert.equal(assess({requests:399, errors:100}).level,'watch');
    assert.equal(assess({baseline:50, requests:249, errors:50}).level,'watch');
    assert.equal(assess({baseline:50, requests:250, errors:50}).level,'high');
    assert.equal(assess({baseline:50, requests:549}).level,'watch');
    for (const data of [{requests:400,errors:20}, {requests:400,loginFailures:40},
        {requests:400,clients:5}, {requests:800,clients:780}, {baseline:50,requests:550}]) {
        const result = assess(data);
        assert.equal(result.level,'high');
        assert.match(result.advice.join(' '), /断定できません/);
        assert.match(result.advice.join(' '), /公開経路/);
    }
    assert.match(assess({requests:400,clients:5}).advice.join(' '), /共有 IP/);
});

test('trafficExtended rejects schema violations, extra keys, getters and invalid dates without echoing', () => {
    const valid = makeExtended();
    assert.equal(trafficExtended(valid).level, 'normal');

    const extraTop = {...valid, raw: 'RAW_SECRET_999'};
    const extraRoute = makeExtended();
    extraRoute.routes.evil = {current: 0, baseline: 0, post: 0};
    const getterInput = makeExtended();
    let getterCalled = false;
    Object.defineProperty(getterInput.quality, 'truncated', {
        enumerable: true,
        get() { getterCalled = true; return false; }
    });
    const hidden = makeExtended();
    Object.defineProperty(hidden.signals, 'secret', {value: 'RAW_SECRET_999'});
    const protoObj = Object.create(valid);
    const symObj = {...valid, [Symbol('x')]: 1};
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();

    for (const bad of [
        null, undefined, [], 'RAW_SECRET_999',
        extraTop, extraRoute, getterInput, hidden, protoObj, symObj, revoked.proxy,
        makeExtended({schema: 'wpctl_security_metrics_v2'}),
        makeExtended({adapter: 'unknown'}),
        makeExtended({windowEnd: '2027-02-30T00:00:00Z'}),
        makeExtended({windowEnd: '2027-01-02 11:20:00'}),
        makeExtended({signals: {postRatioPermille: 1001}}),
        makeExtended({signals: {sharedIpCandidate: 'true'}}),
        makeExtended({quality: {truncated: 0}}),
        makeExtended({quality: {clockSkewSeconds: 86401}}),
        makeExtended({quality: {parserDroppedLines: -1}})
    ]) {
        const res = trafficExtended(bad);
        assert.equal(res.level, 'unknown');
        assert.doesNotMatch(JSON.stringify(res), /RAW_SECRET_999/);
    }
    assert.equal(getterCalled, false);
});

test('trafficExtended enforces all sum equalities and inequalities including overflow-safe bounds', () => {
    const cases = [
        // routes current sum !== requests
        makeExtended({routes: {public: {current: 81}}}),
        // routes baseline sum !== baseline
        makeExtended({routes: {public: {baseline: 79}}}),
        // status sum !== requests
        makeExtended({status: {s2xx: 94}}),
        // s502_504 + s5xx_other !== errors
        makeExtended({core: {errors: 5}, status: {s2xx: 90, s502_504: 3, s5xx_other: 1}}),
        // loginFailures > wp_login.current
        makeExtended({core: {loginFailures: 6}, routes: {wp_login: {current: 5}}}),
        // post > current
        makeExtended({routes: {wp_login: {current: 5, post: 6}}}),
        // clients > requests
        makeExtended({core: {clients: 101}}),
        // topClientMaxRequests > requests
        makeExtended({signals: {topClientMaxRequests: 101}}),
        // topClientMaxRequests * clients < requests (100 / 20 = 5, so 4 fails)
        makeExtended({signals: {topClientMaxRequests: 4}}),
        // crawlerHintCount > requests
        makeExtended({signals: {crawlerHintCount: 101}})
    ];
    for (const bad of cases) {
        const res = trafficExtended(bad);
        assert.equal(res.level, 'unknown');
        assert.ok(res.blockedReasons.includes('consistency_failed'));
    }

    // オーバーフロー回避境界（1e9 * 1e9 は MAX_SAFE_INTEGER を超えるが割り算切り上げなら安全）
    const huge = makeExtended({
        core: {baseline: 1e9, requests: 1e9, clients: 1e9, loginFailures: 0, errors: 0},
        routes: {public: {current: 1e9 - 20, baseline: 1e9 - 20, post: 0}},
        status: {s2xx: 1e9 - 5, s3xx: 5},
        signals: {topClientMaxRequests: 1},
        quality: {totalParsedLines: 1e9}
    });
    assert.equal(trafficExtended(huge).level, 'normal');
});

test('trafficExtended forces unknown on all quality failure conditions', () => {
    const holds = [
        // 1. lagSeconds > min(windowSeconds, 120)
        makeExtended({core: {lagSeconds: 61}}),
        makeExtended({core: {windowSeconds: 600, lagSeconds: 121}}),
        // 2. low volume
        makeExtended({core: {baseline: 19}, routes: {public: {baseline: 0}, wp_login: {baseline: 4}}}),
        makeExtended({core: {requests: 19}, routes: {public: {current: 0}, wp_login: {current: 4}}, status: {s2xx: 14}, signals: {topClientMaxRequests: 1}}),
        // 3. truncated
        makeExtended({quality: {truncated: true}}),
        // 4. missingSamples
        makeExtended({quality: {missingSamples: true}}),
        // 5. parserDroppedLines >= 5%
        makeExtended({quality: {parserDroppedLines: 5, totalParsedLines: 100}}),
        // 6. |clockSkewSeconds| > 15
        makeExtended({quality: {clockSkewSeconds: 16}}),
        makeExtended({quality: {clockSkewSeconds: -16}}),
        // 7. logRotated && requests < baseline / 2
        makeExtended({core: {baseline: 100, requests: 49}, routes: {public: {current: 29, baseline: 80}}, status: {s2xx: 44}, quality: {logRotated: true, totalParsedLines: 49}})
    ];
    for (const item of holds) {
        assert.equal(trafficExtended(item).level, 'unknown');
    }

    // 境界で通過する正常系（dropped 4/100, skew 15, logRotated かつ requests === baseline / 2）
    assert.equal(trafficExtended(makeExtended({quality: {parserDroppedLines: 4, totalParsedLines: 100, clockSkewSeconds: 15}})).level, 'normal');
    assert.equal(trafficExtended(makeExtended({
        core: {baseline: 100, requests: 50},
        routes: {public: {current: 30, baseline: 80}},
        status: {s2xx: 45},
        quality: {logRotated: true, totalParsedLines: 50}
    })).level, 'normal');
});

test('trafficExtended detects all six anti-false-positive guardrails', () => {
    // 1. crawler
    const crawler = makeExtended({
        core: {baseline: 100, requests: 250, clients: 20, loginFailures: 0, errors: 0},
        routes: {public: {current: 230, baseline: 80, post: 0}},
        status: {s2xx: 210, s3xx: 5, s404: 35},
        signals: {crawlerHintCount: 60, topClientMaxRequests: 40, postRatioPermille: 16}
    });
    const crawlerRes = trafficExtended(crawler);
    assert.ok(crawlerRes.guardrails.includes('crawler'));
    assert.match(crawlerRes.advice.join(' '), /robots\.txt/);

    // 2. shared_ip（sharedIpCandidate: true）
    const shared = makeExtended({
        core: {baseline: 100, requests: 300, clients: 10, loginFailures: 0, errors: 0},
        routes: {public: {current: 280, baseline: 80, post: 0}},
        status: {s2xx: 295, s3xx: 5},
        signals: {sharedIpCandidate: true, topClientMaxRequests: 150, postRatioPermille: 10}
    });
    const sharedRes = trafficExtended(shared);
    assert.ok(sharedRes.guardrails.includes('shared_ip'));
    assert.match(sharedRes.advice.join(' '), /一括遮断は禁止/);

    // 3. webhook_retry
    const webhook = makeExtended({
        core: {baseline: 100, requests: 120, clients: 25, loginFailures: 0, errors: 10},
        routes: {
            public: {current: 80, baseline: 78, post: 0},
            webhook: {current: 20, baseline: 2, post: 20}
        },
        status: {s2xx: 105, s3xx: 5, s502_504: 8, s5xx_other: 2},
        signals: {topClientMaxRequests: 15, postRatioPermille: 200}
    });
    const webhookRes = trafficExtended(webhook);
    assert.ok(webhookRes.guardrails.includes('webhook_retry'));
    assert.match(webhookRes.advice.join(' '), /決済不整合/);

    // 4. public_spike（急増でも watch どまりに抑える）
    const spike = makeExtended({
        core: {baseline: 100, requests: 900, clients: 500, loginFailures: 0, errors: 0},
        routes: {
            public: {current: 700, baseline: 80, post: 0},
            static_assets: {current: 180, baseline: 0, post: 0}
        },
        status: {s2xx: 895, s3xx: 5},
        signals: {topClientMaxRequests: 5, postRatioPermille: 5}
    });
    const spikeRes = trafficExtended(spike);
    assert.ok(spikeRes.guardrails.includes('public_spike'));
    assert.equal(spikeRes.level, 'watch');
    assert.match(spikeRes.advice.join(' '), /ページキャッシュ/);

    // 5. upstream_outage（502/504 >= errors の 70% かつ errors >= requests の 5%）
    const outage = makeExtended({
        core: {baseline: 100, requests: 200, clients: 40, loginFailures: 0, errors: 10},
        routes: {public: {current: 180, baseline: 80, post: 0}},
        status: {s2xx: 185, s3xx: 5, s502_504: 7, s5xx_other: 3},
        signals: {topClientMaxRequests: 15, postRatioPermille: 20}
    });
    const outageRes = trafficExtended(outage);
    assert.ok(outageRes.guardrails.includes('upstream_outage'));
    assert.ok(outageRes.blockedReasons.includes('upstream_outage'));
    assert.match(outageRes.advice[0], /502\/504/);

    // 境界未満（502/504 が errors の 69% 相当: 6/10 = 60%）
    const notOutage = makeExtended({
        core: {baseline: 100, requests: 200, clients: 40, loginFailures: 0, errors: 10},
        routes: {public: {current: 180, baseline: 80, post: 0}},
        status: {s2xx: 185, s3xx: 5, s502_504: 6, s5xx_other: 4},
        signals: {topClientMaxRequests: 15, postRatioPermille: 20}
    });
    assert.ok(!trafficExtended(notOutage).guardrails.includes('upstream_outage'));

    // 6. bandwidth_saturation（遅延増加を伴うスパイク）
    const bw = makeExtended({
        core: {baseline: 100, requests: 300, clients: 120, lagSeconds: 40, loginFailures: 0, errors: 0},
        routes: {public: {current: 280, baseline: 80, post: 0}},
        status: {s2xx: 295, s3xx: 5},
        signals: {topClientMaxRequests: 10, postRatioPermille: 10}
    });
    const bwRes = trafficExtended(bw);
    assert.ok(bwRes.guardrails.includes('bandwidth_saturation'));
    assert.match(bwRes.advice.join(' '), /L3\/L4/);
});

test('proposeDryRunLimit excludes webhook/wp_admin, enforces dryRunRequired/http, and suppresses bad proposals', () => {
    const loginAttack = makeExtended({
        core: {baseline: 120, requests: 300, clients: 50, loginFailures: 110, errors: 0},
        routes: {
            public: {current: 120, baseline: 90, post: 0},
            wp_login: {current: 120, baseline: 4, post: 116},
            wp_admin: {current: 30, baseline: 12, post: 10},
            webhook: {current: 15, baseline: 2, post: 15},
            rest_api: {current: 10, baseline: 7, post: 2},
            forms_ajax: {current: 0, baseline: 0, post: 0}
        },
        status: {s2xx: 180, s3xx: 5, s401_403: 115},
        signals: {topClientMaxRequests: 30, postRatioPermille: 480}
    });
    const res = proposeDryRunLimit(loginAttack);
    assert.equal(res.dryRunRequired, true);
    assert.equal(res.zoneContext, 'http');
    assert.equal(res.canApply, false);
    assert.deepEqual(res.excludedRoutes, ['webhook', 'wp_admin']);
    assert.equal(res.verificationSteps.length, 4);
    assert.ok(res.proposals.length >= 1);
    for (const p of res.proposals) {
        assert.ok(['wp_login', 'forms_ajax', 'rest_api', 'public'].includes(p.routeCategory));
        assert.ok(!['webhook', 'wp_admin'].includes(p.routeCategory));
        assert.equal(p.dryRunRequired, true);
        assert.equal(p.zoneContext, 'http');
        assert.equal(p.canApply, false);
        assert.equal(p.verificationSteps.length, 4);
        assert.match(p.snippet, /# limit_req_zone /);
        assert.match(p.snippet, /# limit_req_dry_run on;/);
        for (const line of p.snippet.split('\n')) {
            assert.ok(line === '' || line.startsWith('#'), 'Uncommented directive in snippet: ' + line);
        }
    }

    // webhook / wp_admin 明示指定でも常に除外
    for (const excluded of ['webhook', 'wp_admin']) {
        const ex = proposeDryRunLimit(loginAttack, excluded);
        assert.equal(ex.proposals.length, 0);
        assert.ok(ex.blockedReasons.includes('route_excluded'));
        assert.equal(ex.dryRunRequired, true);
        assert.equal(ex.zoneContext, 'http');
        assert.equal(ex.canApply, false);
    }

    // 共有 IP 候補時は suggestedBurst が拡大される
    const sharedSpike = makeExtended({
        core: {baseline: 100, requests: 260, clients: 20, loginFailures: 20, errors: 0},
        routes: {
            public: {current: 165, baseline: 81, post: 0},
            wp_login: {current: 80, baseline: 4, post: 50}
        },
        status: {s2xx: 235, s3xx: 5, s401_403: 20},
        signals: {sharedIpCandidate: true, topClientMaxRequests: 20, postRatioPermille: 190}
    });
    const normalLoginRes = proposeDryRunLimit(makeExtended({
        ...sharedSpike,
        signals: {sharedIpCandidate: false, topClientMaxRequests: 20, postRatioPermille: 190}
    }), 'wp_login');
    const sharedLoginRes = proposeDryRunLimit(sharedSpike, 'wp_login');
    assert.ok(!normalLoginRes.guardrails.includes('shared_ip'));
    assert.ok(sharedLoginRes.guardrails.includes('shared_ip'));
    assert.ok(sharedLoginRes.proposals[0].suggestedBurst > normalLoginRes.proposals[0].suggestedBurst);

    // upstream_outage 時は blockedReasons を付与して誤提案を抑止
    const outage = makeExtended({
        core: {baseline: 100, requests: 200, clients: 40, loginFailures: 20, errors: 20},
        routes: {public: {current: 155, baseline: 80, post: 0}, wp_login: {current: 30, baseline: 5, post: 25}},
        status: {s2xx: 155, s3xx: 5, s401_403: 20, s502_504: 18, s5xx_other: 2},
        signals: {topClientMaxRequests: 20, postRatioPermille: 125}
    });
    const outageProp = proposeDryRunLimit(outage);
    assert.equal(outageProp.proposals.length, 0);
    assert.ok(outageProp.blockedReasons.includes('upstream_outage'));
    assert.equal(outageProp.dryRunRequired, true);
    assert.equal(outageProp.zoneContext, 'http');
    assert.equal(outageProp.canApply, false);

    // unknown 時も blockedReasons を付与して誤提案を抑止
    const badProp = proposeDryRunLimit({bad: true});
    assert.equal(badProp.proposals.length, 0);
    assert.ok(badProp.blockedReasons.length > 0);
    assert.equal(badProp.dryRunRequired, true);
    assert.equal(badProp.zoneContext, 'http');
    assert.equal(badProp.canApply, false);
});

test('WPCTLSecurityAnalysis handles redacted placeholders cleanly and preserves risk checks', () => {
    const redactedOk = [
        '# [REDACTED_COMMENT]',
        'server {',
        '    listen 443 ssl;',
        '    server_name example.test;',
        '    ssl_certificate "[REDACTED_CERT_PATH]";',
        '    ssl_certificate_key "[REDACTED_KEY_PATH]";',
        '    auth_basic "[REDACTED_AUTH_REALM]";',
        '    auth_basic_user_file "[REDACTED_AUTH_FILE]";',
        '    access_log "[REDACTED_LOG_PATH]";',
        '    root "[REDACTED_ROOT_PATH]";',
        '    add_header X-Content-Type-Options nosniff always;',
        '    location / {',
        '        proxy_set_header Authorization "[REDACTED_SECRET]";',
        '        allow [REDACTED_INTERNAL_ADDR_1];',
        '        deny all;',
        '        try_files $uri $uri/ /index.php?$args;',
        '    }',
        '}'
    ].join('\n');
    const cleanReport = analysis.analyze(redactedOk, redactedOk, 'example.test');
    assert.ok(!cleanReport.findings.some(f => f.code === 'syntax'));
    assert.ok(!cleanReport.findings.some(f => f.code === 'site_host' || f.code === 'current_site_host'));

    // 別ホスト混在（[REDACTED_OTHER_HOST_1]）を検出できること
    const otherHost = redactedOk.replace('server_name example.test;', 'server_name example.test [REDACTED_OTHER_HOST_1];');
    assert.ok(analysis.analyze(redactedOk, otherHost, 'example.test').findings.some(f => f.code === 'site_host'));

    // ACL 順序・重複と継承消失を仮名トークンのまま検出できること
    const aclChild = redactedOk.replace(
        '        try_files $uri $uri/ /index.php?$args;',
        '        add_header X-Lab preview;\n        location /sub {\n            allow [REDACTED_INTERNAL_ADDR_2];\n            allow [REDACTED_INTERNAL_ADDR_2];\n        }\n        try_files $uri $uri/ /index.php?$args;'
    );
    const aclReport = analysis.analyze(redactedOk, aclChild, 'example.test');
    assert.ok(aclReport.findings.some(f => f.code === 'inherit_add_header'));
    assert.ok(aclReport.findings.some(f => f.code === 'inherit_acl'));
    assert.ok(aclReport.findings.some(f => f.code === 'acl_order'));
});

test('preview assets contain no forbidden strings for standalone build and sandbox checks', () => {
    const root = path.resolve(__dirname, '..');
    const assets = [
        'assets/security-model.js',
        'assets/security-preview.js',
        'assets/security-preview.css',
        'includes/security-panel.html'
    ];
    const forbidden = ['file_get_contents', '__DIR__', '<form ', 'admin-post.php'];
    for (const rel of assets) {
        const text = fs.readFileSync(path.join(root, rel), 'utf8');
        for (const word of forbidden) {
            assert.ok(!text.includes(word), rel + ' contains forbidden string: ' + word);
        }
    }
    const panel = fs.readFileSync(path.join(root, 'includes/security-panel.html'), 'utf8');
    assert.ok(panel.includes('ドライラン専用'));
    assert.ok(!panel.includes('<script'));
});
