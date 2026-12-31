const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const model = require('../assets/security-model.js');
const {simulate, traffic} = model;

const change = Object.freeze({outcome: 'confirmed', blocked: false, ttl: 120});
const sample = Object.freeze({
    baseline: 100, requests: 100, loginFailures: 0, errors: 0,
    clients: 20, windowSeconds: 60, lagSeconds: 0
});
const assess = overrides => traffic({...sample, ...overrides});

test('browser and CommonJS agree without DOM, storage, timers or network', () => {
    const context = {window: {}};
    vm.runInNewContext(fs.readFileSync(require.resolve('../assets/security-model.js'), 'utf8'), context);
    const browser = context.window.WPCTLSecurityModel;
    assert.deepEqual(Object.keys(browser).sort(), ['simulate', 'traffic']);
    for (const [method, input] of [['simulate', change], ['traffic', sample]]) {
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
