// 入力した集計と合成シナリオだけを使う。時計、通信、保存、実際の設定変更には依存しない。
(function (factory) {
    'use strict';
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else if (typeof window !== 'undefined') window.WPCTLSecurityModel = factory();
})(function () {
    'use strict';

    // 指定項目だけのレコードを受け取る。ログ本文等の余分な項目やアクセサは読み込まない。
    function fields(input, names) {
        if (!input || typeof input !== 'object') return null;
        try {
            if (Array.isArray(input)) return null;
            const proto = Object.getPrototypeOf(input);
            if (proto && Object.getPrototypeOf(proto) !== null) return null;
            if (Reflect.ownKeys(input).length !== names.length) return null;
            const record = {};
            for (const name of names) {
                const item = Object.getOwnPropertyDescriptor(input, name);
                if (!item || !item.enumerable || !('value' in item)) return null;
                record[name] = item.value;
            }
            return record;
        } catch {
            return null;
        }
    }

    const integer = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
    const outcomes = ['confirmed', 'timeout', 'unreachable', 'conflict', 'unmonitored'];

    // ttl は仮適用から確定期限までの秒数（整数 30〜900）。at は実時間を待たない経過秒。
    function simulate(input) {
        const events = [];
        const event = (at, text) => events.push({at, text});
        const result = (state, label) => ({state, label, events, canApply: false});
        const data = fields(input, ['outcome', 'blocked', 'ttl']);
        if (!data || !outcomes.includes(data.outcome) || typeof data.blocked !== 'boolean' ||
            !integer(data.ttl, 30, 900)) {
            event(0, 'シナリオとリスクの有無を選び、確定期限を30〜900秒の整数で指定してください。');
            return result('invalid', '入力を確認してください');
        }
        const {outcome, blocked, ttl} = data;
        if (blocked) {
            event(0, '重大なリスクが残っています。変更案を見直すまで開始できません。');
            return result('blocked', '重大リスクのため開始不可');
        }
        if (outcome === 'unmonitored') {
            event(0, 'WordPress が停止しても復帰できる独立した監視が必要です。');
            return result('unmonitored', '監視がないため開始不可');
        }
        event(0, '独立した監視があり、直近の正常な設定（LKG）を退避できたと仮定します。');
        event(0, '構文検証に通った候補を仮適用し、' + ttl + '秒間だけ確定を待ちます。');
        if (outcome === 'confirmed') {
            event(5, '公開ページと管理経路の応答、設定の版がすべて一致しました。');
            event(10, '期限内に確定操作があり、候補を新しい正常な設定とします。');
            return result('confirmed', '模擬結果・変更を確定');
        }
        if (outcome === 'conflict') {
            event(5, '別の変更により、現在の版と仮適用した版が異なります。');
            event(5, '確定と自動復帰を止めます。変更履歴と現行設定を担当者が照合してください。');
            return result('conflict', '模擬結果・競合のため自動復帰不可');
        }
        const lost = outcome === 'unreachable';
        const at = lost ? 5 : ttl;
        event(at, lost ? '管理経路に到達できません。確定期限を待たずに復帰を開始します。'
            : '確定操作がないまま保留期限に達しました。');
        event(at, '監視側で仮適用した版との一致を確認し、直近の正常な設定（LKG）へ戻します。');
        event(at + 1, '復帰後の版と公開ページ、管理経路の応答が正常な想定です。');
        return result('rolled_back', lost ? '模擬結果・管理経路の喪失で早期復帰' : '模擬結果・期限切れで復帰');
    }

    // 直前と現在の同じ長さの窓。件数は各0〜10億、窓は10〜3600秒、遅延は0〜86400秒の整数。
    // clients は現在の異なる送信元数、errors は現在の HTTP 5xx 件数。閾値は試算用の例。
    const counts = ['baseline', 'requests', 'loginFailures', 'errors', 'clients'];
    const unknown = reason => ({level: 'unknown', label: '判定保留', advice: [reason]});
    function traffic(input) {
        const data = fields(input, [...counts, 'windowSeconds', 'lagSeconds']);
        if (!data || !counts.every(name => integer(data[name], 0, 1e9)) ||
            !integer(data.windowSeconds, 10, 3600) || !integer(data.lagSeconds, 0, 86400)) {
            return unknown('同じ長さの連続した2区間の集計値だけを指定してください。生ログは扱いません。');
        }
        const {baseline, requests, loginFailures, errors, clients, windowSeconds, lagSeconds} = data;
        if (loginFailures > requests || errors > requests || clients > requests || (requests && !clients)) {
            return unknown('要求数と送信元数、失敗件数の整合性を確認してください。');
        }
        if (lagSeconds > Math.min(windowSeconds, 120)) {
            return unknown('ログが古いため、収集遅延や欠測を確認して最新の集計を使ってください。');
        }
        if (baseline < 20 || requests < 20) {
            return unknown('どちらかの区間が20件未満です。欠測や停止を確認し、集計区間を延ばしてください。');
        }

        const increase = requests - baseline;
        const surge = requests >= baseline * 2 && increase >= 50;
        const login = loginFailures >= 10 && loginFailures * 10 >= requests;
        const server = errors >= 5 && errors * 20 >= requests;
        const concentrated = surge && requests >= clients * windowSeconds;
        const high = (requests >= baseline * 8 && increase >= 500) ||
            (requests >= baseline * 4 && increase >= 200 && (login || server || concentrated));
        const advice = [];
        if (login) advice.push('ログイン失敗が目立ちます。認証障害を調べ、/wp-login.php の POST に絞ってレート制限を試算してください。');
        if (server) advice.push('5xx の割合が高めです。上流サーバーと DB の状態を確認し、エラーだけを根拠に拒否しないでください。');
        if (surge) advice.push('告知や巡回による増加も考えられます。増加した公開経路を確認し、Nginx でその経路だけの制限を試算してください。');
        if (concentrated) advice.push('送信元あたりの平均要求数が多くなっています。共有 IP の利用者を一括で遮断しないでください。');
        if (!advice.length) {
            return {level: 'normal', label: '目立つ兆候なし', advice: ['この2区間では閾値未満です。継続して推移を確認してください。']};
        }
        advice.push('2区間だけでは攻撃と断定できません。次の区間と通常時の傾向も比較してください。');
        return {level: high ? 'high' : 'watch', label: high ? '優先して調査' : '要観察', advice};
    }

    return Object.freeze({simulate, traffic});
});
