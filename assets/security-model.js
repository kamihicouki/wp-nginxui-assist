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

    const ROUTE_KEYS = [
        'public', 'wp_login', 'wp_admin', 'rest_api', 'forms_ajax',
        'webhook', 'wp_cron', 'static_assets', 'secret_probe', 'other'
    ];
    const ROUTE_FIELDS = ['current', 'baseline', 'post'];
    const STATUS_KEYS = [
        's2xx', 's3xx', 's401_403', 's404', 's429', 's4xx_other', 's502_504', 's5xx_other'
    ];
    const SIGNAL_KEYS = ['crawlerHintCount', 'topClientMaxRequests', 'sharedIpCandidate', 'postRatioPermille'];
    const QUALITY_KEYS = [
        'truncated', 'missingSamples', 'clockSkewSeconds', 'logRotated',
        'parserDroppedLines', 'totalParsedLines', 'realIpTrusted'
    ];
    const ADAPTERS = ['collector', 'nginxui_api'];
    const PROPOSAL_ROUTES = ['wp_login', 'forms_ajax', 'rest_api', 'public'];
    const EXCLUDED_ROUTES = ['webhook', 'wp_admin'];
    const ROUTE_META = {
        wp_login: {label: 'wp_login（/wp-login.php の POST に限定）', zone: 'wpctl_login_dryrun', loc: 'location = /wp-login.php', minRate: 10, factor: 2, minBurst: 10},
        forms_ajax: {label: 'forms_ajax（フォーム・admin-ajax.php の POST）', zone: 'wpctl_forms_dryrun', loc: 'location = /wp-admin/admin-ajax.php', minRate: 20, factor: 3, minBurst: 20},
        rest_api: {label: 'rest_api（/wp-json/ API 経路）', zone: 'wpctl_rest_dryrun', loc: 'location ^~ /wp-json/', minRate: 30, factor: 3, minBurst: 30},
        public: {label: 'public（公開ページ・動的 HTML 経路）', zone: 'wpctl_public_dryrun', loc: 'location /', minRate: 60, factor: 3, minBurst: 60}
    };
    const VERIFICATION_STEPS = [
        '隔離環境で nginx -t を含む全体構文検査を実施し、limit_req_zone が http {} に配置されていることを確認する。',
        'limit_req_dry_run on のまま最低 24 時間相当の観測を行い、拒否ではなくログ記録のみで影響を把握する。',
        '正常なログイン、フォーム送信、REST API、Webhook 再送、検索巡回で誤超過が発生しないことを確認する。',
        'Step 4 の独立 Watchdog 導入・承認経路の確立まで本番での実遮断（dry_run off）を行わない。'
    ];

    // ISO 8601 UTC 日時文字列の形式と実在日付を検証する。
    function isIsoUtc(value) {
        if (typeof value !== 'string') return false;
        const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,6})?Z$/.exec(value);
        if (!m) return false;
        const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
        const h = Number(m[4]), mi = Number(m[5]), s = Number(m[6]);
        const dt = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
        return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d &&
            dt.getUTCHours() === h && dt.getUTCMinutes() === mi && dt.getUTCSeconds() === s;
    }

    // 暗号用途ではなく、試算提案カードの一時識別子を生成する（永続化しない）。
    function shortHash(text) {
        let h1 = 0x811c9dc5;
        let h2 = 0x01000193;
        for (let i = 0; i < text.length; i++) {
            const c = text.charCodeAt(i);
            h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
            h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
        }
        return 'dr_' + h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
    }

    function extendedUnknown(reason, reasonCode) {
        return {
            level: 'unknown',
            label: '判定保留',
            advice: [reason],
            guardrails: [],
            guardrailDetails: [],
            blockedReasons: [reasonCode || 'quality_unknown'],
            core: null,
            routes: null,
            status: null,
            signals: null,
            quality: null,
            adapter: null,
            windowEnd: null,
            realIpTrusted: false
        };
    }

    // wpctl_security_metrics_v1 の閉じたスキーマと整合性等式・不等式を検証する。
    function validateExtended(input) {
        const top = fields(input, ['schema', 'adapter', 'windowEnd', 'core', 'routes', 'status', 'signals', 'quality']);
        if (!top || top.schema !== 'wpctl_security_metrics_v1' || !ADAPTERS.includes(top.adapter) || !isIsoUtc(top.windowEnd)) {
            return {ok: false, reason: '拡張匿名集計スキーマの形式が不正です。生ログや余分な項目は受け付けません。', code: 'schema_invalid'};
        }
        const core = fields(top.core, [...counts, 'windowSeconds', 'lagSeconds']);
        if (!core || !counts.every(name => integer(core[name], 0, 1e9)) ||
            !integer(core.windowSeconds, 10, 3600) || !integer(core.lagSeconds, 0, 86400)) {
            return {ok: false, reason: '集計コア項目（7項目）の型または範囲が不正です。', code: 'core_invalid'};
        }
        const rawRoutes = fields(top.routes, ROUTE_KEYS);
        if (!rawRoutes) {
            return {ok: false, reason: '経路別集計は規定の10カテゴリのみ指定してください。', code: 'routes_invalid'};
        }
        const routes = {};
        let sumCurrent = 0, sumBaseline = 0;
        for (const key of ROUTE_KEYS) {
            const entry = fields(rawRoutes[key], ROUTE_FIELDS);
            if (!entry || !ROUTE_FIELDS.every(f => integer(entry[f], 0, 1e9))) {
                return {ok: false, reason: '経路別集計の数値が不正です。', code: 'routes_invalid'};
            }
            if (entry.post > entry.current) {
                return {ok: false, reason: '経路別の POST 件数が総件数を超えています。', code: 'consistency_failed'};
            }
            routes[key] = entry;
            sumCurrent += entry.current;
            sumBaseline += entry.baseline;
        }
        const status = fields(top.status, STATUS_KEYS);
        if (!status || !STATUS_KEYS.every(f => integer(status[f], 0, 1e9))) {
            return {ok: false, reason: 'ステータス別集計は規定の8項目のみ指定してください。', code: 'status_invalid'};
        }
        const signals = fields(top.signals, SIGNAL_KEYS);
        if (!signals ||
            !integer(signals.crawlerHintCount, 0, 1e9) ||
            !integer(signals.topClientMaxRequests, 0, 1e9) ||
            typeof signals.sharedIpCandidate !== 'boolean' ||
            !integer(signals.postRatioPermille, 0, 1000)) {
            return {ok: false, reason: '補助シグナル項目の型または範囲が不正です。', code: 'signals_invalid'};
        }
        const quality = fields(top.quality, QUALITY_KEYS);
        if (!quality ||
            typeof quality.truncated !== 'boolean' ||
            typeof quality.missingSamples !== 'boolean' ||
            !integer(quality.clockSkewSeconds, -86400, 86400) ||
            typeof quality.logRotated !== 'boolean' ||
            !integer(quality.parserDroppedLines, 0, 1e9) ||
            !integer(quality.totalParsedLines, 0, 1e9) ||
            typeof quality.realIpTrusted !== 'boolean') {
            return {ok: false, reason: '品質メタ項目の型または範囲が不正です。', code: 'quality_invalid'};
        }

        // 合計等式と不等式による整合性検証。浮動小数点の桁落ちを避けるため割り算の切り上げで比較する。
        const sumStatus = STATUS_KEYS.reduce((acc, k) => acc + status[k], 0);
        const minTopClient = core.clients === 0 ? 0 : Math.ceil(core.requests / core.clients);
        if (sumCurrent !== core.requests ||
            sumBaseline !== core.baseline ||
            sumStatus !== core.requests ||
            status.s502_504 + status.s5xx_other !== core.errors ||
            core.loginFailures > routes.wp_login.current ||
            core.loginFailures > core.requests ||
            core.errors > core.requests ||
            core.clients > core.requests ||
            (core.requests > 0 && core.clients < 1) ||
            signals.topClientMaxRequests > core.requests ||
            (core.requests > 0 && signals.topClientMaxRequests < minTopClient) ||
            signals.crawlerHintCount > core.requests) {
            return {ok: false, reason: '経路別・ステータス別・コア集計の整合性が一致しません。欠測や破損を確認してください。', code: 'consistency_failed'};
        }

        return {
            ok: true,
            adapter: top.adapter,
            windowEnd: top.windowEnd,
            core, routes, status, signals, quality
        };
    }

    // 拡張スキーマ（wpctl_security_metrics_v1）を検証し、判定保留と6種の誤遮断防止ガードレールを返す。
    function trafficExtended(input) {
        const data = validateExtended(input);
        if (!data.ok) return extendedUnknown(data.reason, data.code);

        const {core, routes, status, signals, quality, adapter, windowEnd} = data;
        const base = {
            core, routes, status, signals, quality, adapter, windowEnd,
            realIpTrusted: quality.realIpTrusted
        };
        const hold = (reason, code) => ({...extendedUnknown(reason, code), ...base, realIpTrusted: quality.realIpTrusted});

        // §4.4 A 判定保留（unknown）の強制条件（1 は validateExtended 済み）。
        if (core.lagSeconds > Math.min(core.windowSeconds, 120)) {
            return hold('ログが古いため、収集遅延や欠測を確認して最新の集計を使ってください。', 'lag_exceeded');
        }
        if (core.baseline < 20 || core.requests < 20) {
            return hold('どちらかの区間が20件未満です。欠測や停止を確認し、集計区間を延ばしてください。', 'low_volume');
        }
        if (quality.truncated) {
            return hold('取得上限に達し時間窓全体を網羅できていません（truncated）。判定を保留します。', 'truncated');
        }
        if (quality.missingSamples || (quality.parserDroppedLines > 0 && quality.parserDroppedLines * 20 >= quality.totalParsedLines)) {
            return hold('サンプル欠測または5%以上のパース欠落が検出されたため、判定を保留します。', 'missing_or_dropped');
        }
        if (Math.abs(quality.clockSkewSeconds) > 15) {
            return hold('窓境界の時刻ズレ（15秒超）が検出されたため、判定を保留します。', 'clock_skew');
        }
        if (quality.logRotated && core.requests * 2 < core.baseline) {
            return hold('ログローテート直後の見かけ低下の可能性があるため、判定を保留します。', 'log_rotated_drop');
        }

        // 既存7キー互換コア判定を再利用する。
        const coreResult = traffic(core);
        const guardrails = [];
        const guardrailDetails = [];
        const blockedReasons = [];
        const addGuardrail = (code, label, message) => {
            guardrails.push(code);
            guardrailDetails.push({code, label, message});
        };

        // 1. 上流 502/504 障害（502/504 >= errors の 70% かつ errors >= requests の 5%）
        const upstreamOutage = core.errors > 0 &&
            status.s502_504 * 10 >= core.errors * 7 &&
            core.errors * 20 >= core.requests;
        if (upstreamOutage) {
            addGuardrail(
                'upstream_outage',
                '上流障害の疑い',
                'DoS ではなくオリジン障害・リソース枯渇（502/504 障害）の可能性大です。エラーだけを根拠に拒否せず、PHP-FPM / DB / スロークエリを確認してください。'
            );
            blockedReasons.push('upstream_outage');
        }

        // 2. 決済 / Webhook 再送
        const webhookRetry = routes.webhook.post > 0 && (
            (routes.webhook.baseline > 0 && routes.webhook.post >= routes.webhook.baseline * 2 && routes.webhook.post >= 5) ||
            (routes.webhook.baseline === 0 && routes.webhook.post >= 10) ||
            (routes.webhook.current >= 5 && (status.s502_504 > 0 || status.s429 > 0))
        );
        if (webhookRetry) {
            addGuardrail(
                'webhook_retry',
                'Webhook 再送注意',
                'Webhook 経路の POST 増加・再送が検出されました。一般フォーム制限と分離してください。応答遅延・5xx 解消が先で、再送を 429/403 で止めると決済不整合を招くため即時遮断しないでください。'
            );
        }

        // 3. 共有 IP（企業/学校/携帯キャリア NAT）
        const loginLow = core.loginFailures < 10 || core.loginFailures * 10 < core.requests;
        const avgPerClient = Math.ceil(core.requests / core.clients);
        const topSpike = signals.topClientMaxRequests >= Math.max(20, avgPerClient * 3);
        const sharedIp = loginLow && status.s2xx * 2 >= core.requests && (signals.sharedIpCandidate || topSpike);
        if (sharedIp) {
            addGuardrail(
                'shared_ip',
                '共有 IP 保護',
                '共有 IP（企業・学校・携帯キャリア NAT）の可能性があります。送信元 IP 単位の一括遮断は禁止し、経路・メソッド・セッション単位での緩和（limit_req_dry_run 試算）を優先してください。'
            );
        }

        // 4. 検索巡回（クローラー）
        const crawler = signals.crawlerHintCount * 5 >= core.requests &&
            routes.public.current >= routes.public.baseline &&
            (status.s2xx + status.s404) * 2 >= core.requests &&
            signals.postRatioPermille < 100 &&
            core.loginFailures < 10;
        if (crawler) {
            addGuardrail(
                'crawler',
                '検索巡回候補',
                '検索巡回（クローラー）による増加の可能性があります。遮断候補から除外優先とし、robots.txt や巡回頻度調整・正規 Bot の逆引き確認を案内します。UA 偽装可能なため許可設定は自動生成しません。'
            );
        }

        // 5. 正規告知スパイク（公開集中）
        const pubCurrent = routes.public.current + routes.static_assets.current;
        const pubBaseline = routes.public.baseline + routes.static_assets.baseline;
        const publicSpike = pubCurrent >= pubBaseline * 2 && pubCurrent - pubBaseline >= 50 &&
            status.s2xx * 10 >= core.requests * 7 &&
            status.s401_403 * 20 < core.requests &&
            core.loginFailures < 10 &&
            status.s502_504 * 20 < core.requests;
        if (publicSpike) {
            addGuardrail(
                'public_spike',
                '正規告知スパイク候補',
                '正規告知・公開集中の可能性があります。即時遮断は避け（要観察どまり）、ページキャッシュ有効化・静的配信確認・CDN/上流帯域の確認を先に進めてください。'
            );
        }

        // 6. 回線飽和（L3/L4 帯域限界）
        const surge = core.requests >= core.baseline * 2 && core.requests - core.baseline >= 50;
        const bandwidthSaturation = surge && (
            (core.lagSeconds * 2 >= Math.min(core.windowSeconds, 120) && core.lagSeconds >= 30) ||
            quality.parserDroppedLines > 0 ||
            Math.abs(quality.clockSkewSeconds) >= 10
        );
        if (bandwidthSaturation) {
            addGuardrail(
                'bandwidth_saturation',
                '回線飽和の疑い',
                '収集遅延や欠落を伴うスパイクのため回線飽和（L3/L4 帯域限界）の可能性があります。Nginx 設定だけでは対処不能です。上流事業者／ホスティング側の帯域制御を相談してください。'
            );
        }

        if (!quality.realIpTrusted) {
            blockedReasons.push('missing_real_ip_trust');
        }

        // 誤遮断防止のレベル統合：正規告知スパイク主体なら「要観察」に抑え、他ガードレール発火時は最低「要観察」とする。
        let level = coreResult.level;
        let label = coreResult.label;
        if (publicSpike && !upstreamOutage && !webhookRetry && !bandwidthSaturation && core.loginFailures < 10) {
            level = 'watch';
            label = '要観察（誤遮断防止）';
        } else if (guardrails.length > 0 && level === 'normal') {
            level = 'watch';
            label = '要観察（保護確認）';
        } else if (upstreamOutage && level === 'high') {
            label = '優先して調査（障害確認優先）';
        }

        // 上流障害の助言は最優先（先頭）に配置する。
        const priorityAdvice = guardrailDetails.map(g => g.message);
        const advice = upstreamOutage
            ? [...priorityAdvice, ...coreResult.advice]
            : [...coreResult.advice, ...priorityAdvice];

        return {
            level,
            label,
            advice,
            guardrails,
            guardrailDetails,
            blockedReasons,
            ...base
        };
    }

    // コメントアウト済みの limit_req_dry_run on 試算スニペットを生成する（適用不可）。
    function buildDryRunSnippet(category, core, routeEntry, ratePerMin, burst, guardrails, realIpTrusted) {
        const meta = ROUTE_META[category];
        const lines = [
            '# 【試算提案のみ・自動適用されません】',
            '# 対象経路カテゴリ: ' + meta.label,
            '# 算出根拠（匿名集計）: 窓 ' + core.windowSeconds + 's / baseline ' + routeEntry.baseline +
                ' -> current ' + routeEntry.current + ' (POST ' + routeEntry.post + ')' +
                (category === 'wp_login' ? ' / loginFailures ' + core.loginFailures : ''),
            '# 保護対象: 管理者ログイン、共有 IP 環境、Webhook 再送、他サイトの共有 zone を汚染しないこと',
            '# 注意: limit_req_zone は http {} コンテキストに配置すること（server/location 不可）'
        ];
        if (!realIpTrusted) {
            lines.push('# 注意: set_real_ip_from の信頼設定が未確認です（中継プロキシ背後の送信元誤認に注意）');
        }
        if (guardrails.includes('shared_ip')) {
            lines.push('# 保護メモ: 共有 IP 候補のため burst に余裕幅を加算しています。IP 一括遮断は行わないでください');
        }
        lines.push(
            '',
            '# --- http {} コンテキスト候補（手動確認用・未検証） ---',
            '# limit_req_zone $binary_remote_addr zone=' + meta.zone + ':10m rate=' + ratePerMin + 'r/m;',
            '',
            '# --- server { ' + meta.loc + ' { ... } } 候補（観測専用） ---',
            '# limit_req zone=' + meta.zone + ' burst=' + burst + ' nodelay;',
            '# limit_req_dry_run on;',
            '# limit_req_status 429;'
        );
        return lines.join('\n');
    }

    // §4.5 limit_req_dry_run on 試算提案を生成する。webhook と wp_admin は常に除外し、実適用は不可。
    function proposeDryRunLimit(input, requestedRoute) {
        const analysis = trafficExtended(input);
        const common = {
            dryRunRequired: true,
            zoneContext: 'http',
            canApply: false,
            excludedRoutes: [...EXCLUDED_ROUTES],
            verificationSteps: [...VERIFICATION_STEPS]
        };

        if (analysis.level === 'unknown') {
            return {
                ...common,
                proposals: [],
                blockedReasons: [...analysis.blockedReasons],
                guardrails: []
            };
        }

        const blockedReasons = [...analysis.blockedReasons];
        if (requestedRoute !== undefined && requestedRoute !== null && !PROPOSAL_ROUTES.includes(requestedRoute)) {
            if (!blockedReasons.includes('route_excluded')) blockedReasons.push('route_excluded');
            return {
                ...common,
                proposals: [],
                blockedReasons,
                guardrails: [...analysis.guardrails]
            };
        }

        // 上流障害時は誤提案を抑止する。
        if (analysis.guardrails.includes('upstream_outage')) {
            return {
                ...common,
                proposals: [],
                blockedReasons,
                guardrails: [...analysis.guardrails]
            };
        }

        const {core, routes, guardrails, realIpTrusted, windowEnd} = analysis;
        const targets = requestedRoute ? [requestedRoute] : PROPOSAL_ROUTES.filter(category => {
            const entry = routes[category];
            if (category === 'wp_login') {
                return core.loginFailures >= 10 || entry.post >= 10 || (entry.current >= entry.baseline * 2 && entry.current >= 10);
            }
            if (category === 'forms_ajax' || category === 'rest_api') {
                return entry.current >= entry.baseline * 2 && entry.current >= 20;
            }
            return entry.current >= entry.baseline * 2 && entry.current - entry.baseline >= 50;
        });

        const sharedIpBonus = guardrails.includes('shared_ip') ? 2 : 1;
        const proposals = targets.map(category => {
            const meta = ROUTE_META[category];
            const entry = routes[category];
            const basePerMin = Math.ceil((entry.baseline * 60) / core.windowSeconds);
            const suggestedRatePerMin = Math.max(meta.minRate, basePerMin * meta.factor);
            const suggestedBurst = Math.max(meta.minBurst, Math.ceil(suggestedRatePerMin * 0.5)) * sharedIpBonus;
            const proposalId = shortHash(windowEnd + '|' + category + '|' + suggestedRatePerMin + '|' + suggestedBurst);
            return {
                proposalId,
                routeCategory: category,
                dryRunRequired: true,
                zoneContext: 'http',
                canApply: false,
                suggestedRatePerMin,
                suggestedBurst,
                verificationSteps: [...VERIFICATION_STEPS],
                blockedReasons: [...blockedReasons],
                snippet: buildDryRunSnippet(category, core, entry, suggestedRatePerMin, suggestedBurst, guardrails, realIpTrusted)
            };
        });

        return {
            ...common,
            proposals,
            blockedReasons,
            guardrails: [...guardrails]
        };
    }

    return Object.freeze({simulate, traffic, trafficExtended, proposeDryRunLimit});
});
