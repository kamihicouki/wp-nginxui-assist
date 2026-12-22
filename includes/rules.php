<?php
namespace WPCTL;
defined('ABSPATH') || exit;

const DEFAULT_WARM_TIMEOUT = 25;

function warm_timeout($settings) {
    $seconds = array_key_exists('warm_timeout',$settings) ? $settings['warm_timeout'] : DEFAULT_WARM_TIMEOUT;
    ensure(is_int($seconds) && $seconds >= 5 && $seconds <= 60);
    return $seconds;
}

function defaults() {
    return [
        'version' => 1,
        'policy' => ['mode'=>'proxy', 'minutes'=>10, 'exclude'=>['/contact','/inquiry','/application']],
        'enabled' => false,
        'warm' => true,
        'automatic' => true,
        'warm_timeout' => DEFAULT_WARM_TIMEOUT,
        'rules' => [
            ['event'=>'post', 'type'=>'post', 'targets'=>['self','home','tax:category'], 'priority'=>50, 'action'=>'now'],
            ['event'=>'post', 'type'=>'page', 'targets'=>['self'], 'priority'=>40, 'action'=>'now'],
        ],
    ];
}

function valid_path($path) {
    return is_string($path) && strlen($path) <= 1500
        && preg_match('#^/(?!/)[a-zA-Z0-9%_./~-]*$#D', $path)
        && !preg_match('#\.\.|%2e|%2f|%5c|%00|%0d|%0a#i', $path);
}

function ensure($ok) {
    if (!$ok) throw new \InvalidArgumentException('Invalid configuration');
}

// 未知の属性を捨てて、接続情報と権限を設定ファイルから切り離す。
function parse_config($input) {
    ensure(is_array($input) && ($input['version'] ?? null) === 1);
    ensure(!array_key_exists('automatic',$input) || is_bool($input['automatic']));
    $p = $input['policy'] ?? [];
    ensure(in_array($p['mode'] ?? '', ['proxy','fastcgi'], true));
    ensure(is_int($p['minutes'] ?? null) && $p['minutes'] >= 1 && $p['minutes'] <= 1440);
    ensure(is_array($p['exclude'] ?? null) && count($p['exclude']) <= 64);
    foreach ($p['exclude'] as $path) ensure(is_string($path) && preg_match('#^/[a-zA-Z0-9_/-]{1,180}$#D',$path));
    ensure(is_bool($input['enabled'] ?? null) && is_bool($input['warm'] ?? null));
    ensure(is_array($input['rules'] ?? null) && count($input['rules']) <= 100);
    $rules = [];
    foreach ($input['rules'] as $r) {
        ensure(is_array($r));
        foreach (['event','type'] as $key) ensure(is_string($r[$key] ?? null) && preg_match('/^[a-zA-Z0-9_-]{1,80}$/D',$r[$key]));
        ensure(is_int($r['priority'] ?? null) && $r['priority'] >= 0 && $r['priority'] <= 999);
        ensure(in_array($r['action'] ?? '', ['now','later','purge'], true));
        ensure(is_array($r['targets'] ?? null) && count($r['targets']) <= 100 && count($r['targets']) > 0);
        foreach ($r['targets'] as $t) {
            ensure(is_string($t) && (valid_path($t) || preg_match('/^(self|home|parent|tax:[a-z0-9_-]+|related:[a-z0-9_-]+)$/D',$t)));
        }
        $rules[] = ['event'=>$r['event'],'type'=>$r['type'],'targets'=>array_values(array_unique($r['targets'])),
            'priority'=>$r['priority'],'action'=>$r['action']];
    }
    return ['version'=>1,'policy'=>['mode'=>$p['mode'],'minutes'=>$p['minutes'],'exclude'=>array_values($p['exclude'])],
        'enabled'=>$input['enabled'],'warm'=>$input['warm'],'warm_timeout'=>warm_timeout($input),'automatic'=>$input['automatic']??true,'rules'=>$rules];
}

function config() {
    return get_option('wpctl_config', defaults());
}

function events() {
    return array_unique(array_merge(['post'], (array) apply_filters('wpctl_events', [])));
}

function missing($config) {
    $result = [];
    foreach ($config['rules'] as $r) {
        if (!post_type_exists($r['type'])) $result[] = $r['type'];
        if (!in_array($r['event'], events(), true)) $result[] = $r['event'];
        foreach ($r['targets'] as $t) {
            if (strpos($t,'tax:') === 0 && !taxonomy_exists(substr($t,4))) $result[] = $t;
            if (strpos($t,'related:') === 0 && !has_filter('wpctl_related_'.substr($t,8))) $result[] = $t;
        }
    }
    return array_unique($result);
}

function path_of($url) {
    if (!is_string($url) || !$url) return null;
    if (valid_path($url)) return $url;
    $parts = wp_parse_url($url);
    if (!$parts || isset($parts['query']) || ($parts['host'] ?? '') !== wp_parse_url(home_url(),PHP_URL_HOST)) return null;
    $path = $parts['path'] ?? '/';
    return valid_path($path) ? $path : null;
}

function explicit_plan($id, $event, $config) {
    $post = get_post($id);
    if (!$post || $post->post_status !== 'publish' || !is_post_type_viewable($post->post_type)) return [];
    $result = [];
    foreach ($config['rules'] as $r) {
        if ($r['type'] !== $post->post_type || $r['event'] !== $event) continue;
        foreach ($r['targets'] as $t) {
            $urls = [];
            if ($t === 'self') $urls[] = get_permalink($post);
            elseif ($t === 'home') $urls[] = home_url('/');
            elseif ($t === 'parent' && $post->post_parent) $urls[] = get_permalink($post->post_parent);
            elseif (strpos($t,'tax:') === 0) {
                $tax = substr($t,4);
                foreach (get_the_terms($id,$tax) ?: [] as $term) {
                    if (!($term instanceof \WP_Term)) continue;
                    foreach (array_merge([$term->term_id],get_ancestors($term->term_id,$tax,'taxonomy')) as $tid)
                        $urls[] = get_term_link((int)$tid,$tax);
                }
            } elseif (strpos($t,'related:') === 0) {
                $urls = (array) apply_filters('wpctl_related_'.substr($t,8), [], $post);
            } elseif (valid_path($t)) $urls[] = $t;
            foreach ($urls as $url) {
                $path = path_of($url);
                if (!$path || (isset($result[$path]) && $result[$path]['priority'] >= $r['priority'])) continue;
                $action = can_warm($path,$config) && !$post->post_password ? $r['action'] : 'purge';
                $result[$path] = ['priority'=>$r['priority'],'action'=>$action];
            }
        }
    }
    return $result;
}

// プレビュー、再生成、Nginx の常時除外は同じ境界を使う。
function excluded_uri_pattern() {
    return '/(wp-admin|wp-login[.]php|wp-json|xmlrpc[.]php|cart|checkout|my-account|contact|inquiry|application|private|protected|restricted)(/|$)';
}

function can_warm($path,$config) {
    if (!$config['warm'] || !valid_path($path)) return false;
    foreach ($config['policy']['exclude'] as $prefix) {
        if (stripos(rawurldecode($path),$prefix) === 0) return false;
    }
    return !preg_match('#'.excluded_uri_pattern().'#i',rawurldecode($path));
}
