<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 巡回は編集キューから独立させ、同じURLの編集世代・再試行回数を変更しない。
function crawl_table() {
    global $wpdb;
    return $wpdb->prefix.'wpctl_crawl';
}

function crawl_install() {
    global $wpdb;
    $table=crawl_table();
    if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($table)))===$table) return;
    ensure($wpdb->query("CREATE TABLE IF NOT EXISTS $table (
        run char(36) NOT NULL, digest char(64) NOT NULL, path text NOT NULL,
        priority int NOT NULL, due bigint NOT NULL DEFAULT 0,
        attempts int NOT NULL DEFAULT 0, result varchar(12) NOT NULL DEFAULT 'waiting',
        PRIMARY KEY (run,digest), KEY pending (run,result,priority,due)
    ) ".$wpdb->get_charset_collate())!==false);
}

function crawl_safe($path) {
    return is_string($path) && ticket_path($path) && can_warm($path,config())
        && !in_array(rawurldecode($path),get_option('wpctl_blocked_paths',[]),true);
}

// アクセス解析側から集計済みのパスと件数だけを受け取る。個別の訪問履歴は不要。
function crawl_popular() {
    $fresh=get_option('wpctl_views_at',0)>time()-DAY_IN_SECONDS;
    if (!has_filter('wpctl_page_views')) return $fresh?get_option('wpctl_top_views',[]):[];
    $counts=apply_filters('wpctl_page_views',$fresh?get_option('wpctl_page_views',[]):[]);
    $out=[];
    foreach ((array)$counts as $path=>$count) {
        if (is_string($path) && crawl_safe($path) && is_int($count) && $count>0) $out[$path]=$count;
    }
    arsort($out,SORT_NUMERIC);
    return array_slice($out,0,100,true);
}

function crawl_add($run,$url,$priority) {
    global $wpdb;
    $path=path_of($url);
    if (!$path || !crawl_safe($path)) return;
    $table=crawl_table();
    ensure(false!==$wpdb->query($wpdb->prepare(
        "INSERT INTO $table (run,digest,path,priority) VALUES (%s,%s,%s,%d)
         ON DUPLICATE KEY UPDATE priority=GREATEST(priority,VALUES(priority))",
        $run,hash('sha256',$path),$path,$priority)));
}

function crawl_state() {
    $s=get_option('wpctl_crawl',[]);
    if (($s['state']??'')==='running') {
        $scan=get_option('wpctl_scan_'.$s['run'],[]);
        if (!empty($scan['finished'])) $s['state']='done';
        elseif (!empty($scan['error'])) $s['state']='paused';
    }
    return $s;
}

function crawl_status() {
    global $wpdb;
    $s=crawl_state();
    if (!$s) return ['state'=>'idle'];
    $table=crawl_table();
    $rows=$wpdb->get_results($wpdb->prepare("SELECT result,COUNT(*) AS n FROM $table WHERE run=%s GROUP BY result",$s['run']));
    $counts=[];
    foreach ($rows as $r) {
        $key=strpos($r->result,'refresh')===0?'waiting':$r->result;
        $counts[$key]=($counts[$key]??0)+(int)$r->n;
    }
    return $s+['counts'=>$counts,'total'=>array_sum($counts),
        'scan'=>get_option('wpctl_scan_'.$s['run'],[])];
}

function crawl_control($data) {
    global $wpdb;
    ensure(permitted('local','purge') && current_user_can('manage_options'));
    $action=$data['command']??'';
    $lock='assist_ctl_'.md5(DB_NAME.crawl_table());
    ensure($wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$lock)));
    try {
        wp_cache_delete('wpctl_crawl','options');
        $s=crawl_state();
        $id=$data['request_id']??'';
        ensure(is_string($id) && wp_is_uuid($id,4));
        $requests=get_option('wpctl_crawl_requests',[]);
        $signature=hash('sha256',wp_json_encode([$action,$data['run']??null,$data['scope']??'all',$data['mode']??'missing',$data['paths']??[]]));
        if (isset($requests[$id])) {
            ensure($requests[$id]===[$signature,$s['run']??null]);
            return crawl_status();
        }
        $state=$s['state']??'idle';
        if ($action==='start') {
            ensure(in_array($state,['idle','done','cancelled'],true) && config()['warm'] && refresh_active());
            ensure(home_url()==='https://'.site_domain() && (!generation_active() || background_active()));
            $scope=$data['scope']??'all';
            $mode=$data['mode']??'missing';
            ensure(in_array($scope,['all','popular','sitemap','paths'],true) && in_array($mode,['missing','force'],true));
            $paths=$data['paths']??[];
            if (is_string($paths)) $paths=preg_split('/\s+/',trim($paths),-1,PREG_SPLIT_NO_EMPTY);
            ensure(is_array($paths) && count($paths)<=500);
            if ($scope==='paths') {
                ensure($paths);
                foreach ($paths as $p) ensure(is_string($p) && crawl_safe($p));
            }
            $popular=crawl_popular();
            ensure($scope!=='popular' || $popular);
            if ($scope==='sitemap') ensure(crawl_sources($scope));
            crawl_install();
            $run=wp_generate_uuid4();
            $table=crawl_table();
            $previous=$s['run']??null;
            if ($previous && $state==='cancelled') {
                $worker='wpctl_'.md5(DB_NAME.$wpdb->prefix.'wpctl_jobs');
                ensure($wpdb->get_var($wpdb->prepare('SELECT IS_FREE_LOCK(%s)',$worker)));
            }
            if ($scope==='paths') {
                foreach ($paths as $path) crawl_add($run,$path,500);
            } else {
                if ($scope!=='popular') crawl_add($run,home_url('/'),900);
                $rank=899;
                if ($scope!=='sitemap') foreach ($popular as $path=>$n) crawl_add($run,$path,$rank--);
            }
            $s=['run'=>$run,'state'=>'running','owner'=>get_current_user_id(),'scope'=>$scope,'mode'=>$mode,
                'site'=>home_url(),'started'=>time()];
        } else {
            ensure($s && ($data['run']??'')===$s['run']);
            $transitions=['running'=>['pause'=>'paused','cancel'=>'cancelled'],
                'paused'=>['resume'=>'running','cancel'=>'cancelled']];
            ensure(isset($transitions[$state][$action]));
            $s['state']=$transitions[$state][$action];
        }
        if ($action==='resume') {
            $scan=get_option('wpctl_scan_'.$s['run'],[]);
            unset($scan['error']);
            update_option('wpctl_scan_'.$s['run'],$scan,false);
        }
        update_option('wpctl_crawl',$s,false);
        ensure(get_option('wpctl_crawl')===$s);
        if ($action==='start') {
            $wpdb->query($wpdb->prepare("DELETE FROM $table WHERE run<>%s",$run));
            if ($previous) delete_option('wpctl_scan_'.$previous);
        }
        update_option('wpctl_crawl_requests',array_slice([$id=>[$signature,$s['run']]]+$requests,0,100,true),false);
        if ($s['state']==='running') schedule(time());
        return crawl_status();
    } finally {
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock));
    }
}

// WordPress 内蔵サイトマップの投稿・分類。一覧を外部URLから取得しない。
function crawl_sources($scope) {
    $items=[];
    if ($scope==='sitemap') {
        $server=wp_sitemaps_get_server();
        ensure($server && $server->sitemaps_enabled() && isset($server->registry));
        $registry=$server->registry;
        foreach (['posts','taxonomies'] as $name) {
            $provider=$registry->get_provider($name);
            if (!$provider) continue;
            foreach ($provider->get_object_subtypes() as $type=>$object) $items[]=[$name,$type,$provider];
        }
    } elseif ($scope==='all') {
        foreach (get_post_types(['public'=>true],'objects') as $type=>$object) {
            if ($type!=='attachment' && is_post_type_viewable($object)) $items[]=['post',$type];
        }
        foreach (get_taxonomies(['public'=>true],'objects') as $type=>$object) {
            if (is_taxonomy_viewable($object)) $items[]=['term',$type];
        }
    }
    return $items;
}

function crawl_scan($s,$scan) {
    global $wpdb;
    $sources=crawl_sources($s['scope']);
    $scan+=['index'=>0,'cursor'=>0];
    $run=$s['run'];
    $item=$sources[$scan['index']]??null;
    if (!$item) return ['complete'=>true];
    [$kind,$type]=$item;
    $cursor=$scan['cursor'];
    if ($kind==='post') {
        if (!$cursor) crawl_add($run,get_post_type_archive_link($type),700);
        $ids=$wpdb->get_col($wpdb->prepare("SELECT ID FROM $wpdb->posts WHERE post_type=%s AND post_status='publish'
            AND post_password='' AND ID>%d ORDER BY ID LIMIT 100",$type,$cursor));
        ensure(!$wpdb->last_error);
        foreach ($ids as $id) crawl_add($run,get_permalink($id),100);
        $more=count($ids)===100;
        $scan['cursor']=(int)end($ids);
    } elseif ($kind==='term') {
        $ids=get_terms(['taxonomy'=>$type,'fields'=>'ids','hide_empty'=>true,'number'=>100,'offset'=>$cursor,'orderby'=>'term_id']);
        ensure(is_array($ids));
        foreach ($ids as $id) crawl_add($run,get_term_link((int)$id,$type),600);
        $more=count($ids)===100;
        $scan['cursor']+=100;
    } else {
        $page=$cursor+1;
        foreach ($item[2]->get_url_list($page,$type) as $entry) crawl_add($run,$entry['loc']??'',100);
        $more=$page<$item[2]->get_max_num_pages($type);
        $scan['cursor']=$page;
    }
    if (!$more) { $scan['index']++; $scan['cursor']=0; }
    return $scan;
}

function crawl_get($path,$encoding) {
    if (background_active()) return ticket_request($path,$encoding,'','',true);
    $r=wp_safe_remote_get(home_url($path),['headers'=>['Accept-Encoding'=>$encoding],
        'cookies'=>[],'redirection'=>0,'timeout'=>warm_timeout(config()),'decompress'=>false,'limit_response_size'=>8388608]);
    ensure(wp_remote_retrieve_response_code($r)===200);
    return wp_remote_retrieve_header($r,'X-WPCTL-Cache');
}

function crawl_visit($path,$mode) {
    if (!crawl_safe($path)) return 'excluded';
    $post=url_to_postid(home_url($path));
    if ($post && (get_post_status($post)!=='publish' || !is_post_type_viewable(get_post_type($post)) || get_post_field('post_password',$post)!=='')) return 'excluded';
    if ($mode==='force') {
        refresh_html($path);
        return 'generated';
    }
    $result='hit';
    foreach (['gzip, deflate, br, zstd','identity'] as $encoding) {
        $status=crawl_get($path,$encoding);
        if ($status==='HIT') continue;
        if ($status==='BYPASS') return 'excluded';
        ensure(in_array($status,['MISS','EXPIRED','STALE','UPDATING'],true));
        // 古い応答は Nginx が裏で更新する。同じ URL を直ちに再取得しない。
        if ($status==='STALE' || $status==='UPDATING') return 'refresh';
        $next=crawl_get($path,$encoding);
        if ($next==='BYPASS' || ($status==='MISS' && $next==='MISS')) return 'excluded';
        if ($next==='STALE' || $next==='UPDATING') return 'refresh';
        ensure($next==='HIT');
        $result='generated';
    }
    return $result;
}

// tick の排他ロック内で実行。編集中のジョブが入れば次のURLに移る前に譲る。
function crawl_tick($deadline) {
    global $wpdb;
    wp_cache_delete('wpctl_crawl','options');
    $s=crawl_state();
    if (($s['state']??'')!=='running') return;
    // PHP が途中終了しても次の定期処理で再開できるようにする。
    schedule(time()+180);
    $run=$s['run'];
    $key='wpctl_scan_'.$run;
    $scan=get_option($key,[]);
    $table=crawl_table();
    try {
        ensure($s['site']===home_url() && home_url()==='https://'.site_domain() && user_can($s['owner'],'wpctl_local_purge') && user_can($s['owner'],'manage_options'));
        ensure(cache_ready() && refresh_active() && config()['warm'] && (!generation_active() || background_active()));
        if (($scan['after']??0)>time()) { schedule($scan['after']); return; }
        if (microtime(true)>=$deadline) { schedule(time()+2); return; }
        if (empty($scan['complete'])) {
            $scan=crawl_scan($s,$scan);
            update_option($key,$scan,false);
        }
        $deferred=0;
        $pending="result IN ('waiting','refresh1','refresh2','refresh3','refresh4','refresh5','refresh6')";
        for ($i=0;$i<10 && microtime(true)<$deadline;$i++) {
            if ($i>0 && $deadline-microtime(true)<min(30,warm_timeout(config()))) break;
            wp_cache_delete('wpctl_crawl','options');
            if (get_option('wpctl_crawl')!==$s) return;
            if ($wpdb->get_var("SELECT 1 FROM {$wpdb->prefix}wpctl_jobs WHERE attempts<5 AND due<=UNIX_TIMESTAMP() LIMIT 1")) break;
            $limit=speed_capacity();
            if (!$limit) break;
            $order=speed_order('digest');
            $rows=$wpdb->get_results($wpdb->prepare("SELECT * FROM $table WHERE run=%s AND $pending
                AND due<=%d ORDER BY $order priority DESC,due,digest LIMIT %d",$run,time(),$limit));
            ensure(!$wpdb->last_error);
            if (!$rows) {
                if (empty($scan['complete'])) break;
                $due=$wpdb->get_var($wpdb->prepare("SELECT MIN(due) FROM $table WHERE run=%s AND $pending",$run));
                ensure(!$wpdb->last_error);
                if ($due) { schedule((int)$due); return; }
                $scan['finished']=time();
                update_option($key,$scan,false);
                return;
            }
            $parallel=speed_can_batch();
            if ($parallel) {
                $safe=$answers=[];
                foreach ($rows as $index=>$row) {
                    $post=url_to_postid(home_url($row->path));
                    if ($post && (get_post_status($post)!=='publish' || !is_post_type_viewable(get_post_type($post)) || get_post_field('post_password',$post)!==''))
                        $answers[$index]=['result'=>'excluded'];
                    else $safe[$index]=$row;
                }
                if ($safe) $answers+=speed_wave($safe,$s['mode']);
            }
            foreach ($rows as $index=>$row) {
                try {
                    if ($parallel) {
                        $result=$answers[$index]['result']??null;
                        ensure($result);
                    } else {
                        $sample=speed_current()['rate'];
                        $start=microtime(true);
                        if ($sample) speed_count('starts',1);
                        try {
                            $result=crawl_visit($row->path,$s['mode']);
                        } catch (\Throwable $e) {
                            if ($sample) speed_sample(true,microtime(true)-$start,0);
                            throw $e;
                        }
                        if ($sample) speed_sample(false,microtime(true)-$start,(int)in_array($result,['hit','generated'],true));
                    }
                    $round=$row->result==='waiting'?0:(int)substr($row->result,7);
                    if ($result==='refresh') {
                        // 更新待ちは通信障害と別に管理。無限巡回を防ぎ、次のURLへ譲る。
                        $delays=[8,16,32,60,120,240];
                        $change=isset($delays[$round])
                            ? ['result'=>'refresh'.($round+1),'due'=>time()+$delays[$round]]
                            : ['result'=>'failed'];
                        $deferred++;
                    } else {
                        $change=['result'=>$round && $result==='hit'?'generated':$result];
                    }
                    if (!empty($scan['errors'])) {
                        unset($scan['errors'],$scan['after']);
                        update_option($key,$scan,false);
                    }
                } catch (\Throwable $error) {
                    $n=(int)$row->attempts+1;
                    $due=time()+30*(2**($n-1));
                    $scan['errors']=($scan['errors']??0)+1;
                    if ($scan['errors']>=3) $scan['after']=$due;
                    $change=['attempts'=>$n,'due'=>$due,'result'=>$n>=4?'failed':$row->result];
                    update_option($key,$scan,false);
                }
                ensure(false!==$wpdb->update($table,$change,['run'=>$run,'digest'=>$row->digest]));
                if (($change['result']??'')==='failed') {
                    $reason=$parallel?($answers[$index]['error']??'更新待ち上限'):'巡回の再試行上限';
                    $reasons=get_option('wpctl_crawl_reasons',[])[$run]??[];
                    update_option('wpctl_crawl_reasons',[$run=>array_slice([$row->digest=>$reason]+$reasons,0,100,true)],false);
                }
                if (($change['result']??'')==='failed' && speed_config()['alerts']) {
                    flag_failure((object)['generation'=>$row->digest,'path'=>$row->path,'phase'=>'crawl']);
                }
            }
            deliver_alerts();
            if ($deferred>=3 || ($scan['after']??0)>time()) break;
        }
        schedule(max(time()+($deferred?8:2),$scan['after']??0));
    } catch (\Throwable $e) {
        $scan['error']='権限・接続・事前生成の設定またはDBを確認して再開してください。';
        update_option($key,$scan,false);
    }
}

function crawl_panel() {
    if (!current_user_can('manage_options')) return;
    $s=crawl_status();
    $labels=['idle'=>'未実行','running'=>'巡回中','paused'=>'一時停止','done'=>'完了','cancelled'=>'中止'];
    echo '<div class="wc-card"><h3>サイト全体のウォームアップ <span class="wc-state'.($s['state']==='running'?' is-ok':'').'">'.esc_html($labels[$s['state']]).'</span></h3>';
    if (isset($s['run'])) {
        echo '<p>検出 '.(int)$s['total'].' 件 ／ ';
        $parts=[];
        foreach (['waiting'=>'待機','hit'=>'既存 HIT','generated'=>'生成確認','excluded'=>'除外','failed'=>'失敗'] as $k=>$label)
            $parts[]=$label.' '.(int)($s['counts'][$k]??0);
        echo esc_html(implode(' ・ ',$parts));
        if (!empty($s['scan']['error'])) echo ' ／ '.esc_html($s['scan']['error']);
        echo '</p>';
    }
    $commands=['running'=>['pause'=>'一時停止','cancel'=>'中止'],'paused'=>['resume'=>'再開','cancel'=>'中止']];
    if (isset($commands[$s['state']])) {
        echo '<div class="wc-inline-actions">';
        foreach ($commands[$s['state']] as $command=>$label) {
            form('local','crawl');
            echo '<input type="hidden" name="command" value="'.$command.'"><input type="hidden" name="run" value="'.esc_attr($s['run']).'">';
            button($label);
        }
        echo '</div><p>処理中のページが終わると停止します。</p>';
    } elseif (!refresh_active() || !config()['warm'] || (generation_active() && !background_active())) {
        echo '<p>事前生成と公開 HTML の裏での置換を有効にしてください。Basic 認証ではバックグラウンド生成も必要です。</p>';
    } else {
        form('local','crawl');
        echo '<input type="hidden" name="command" value="start">
        <p><label>対象 <select name="scope"><option value="all">公開ページと一覧</option>
        <option value="popular">アクセス上位100件まで</option><option value="sitemap">標準サイトマップの投稿・分類</option>
        <option value="paths">指定したパスのみ</option></select></label>
        <label><input type="checkbox" name="mode" value="force"> HIT も置換する（高負荷）</label></p>
        <details class="wc-fold"><summary>対象パスの手動指定（最大500件）</summary><div class="wc-fold-body">
        <textarea name="paths" rows="3" class="large-text" placeholder="/news/"></textarea></div></details>';
        button('巡回を開始');
    }
    echo '</div>';
}

// 公開サイトが明示的に指定したアクセス集計だけを使う。ログイン・Basic 認証は対象外。
function crawl_save_views($data) {
    ensure(current_user_can('manage_options') && permitted('local','apply'));
    ensure(isset($data['views']) && (!isset($data['adaptive']) || is_bool($data['adaptive']) || $data['adaptive']==='1'));
    $views=$data['views'];
    if (is_string($views)) {
        $parsed=[];
        foreach (preg_split('/\R/',trim($views),-1,PREG_SPLIT_NO_EMPTY) as $line) {
            ensure(preg_match('/^(\S+)\s+([1-9]\d{0,8})$/D',trim($line),$m));
            $parsed[$m[1]]=(int)$m[2];
        }
        $views=$parsed;
    }
    ensure(is_array($views) && count($views)<=500);
    foreach ($views as $path=>$count) ensure(is_string($path) && crawl_safe($path) && is_int($count) && $count>0);
    arsort($views,SORT_NUMERIC);
    update_option('wpctl_top_views',array_slice($views,0,100,true),false);
    update_option('wpctl_page_views',$views,false);
    update_option('wpctl_views_at',time(),false);
    if (isset($data['adaptive'])) update_option('wpctl_adaptive',!empty($data['adaptive']),false);
    return ['paths'=>count($views),'adaptive'=>(bool)get_option('wpctl_adaptive')];
}

function crawl_views_panel() {
    if (!current_user_can('manage_options') || !permitted('local','apply')) return;
    $lines=[];
    foreach (get_option('wpctl_page_views',[]) as $path=>$count) $lines[]=$path.' '.$count;
    echo '<h4>アクセス上位と保存期間</h4>';
    form('local','traffic');
    echo '<p>直近24時間のパスと閲覧数を1行ずつ入力（最大500件）。上位100件を先に巡回します。集計は保存から24時間有効です。</p>
        <textarea name="views" rows="4" class="large-text" placeholder="/news/ 150">'.esc_textarea(implode("\n",$lines)).'</textarea>
        <p><label><input type="checkbox" name="adaptive" value="1" '.checked(get_option('wpctl_adaptive'),true,false).'>
        上位の公開 HTML の共有キャッシュ期間を調整</label><br>
        100回以上は30分、1,000回以上は60分。個人向けページのパスは含めないでください。</p>';
    button('アクセス集計を保存');
}

function crawl_ttl($count) {
    return $count>=1000?3600:($count>=100?1800:0);
}

function adaptive_headers() {
    if (!get_option('wpctl_adaptive') || !cache_ready() || headers_sent() || !refresh_active() || generation_active()
        || !config()['enabled'] || !config()['warm'] || is_user_logged_in() || !empty($_COOKIE)
        || !empty($_SERVER['HTTP_AUTHORIZATION']) || !empty($_SERVER['PHP_AUTH_USER'])
        || ($_SERVER['REQUEST_METHOD']??'')!=='GET' || (defined('DONOTCACHEPAGE') && DONOTCACHEPAGE)
        || !is_singular() || !is_post_publicly_viewable(get_queried_object()) || get_queried_object()->post_password) return;
    $path=$_SERVER['REQUEST_URI']??'';
    if (!crawl_safe($path) || path_of(get_permalink(get_queried_object()))!==$path) return;
    $ttl=crawl_ttl(crawl_popular()[$path]??0);
    if (!$ttl) return;
    // 最初の出力時に最終ヘッダーを確認。転送先の共有プロキシには TTL を伝えない。
    ob_start(static function($chunk,$phase) use ($ttl) {
        if (($phase & PHP_OUTPUT_HANDLER_START) && !($phase & PHP_OUTPUT_HANDLER_CLEAN)
            && !headers_sent() && http_response_code()===200 && !(defined('DONOTCACHEPAGE') && DONOTCACHEPAGE)) {
            $html=false;
            foreach (headers_list() as $h) {
                if (preg_match('/^(set-cookie|cache-control|expires|vary|x-accel-expires|pragma|location):/i',$h)) return $chunk;
                if (preg_match('~^Content-Type:\s*text/html\b~i',$h)) $html=true;
            }
            if ($html) header('X-Accel-Expires: '.$ttl);
        }
        return $chunk;
    },8192);
}
add_action('template_redirect',__NAMESPACE__.'\\adaptive_headers',PHP_INT_MAX);
