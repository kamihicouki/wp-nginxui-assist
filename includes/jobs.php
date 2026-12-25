<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function install() {
    global $wpdb;
    require_once ABSPATH.'wp-admin/includes/upgrade.php';
    install_dependencies();
    crawl_install();
    dbDelta("CREATE TABLE {$wpdb->prefix}wpctl_jobs (
        id char(64) NOT NULL,
        generation char(36) NOT NULL,
        path text NOT NULL,
        phase varchar(10) NOT NULL,
        priority int NOT NULL,
        due bigint NOT NULL,
        attempts int NOT NULL DEFAULT 0,
        owner bigint NOT NULL DEFAULT 0,
        PRIMARY KEY  (id),
        KEY due (due)
    ) ".$wpdb->get_charset_collate().";");
}
register_activation_hook(dirname(__DIR__).'/wp-nginxui-assist.php', __NAMESPACE__.'\\install');

function schedule($due) {
    $existing = wp_next_scheduled('wpctl_tick');
    if ($existing && $existing <= $due) return;
    if ($existing) wp_unschedule_event($existing,'wpctl_tick');
    wp_schedule_single_event($due,'wpctl_tick');
}

function enqueue($paths, $owner = 0, $generation=null, $immediate=false) {
    global $wpdb;
    $ok=true;
    foreach ($paths as $path=>$job) {
        ensure(valid_path($path));
        // 旧世代の権限や再生成指示は引き継がず、待機中の優先度だけを維持する。
        $saved=$wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->prefix}wpctl_jobs (id,generation,path,phase,priority,due,owner)
             VALUES (%s,%s,%s,%s,%d,%d,%d)
             ON DUPLICATE KEY UPDATE generation=VALUES(generation),phase=VALUES(phase),
             priority=GREATEST(priority,VALUES(priority)),due=VALUES(due),owner=VALUES(owner),attempts=0",
            hash('sha256',$path),$generation??wp_generate_uuid4(),$path,$job['action'],$job['priority'],time(),$owner
        ));
        if (!$saved) { $ok=false; update_option('wpctl_queue_error',time(),false); }
    }
    // ジョブ自体は即時実行可能。通知に失敗した場合の定期処理だけに猶予を設ける。
    if ($paths) schedule(time()+($immediate ? 15 : 0));
    return $ok;
}

function register_events() {
    if (!config()['enabled'] || !cache_ready()) return;
    track_changes();
    $before = $previous = [];
    $capture = function($id,$data=[]) use (&$before,&$previous) {
        if (wp_is_post_revision($id)) return;
        $old=get_post($id);
        if (!$old) return;
        if ($old->post_status==='publish') $previous[$id]=path_of(get_permalink($old));
        $full=current_filter()==='before_delete_post' || changes_membership($old,$data);
        $before[$id] = plan($id,'post',config(),$full);
    };
    add_action('pre_post_update',$capture,10,2);
    add_action('before_delete_post',$capture);
    $flush = function($id,$post=null,$update=true) use (&$before,&$previous) {
        if (current_filter()!=='deleted_post' && wp_is_post_revision($id)) return;
        // deleted_post の時点では WordPress のオブジェクトキャッシュに投稿が残る。
        $new = current_filter()==='deleted_post' ? [] : plan($id,'post',config(),!$update);
        global $wpctl_meta,$wpctl_structural;
        $prior=$before[$id]??[];
        if (!empty($wpctl_meta[$id]) && empty($wpctl_structural[$id]) && current_filter()!=='deleted_post') $prior=[];
        foreach ($prior as $path=>$rule) {
            if (!isset($new[$path])) $new[$path] = ['priority'=>$rule['priority'],'action'=>'purge'];
        }
        if (!skip_unchanged($id,$new,$before[$id]??[])) {
            if (current_filter()==='deleted_post') enqueue($new);
            else enqueue_edit($id,$new);
        }
        // 旧URLを参照先から取り除く。ほかのページが同じ投稿に持つ依存は残す。
        if (!empty($previous[$id]) && get_option('wpctl_links_schema') &&
            (current_filter()==='deleted_post' || get_post_status($id)!=='publish' ||
            get_post_field('post_password',$id)!=='' || $previous[$id]!==path_of(get_permalink($id)))) {
            global $wpdb;
            $wpdb->delete($wpdb->prefix.'wpctl_links',['target'=>dep_key($previous[$id])]);
        }
        unset($before[$id],$previous[$id]);
    };
    add_action('wp_after_insert_post',$flush,99,3);
    add_action('deleted_post',$flush,99);
    foreach (events() as $event) {
        if ($event === 'post') continue;
        add_action($event,function($id) use ($event) {
            if (is_numeric($id) && $id > 0) enqueue(plan((int)$id,$event,config()));
        },99);
    }
}

function warm($path) {
    ensure(valid_path($path));
    if (!empty(saved_connection()['public_pages'])) {
        $first=cache_request($path);
        ensure(in_array($first,['HIT','MISS','EXPIRED'],true) && ($first==='HIT' || cache_request($path)==='HIT'));
        return;
    }
    $home = wp_parse_url(home_url());
    $url = $home['scheme'].'://'.$home['host'].(isset($home['port']) ? ':'.$home['port'] : '').$path;
    $response = wp_safe_remote_get($url,['redirection'=>0,'timeout'=>warm_timeout(config()),'limit_response_size'=>4194304,'cookies'=>[]]);
    ensure(wp_remote_retrieve_response_code($response) === 200);
}

// 同じURLの更新が処理中に到着しても、新しい世代を削除しない。
function tick($immediate=false) {
    global $wpdb;
    $immediate=$immediate===true;
    clear_wake();
    $table = $wpdb->prefix.'wpctl_jobs';
    $lock = 'wpctl_'.md5(DB_NAME.$table);
    if (!$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$lock))) {
        schedule(time()+30);
        return;
    }
    try {
        if (get_option('wpctl_speed_pause')) return;
        update_option('wpctl_last_tick',time(),false);
        schedule(time()+180);
        $runner=$immediate || wp_doing_cron();
        $worker=background_active() && ($runner || (defined('WP_CLI') && WP_CLI));
        $deadline=microtime(true)+40;
        if ($worker && $runner && !repair_apache()) { schedule(time()+60); return; }
        $server=generation_active() && !$worker?" AND phase != 'warm'":'';
        $order=refresh_active()?"priority DESC,due,id":"(phase='warm'),priority DESC,due,id";
        $order="(priority>=1000) DESC,".speed_order('id').$order;
        $live=refresh_active() && ($runner || $worker || (defined('WP_CLI') && WP_CLI && speed_can_batch()));
        $jobs=$live ? [] : $wpdb->get_results($wpdb->prepare("SELECT * FROM $table WHERE due <= %d $server AND attempts < 5 ORDER BY $order LIMIT 10",time()));
        $connection=saved_connection();
        $parallel=$live && speed_can_batch() && !empty($connection['public_pages']) && ($connection['domain']??'')===site_domain();
        $remaining=$parallel?60:10;
        // 同じワーカー内で無効化を先に済ませ、残り時間で即時生成する。
        while ($jobs || ($live && $remaining-- > 0)) {
            if (microtime(true)>=$deadline) break;
            $capacity=speed_capacity();
            if (!$capacity) break;
            if ($parallel && speed_can_batch() && !$jobs && speed_jobs($table,$order,$capacity)) continue;
            // 生成中に届いた編集を次の関連URLより先に処理する。
            $j=$jobs ? array_shift($jobs) : $wpdb->get_row($wpdb->prepare(
                "SELECT * FROM $table WHERE due <= %d $server AND attempts < 5 ORDER BY $order LIMIT 1",time()));
            if (!$j) break;
            if ($j->phase==='warm' && !$wpdb->get_var($wpdb->prepare(
                "SELECT 1 FROM $table WHERE id=%s AND generation=%s AND phase='warm'",$j->id,$j->generation))) continue;
            if (($worker || refresh_active() || $j->phase==='warm') && microtime(true)>=$deadline) break;
            $where = ['id'=>$j->id,'generation'=>$j->generation];
            if ($j->owner ? !user_can((int)$j->owner,'wpctl_local_purge') : !config()['enabled']) {
                record_job($j,'権限または自動更新の停止');
                $wpdb->delete($table,$where);
                continue;
            }
            $crawl=crawl_state();
            $started=microtime(true);
            $sample=speed_current()['rate'] && in_array($j->phase,['warm','purge'],true);
            $verified=false;
            try {
                if (refresh_active() && in_array(rawurldecode($j->path),get_option('wpctl_blocked_paths',[]),true)) {
                    record_job($j,'公開停止により共有対象外');
                    $wpdb->delete($table,$where);
                    continue;
                }
                if ($sample) speed_count('starts',1);
                if ($j->phase === 'warm') {
                    if (can_warm($j->path,config())) {
                        if (refresh_active()) { record_job($j,refresh_html($j->path)); $verified=true; }
                        elseif ($worker) record_job($j,background_warm($j->path));
                        else {
                            warm($j->path);
                            record_job($j,'再生成要求成功');
                        }
                    } else record_job($j,'対象外');
                } else {
                    if (refresh_active() && $j->phase==='purge') {
                        record_job($j,refresh_html($j->path));
                        $verified=true;
                    } else record_job($j,invalidate($j->path));
                    if ($j->phase !== 'purge') {
                        $changed=$wpdb->update($table,['phase'=>'warm','due'=>time()+($j->phase === 'later' ? 300 : 0),'attempts'=>0],$where);
                        if ($changed && $j->phase==='now' && ($worker || ($runner && !generation_active()))) {
                            $j->phase='warm';
                            $j->attempts=0;
                            if (refresh_active()) array_unshift($jobs,$j);
                            else $jobs[]=$j;
                        }
                        continue;
                    }
                }
                if ($wpdb->delete($table,$where)===1 && $verified) speed_merge($j,$crawl);
                if ($sample) speed_sample(false,microtime(true)-$started,(int)$verified);
            } catch (\Throwable $e) {
                if ($sample) speed_sample(true,microtime(true)-$started,0);
                if ($j->attempts >= 4 && $wpdb->get_var($wpdb->prepare(
                    "SELECT 1 FROM $table WHERE id=%s AND generation=%s",$j->id,$j->generation))) flag_failure($j);
                record_job($j,$j->attempts >= 4 ? '失敗' : '再試行待ち');
                $wpdb->update($table,['attempts'=>$j->attempts+1,'due'=>time()+30*(2**$j->attempts)],$where);
            }
        }
        deliver_alerts();
        $eligible=generation_active() && !background_active()?" AND phase != 'warm'":"";
        $due = $wpdb->get_var("SELECT MIN(due) FROM $table WHERE attempts < 5 $eligible");
        if ($due) schedule(max(time()+1,(int)$due));
        else {
            wp_clear_scheduled_hook('wpctl_tick');
            // 終了直前に別リクエストが登録したジョブを取り残さない。
            if ($wpdb->get_var("SELECT 1 FROM $table WHERE attempts < 5 $eligible AND priority=1000 AND due<=UNIX_TIMESTAMP() LIMIT 1"))
                schedule(time()+1);
        }
        if ($runner || $worker || (defined('WP_CLI') && WP_CLI)) crawl_tick($deadline);
        elseif ((crawl_state()['state']??'')==='running') schedule(time()+2);
        if (!$due && (crawl_state()['state']??'')!=='running') delete_option('wpctl_boost');
    } finally {
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock));
    }
}

function batch() {
    global $wpdb;
    $state = get_option('wpctl_batch_state');
    if (!$state || !user_can($state['owner'],'wpctl_local_purge') || !config()['warm']) return;
    $ids = $wpdb->get_col($wpdb->prepare("SELECT ID FROM $wpdb->posts WHERE ID > %d AND post_status='publish' ORDER BY ID LIMIT 50",$state['after']));
    $paths = [];
    foreach ($ids as $id) {
        foreach (plan($id,'post',config()) as $path=>$job) {
            if (!isset($paths[$path]) || $job['priority'] > $paths[$path]['priority']) $paths[$path] = $job;
        }
    }
    enqueue($paths,$state['owner']);
    if (count($ids) === 50) {
        $state['after'] = (int)end($ids);
        update_option('wpctl_batch_state',$state,false);
        wp_schedule_single_event(time()+60,'wpctl_batch');
    } else delete_option('wpctl_batch_state');
}
add_action('wpctl_batch',__NAMESPACE__.'\\batch');

// 送信先・処理内容は固定。リクエストから更新URLや権限を受け取らない。
const WAKE_PATH='/wp-json/wp-nginxui-assist/v1/wake';

function clear_wake($token='') {
    global $wpdb;
    $raw=$wpdb->get_var("SELECT option_value FROM $wpdb->options WHERE option_name='wpctl_wake_once'");
    if (!$raw) return false;
    $entry=json_decode($raw,true);
    $expired=($entry['until']??0)<=time();
    if (!$expired && (!$token || !hash_equals($entry['hash'],hash('sha256',$token)))) return false;
    // 同じ通知の再送や古いリクエストによる新通知の削除を防ぐ。
    if (!$wpdb->delete($wpdb->options,['option_name'=>'wpctl_wake_once','option_value'=>$raw])) return false;
    foreach ($entry['files']??[] as $name) {
        if (preg_match('/^[a-f0-9]{40}-[0-9]{12}$/D',$name)) @unlink(ticket_dir().'/'.$name);
    }
    return !$expired;
}

function dispatch_edit() {
    global $wpdb;
    if (!config()['enabled'] || !refresh_active() || (generation_active() && !background_active())) return;
    if (!$wpdb->get_var("SELECT 1 FROM {$wpdb->prefix}wpctl_jobs WHERE priority=1000 AND attempts=0 AND due<=UNIX_TIMESTAMP() LIMIT 1")) return;
    $files=[];
    try {
        clear_wake();
        $token=bin2hex(random_bytes(32));
        $url=home_url(WAKE_PATH);
        ensure($url==='https://'.site_domain().WAKE_PATH);
        $headers=['Cache-Control'=>'no-store','X-WPCTL-Worker'=>$token];
        if (background_active()) {
            issue_tickets(WAKE_PATH,$token,$files);
            $headers['X-WPCTL-Warm']=$token;
        }
        $data=wp_json_encode(['until'=>time()+15,'hash'=>hash('sha256',$token),'files'=>array_map('basename',$files)]);
        // option_name の一意制約で並行保存を集約。短命の行はキャッシュを経由しない。
        if (!$wpdb->query($wpdb->prepare(
            "INSERT IGNORE INTO $wpdb->options (option_name,option_value,autoload) VALUES ('wpctl_wake_once',%s,'no')",$data))) return;
        $files=[]; // 受信側または期限切れ時に片付ける
        wp_safe_remote_get($url,['headers'=>$headers,'cookies'=>[],'blocking'=>false,
            'redirection'=>0,'timeout'=>0.5,'httpversion'=>'1.1']);
    } catch (\Throwable $e) {
        // 起動できない場合も既に登録した定期処理で回収する。
    } finally {
        foreach ($files as $file) @unlink($file);
    }
}

function receive_edit() {
    if (($_SERVER['REQUEST_URI']??'')!==WAKE_PATH) return;
    ignore_user_abort(true);
    nocache_headers();
    $token=$_SERVER['HTTP_X_WPCTL_WORKER']??'';
    if (($_SERVER['REQUEST_METHOD']??'')!=='GET' || !preg_match('/^[a-f0-9]{64}$/D',$token)
        || !clear_wake($token) || !config()['enabled'] || !refresh_active()) {
        status_header(403);
        exit;
    }
    status_header(204);
    if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
    tick(true);
    exit;
}
add_action('init',__NAMESPACE__.'\\receive_edit',98);
