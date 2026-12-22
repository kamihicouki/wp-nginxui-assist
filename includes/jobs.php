<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function install() {
    global $wpdb;
    require_once ABSPATH.'wp-admin/includes/upgrade.php';
    install_dependencies();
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

function enqueue($paths, $owner = 0, $generation=null) {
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
    if ($paths) schedule(time());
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
function tick() {
    global $wpdb;
    $table = $wpdb->prefix.'wpctl_jobs';
    $lock = 'wpctl_'.md5(DB_NAME.$table);
    if (!$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$lock))) {
        schedule(time()+30);
        return;
    }
    try {
        schedule(time()+180);
        $worker=background_active() && (wp_doing_cron() || (defined('WP_CLI') && WP_CLI));
        $deadline=microtime(true)+40;
        if ($worker && wp_doing_cron() && !repair_apache()) { schedule(time()+60); return; }
        $server=generation_active() && !$worker?" AND phase != 'warm'":'';
        $order=refresh_active()?"priority DESC,due,id":"(phase='warm'),priority DESC,due,id";
        $live=refresh_active() && ($worker || wp_doing_cron());
        $jobs=$live ? [] : $wpdb->get_results($wpdb->prepare("SELECT * FROM $table WHERE due <= %d $server AND attempts < 5 ORDER BY $order LIMIT 10",time()));
        $remaining=10;
        // 同じワーカー内で無効化を先に済ませ、残り時間で即時生成する。
        while ($jobs || ($live && $remaining-- > 0)) {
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
            try {
                if (refresh_active() && in_array(rawurldecode($j->path),get_option('wpctl_blocked_paths',[]),true)) {
                    record_job($j,'公開停止により共有対象外');
                    $wpdb->delete($table,$where);
                    continue;
                }
                if ($j->phase === 'warm') {
                    if (can_warm($j->path,config())) {
                        if (refresh_active()) record_job($j,refresh_html($j->path));
                        elseif ($worker) record_job($j,background_warm($j->path));
                        else {
                            warm($j->path);
                            record_job($j,'再生成要求成功');
                        }
                    } else record_job($j,'対象外');
                } else {
                    if (refresh_active() && $j->phase==='purge') {
                        record_job($j,refresh_html($j->path));
                    } else record_job($j,invalidate($j->path));
                    if ($j->phase !== 'purge') {
                        $changed=$wpdb->update($table,['phase'=>'warm','due'=>time()+($j->phase === 'later' ? 300 : 0),'attempts'=>0],$where);
                        if ($changed && $j->phase==='now' && ($worker || (wp_doing_cron() && !generation_active()))) {
                            $j->phase='warm';
                            $j->attempts=0;
                            if (refresh_active()) array_unshift($jobs,$j);
                            else $jobs[]=$j;
                        }
                        continue;
                    }
                }
                $wpdb->delete($table,$where);
            } catch (\Throwable $e) {
                if ($j->attempts >= 4 && $wpdb->get_var($wpdb->prepare(
                    "SELECT 1 FROM $table WHERE id=%s AND generation=%s",$j->id,$j->generation))) flag_failure($j);
                record_job($j,$j->attempts >= 4 ? '失敗' : '再試行待ち');
                $wpdb->update($table,['attempts'=>$j->attempts+1,'due'=>time()+30*(2**$j->attempts)],$where);
            }
        }
        deliver_alerts();
        $due = $wpdb->get_var("SELECT MIN(due) FROM $table WHERE attempts < 5".(generation_active() && !background_active()?" AND phase != 'warm'":""));
        if ($due) schedule(max(time()+1,(int)$due));
        else wp_clear_scheduled_hook('wpctl_tick');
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
