<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function speed_defaults() {
    return ['mode'=>'legacy','parallel'=>2,'rate'=>60,'slow'=>5,'night'=>'legacy',
        'from'=>0,'to'=>6,'priority'=>[],'deploy'=>'off','alerts'=>0];
}

function speed_settings($input) {
    $s=speed_defaults();
    foreach (['parallel'=>[1,6],'rate'=>[1,600],'slow'=>[1,60],'from'=>[0,23],'to'=>[0,23]] as $key=>$limits) {
        $v=$input[$key]??$s[$key];
        ensure(is_scalar($v) && ctype_digit((string)$v) && $v>=$limits[0] && $v<=$limits[1]);
        $s[$key]=(int)$v;
    }
    foreach (['mode','night','deploy'] as $key) {
        $s[$key]=$input[$key]??$s[$key];
        ensure(in_array($s[$key],$key==='deploy'?['off','popular','all']:['legacy','eco','normal','fast','custom'],true));
    }
    $s['alerts']=empty($input['alerts'])?0:1;
    $s['priority']=array_unique(preg_split('/\s+/',trim($input['priority']??''),-1,PREG_SPLIT_NO_EMPTY));
    ensure(count($s['priority'])<=50);
    foreach ($s['priority'] as $p) ensure(crawl_safe($p));
    return $s;
}

function speed_profile($s,$hour,$boost,$health) {
    $mode=$s['mode'];
    $active=$s['from']<=$s['to'] ? $hour>=$s['from'] && $hour<$s['to'] : $hour>=$s['from'] || $hour<$s['to'];
    if ($active && $s['night']!=='legacy') $mode=$s['night'];
    if ($boost) $mode='boost';
    $profiles=['legacy'=>[1,0],'eco'=>[1,12],'normal'=>[2,60],'fast'=>[4,120],
        'boost'=>[6,240],'custom'=>[$s['parallel'],$s['rate']]];
    [$width,$rate]=$profiles[$mode];
    return ['mode'=>$mode,'width'=>max(1,$width >> ($health['level']??0)),'rate'=>$rate];
}

function speed_health($h,$bad,$now) {
    if ($bad) {
        $h['level']=min(3,($h['level']??0)+1);
        $h['good']=0;
        if ($h['level']>=3) $h['until']=$now+60;
    } elseif (($h['level']??0)>0) {
        $h['good']=($h['good']??0)+1;
        if ($h['good']>=3) { $h['level']--; $h['good']=0; }
    }
    return $h;
}

function speed_config() {
    return get_option('wpctl_speed',[])+speed_defaults();
}

function speed_current() {
    $h=get_option('wpctl_health',[]);
    $p=speed_profile(speed_config(),(int)wp_date('G'),get_option('wpctl_boost',0)>time(),$h);
    $p['wait']=$p['rate']?max(0,($h['until']??0)-time()):0;
    if (generation_active() || !refresh_active() || !config()['warm'] || !speed_multi_available() || home_url()!=='https://'.site_domain()) $p['width']=1;
    return $p;
}

function speed_order($column) {
    $paths=speed_config()['priority'];
    if (!$paths) return '';
    $keys=array_map(function($p){return hash('sha256',$p);},$paths);
    return "($column IN ('".implode("','",$keys)."')) DESC,";
}

// tick の共通ロックを保持したまま、直近60秒の開始数を両キューで共有する。
function speed_capacity() {
    foreach (['wpctl_speed','wpctl_speed_pause','wpctl_boost'] as $key) wp_cache_delete($key,'options');
    if (get_option('wpctl_speed_pause')) return 0;
    $p=speed_current();
    if (!$p['rate']) return 1;
    if ($p['wait']) return 0;
    return min($p['width'],max(0,$p['rate']-count(speed_recent('starts'))));
}

function speed_recent($key) {
    return array_values(array_filter(get_option('wpctl_'.$key,[]),function($t){return $t>time()-60;}));
}

function speed_count($key,$n) {
    update_option('wpctl_'.$key,array_merge(speed_recent($key),array_fill(0,$n,time())),false);
}

function speed_sample($bad,$elapsed,$completed) {
    speed_count('completed',$completed);
    $h=speed_health(get_option('wpctl_health',[]),$bad || $elapsed>=speed_config()['slow'],time());
    update_option('wpctl_health',$h,false);
}

function speed_can_batch() {
    return refresh_active() && !generation_active() && !background_active() && config()['warm']
        && speed_current()['rate'] && home_url()==='https://'.site_domain();
}

function speed_merge($j,$s) {
    global $wpdb;
    if (!in_array($s['state']??'',['running','paused'],true) || $s['site']!==home_url()) return;
    $wpdb->query($wpdb->prepare("UPDATE ".crawl_table()." SET result='generated'
        WHERE run=%s AND digest=%s AND (result='waiting' OR result LIKE 'refresh%%')",$s['run'],$j->id));
}

function speed_jobs($table,$order,$capacity) {
    global $wpdb;
    $rows=$wpdb->get_results($wpdb->prepare("SELECT * FROM $table WHERE due<=%d AND attempts<5 ORDER BY $order LIMIT %d",time(),$capacity));
    $batch=[];
    foreach ($rows as $j) {
        if (!in_array($j->phase,['now','purge','warm'],true) || !crawl_safe($j->path) ||
            ($j->owner?!user_can($j->owner,'wpctl_local_purge'):!config()['enabled'])) break;
        $batch[]=$j;
    }
    if (!$batch) return false;
    $crawl=crawl_state();
    foreach (speed_wave($batch,'force') as $i=>$answer) {
        $j=$batch[$i];
        $where=['id'=>$j->id,'generation'=>$j->generation];
        if (($answer['result']??'')==='generated') {
            if ($wpdb->delete($table,$where)===1) {
                record_job($j,isset($answer['redirect'])?'301 移転先確認済み ／ BYPASS → HIT ／ BYPASS → HIT':'BYPASS → HIT ／ BYPASS → HIT');
                speed_merge($j,$crawl);
            }
        } else {
            $n=$j->attempts+1;
            if ($wpdb->update($table,['attempts'=>$n,'due'=>time()+30*2**($n-1)],$where)) {
                $reason=$answer['error']??'対象外';
                record_job($j,($n>=5?'失敗':'再試行待ち').' ／ '.$reason);
                if ($n>=5) flag_failure($j);
            }
        }
    }
    return true;
}

function speed_progress() {
    global $wpdb;
    $r=$wpdb->get_row("SELECT COUNT(*) total,SUM(attempts>=5) failed,SUM(attempts BETWEEN 1 AND 4) retry,
        SUM(attempts<5 AND due>UNIX_TIMESTAMP()) future,MIN(IF(attempts<5,due,NULL)) oldest FROM {$wpdb->prefix}wpctl_jobs");
    $c=crawl_status();
    $waiting=(int)($c['counts']['waiting']??0);
    $overlap=0;
    if ($waiting) {
        $overlap=(int)$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM ".crawl_table()." c JOIN {$wpdb->prefix}wpctl_jobs j
            ON j.id=c.digest WHERE c.run=%s AND j.attempts<5 AND (c.result='waiting' OR c.result LIKE 'refresh%%')",$c['run']));
    }
    $remaining=(int)$r->total-(int)$r->failed+$waiting-$overlap;
    $per=count(speed_recent('completed'));
    $p=speed_current();
    return ['残りURL'=>$remaining,'重複'=>$overlap,'通常予約'=>(int)$r->total,'予約時刻前'=>(int)$r->future,'再試行'=>(int)$r->retry,
        '巡回待ち'=>$waiting,'失敗'=>(int)$r->failed+($c['counts']['failed']??0),
        '直近1分の確認'=>$per,'並列上限'=>$p['width'],'自動停止残り秒'=>$p['wait'],
        '推定残り分'=>$per && !$r->future && !$p['wait'] && ($c['state']??'')!=='paused' && !get_option('wpctl_speed_pause')?ceil($remaining/$per):'―'];
}

function speed_watch() {
    global $wpdb;
    if (!speed_config()['alerts'] || get_option('wpctl_speed_pause')) return;
    $old=$wpdb->get_var("SELECT MIN(due) FROM {$wpdb->prefix}wpctl_jobs WHERE attempts<5");
    $s=crawl_state();
    $stuck=($old && $old<time()-300) || (($s['state']??'')==='running' && get_option('wpctl_last_tick',0)<time()-300 && $s['started']<time()-300);
    if (!$stuck) { delete_option('wpctl_stuck'); return; }
    if (add_option('wpctl_stuck',time(),'','no')) {
        flag_failure((object)['generation'=>'stalled','phase'=>'stalled','path'=>'/']);
        deliver_alerts();
    }
}

add_action('wpctl_speed_watch',__NAMESPACE__.'\\speed_watch');
add_filter('cron_schedules',function($s){
    $s['wpctl_five_minutes']=['interval'=>300,'display'=>'キャッシュ監視（5分）'];
    return $s;
});

function speed_watch_setup() {
    if (speed_config()['alerts'] && !wp_next_scheduled('wpctl_speed_watch'))
        wp_schedule_event(time()+300,'wpctl_five_minutes','wpctl_speed_watch');
}
register_activation_hook(dirname(__DIR__).'/wp-nginxui-assist.php',__NAMESPACE__.'\\speed_watch_setup');
