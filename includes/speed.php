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
    if (background_active() || generation_active() || !refresh_active() || !function_exists('curl_multi_init')) $p['width']=1;
    return $p;
}

function speed_order($column) {
    global $wpdb;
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
