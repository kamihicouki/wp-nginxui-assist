<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function inspect_post($id,$event='post') {
    $cfg=config();
    $rules=explicit_plan($id,$event,$cfg);
    $plan=prioritize_edit($id,plan($id,$event,$cfg));
    foreach ($plan as $url=>&$v) $v['reason']=isset($rules[$url])?'指定ルール':($url===path_of(get_permalink($id))?'編集対象':'関連ページ');
    return ['enabled'=>$cfg['enabled'],'ready'=>cache_ready(),'event'=>$event,'automatic'=>$cfg['automatic']??true,
        'warning'=>$plan?'':'更新対象なし。公開状態・除外・ルールを確認してください。','targets'=>$plan];
}
function api_target($r) {
    if (isset($r['post_id'])) ensure(is_scalar($r['post_id']) && ctype_digit((string)$r['post_id']) && (int)$r['post_id']>0);
    $id=absint($r['post_id']??0);
    $path=$r['path']??'';
    if ($id) {
        ensure(!$path && current_user_can('edit_post',$id) && get_post_status($id)==='publish' && !get_post_field('post_password',$id));
        $path=path_of(get_permalink($id));
    } else {
        ensure(is_string($path) && ticket_path($path));
        $match=url_to_postid(home_url($path));
        if ($match) ensure(current_user_can('edit_post',$match) && get_post_status($match)==='publish' && !get_post_field('post_password',$match));
        else ensure(current_user_can('manage_options'));
    }
    ensure(is_string($path) && ticket_path($path) && can_warm($path,array_merge(config(),['warm'=>true])));
    return $path;
}
function assist_routes() {
    $defs=[
        'traffic'=>['PUT','apply'],'crawl'=>['GET,POST','purge'],'status'=>['GET','monitor'],'targets'=>['GET','draft'],'refresh'=>['POST','purge'],
        'jobs'=>['GET','monitor'],'jobs/(?P<job>[a-f0-9-]{36})'=>['GET','monitor'],
        'jobs/(?P<job>[a-f0-9-]{36})/retry'=>['POST','purge'],'verify'=>['POST','purge'],
        'rules'=>['GET,PUT','draft'],'nginx'=>['GET','status'],'nginx/preview'=>['POST','preview']
    ];
    foreach ($defs as $path=>[$methods,$op]) {
        register_rest_route('wp-nginxui-assist/v1','/'.$path,[
            'methods'=>$methods,
            'permission_callback'=>function()use($op){return is_user_logged_in() && permitted('local',$op);},
            'callback'=>function($req)use($path){
                try {
                    $res=assist_request($path,$req);
                    if ($req->get_method()!=='GET') {
                        $log=get_option('wpctl_audit',[]);
                        array_unshift($log,[time(),get_current_user_id(),$path,absint($req['post_id']??0),$req->get_url_params()['job']??null,rest_ensure_response($res)->get_status()]);
                        update_option('wpctl_audit',array_slice($log,0,100),false);
                    }
                    $res=rest_ensure_response($res);
                    $res->header('Cache-Control','private, no-store');
                    return $res;
                } catch (\Throwable $e) {return new \WP_Error('assist_invalid','対象・設定・アクセス権を確認してください。',['status'=>400]);}
            }
        ]);
    }
}
add_action('rest_api_init',__NAMESPACE__.'\\assist_routes');

function assist_request($route,$r) {
    global $wpdb;
    $table=$wpdb->prefix.'wpctl_jobs';
    $cfg=config();
    switch ($route) {
        case 'traffic': ensure(is_array($r->get_json_params())); return crawl_save_views($r->get_json_params());
        case 'crawl':
            ensure(current_user_can('manage_options'));
            if ($r->get_method()==='GET') return crawl_status();
            ensure(is_array($r->get_json_params()));
            return crawl_control(['request_id'=>$r->get_header('Idempotency-Key')]+$r->get_json_params());
        case 'status':
            return ['site'=>site_domain(),'ready'=>cache_ready(),'enabled'=>$cfg['enabled'],'automatic'=>$cfg['automatic']??true,
                'queue'=>$wpdb->get_results("SELECT phase,COUNT(*) AS total,MIN(due) AS due FROM $table GROUP BY phase"),
                'failed'=>(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE attempts>=5"),'next'=>wp_next_scheduled('wpctl_tick'),
                'missing'=>missing($cfg),'tracking'=>(bool)get_option('wpctl_links_schema')];
        case 'targets':
            $id=absint($r['post_id']);ensure($id && current_user_can('edit_post',$id));
            return inspect_post($id);
        case 'rules':
            $rev=binding($cfg);
            if ($r->get_method()==='PUT') {
                if ($r['revision']!==$rev) return new \WP_REST_Response(['error'=>'revision_conflict'],409);
                $cfg=parse_config($r['config']);
                ensure(!missing($cfg) && (!$cfg['enabled'] || cache_ready()));
                ensure(binding(config())===$rev);
                update_option('wpctl_config',$cfg,false);
                ensure(config()===$cfg);
            }
            return ['revision'=>binding($cfg),'config'=>$cfg];
        case 'nginx':
        case 'nginx/preview':
            $s=snapshot(saved_connection());$text=$s['text'];
            $f=managed_fields($text);
            if ($route==='nginx/preview') {
                $m=$r['minutes'];ensure(is_int($m) && $m>=1 && $m<=1440 && isset($f['minutes']));
                return ['current_minutes'=>(int)$f['minutes'],'proposed_minutes'=>$m,'applied'=>false,'revision'=>$s['rev']];
            }
            return ['diagnosis'=>diagnose($text),'minutes'=>$f['minutes']??null,'site'=>site_domain(),'revision'=>$s['rev']];
        case 'jobs':
            return ['pending'=>$wpdb->get_results("SELECT generation,path,phase,due,attempts FROM $table ORDER BY due LIMIT 100"),
                'history'=>get_option('wpctl_history',[]),'audit'=>get_option('wpctl_audit',[])];
        case 'verify':
            $p=api_target($r);
            if (generation_active()) {
                ensure(background_active() && url_to_postid(home_url($p))>0);
                return ['path'=>$p,'cache'=>ticket_request($p,'gzip, deflate, br, zstd')];
            }
            return ['path'=>$p,'cache'=>cache_request($p)];
        case 'refresh':
            $p=api_target($r);$warm=$r['warm']??true;
            ensure(is_bool($warm) && (!$warm || can_warm($p,$cfg)));
            $key=$r->get_header('Idempotency-Key');
            ensure(!$key || preg_match('/^[a-zA-Z0-9._-]{1,100}$/D',$key));
            $hash='wpctl_req_'.hash('sha256',get_current_user_id().'|'.$key);
            $lock='assist_req_'.substr($hash,-40);
            if ($key) ensure($wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,2)',$lock)));
            try {
            if ($key && ($old=get_transient($hash))) {
                ensure($old['path']===$p && $old['warm']===$warm);
                return new \WP_REST_Response($old,202);
            }
            $generation=wp_generate_uuid4();
            ensure(enqueue([$p=>['priority'=>999,'action'=>$warm?'now':'purge']],get_current_user_id(),$generation));
            $out=['path'=>$p,'job'=>$generation,'warm'=>$warm];
            if ($key) set_transient($hash,$out,3600);
            return new \WP_REST_Response($out,202);
            } finally {
                if ($key) $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock));
            }
    }
    $uuid=$r->get_url_params()['job'];
    $job=$wpdb->get_row($wpdb->prepare("SELECT path,phase,attempts,due FROM $table WHERE generation=%s",$uuid));
    if ($r->get_method()==='GET') {
        if ($job) return $job;
        $result=get_option('wpctl_results',[])[$uuid]??null;
        return $result?:new \WP_REST_Response(['state'=>'expired_or_superseded'],404);
    }
    ensure($job && $job->attempts>=5 && api_target(['path'=>$job->path])===$job->path);
    ensure($wpdb->update($table,['attempts'=>0,'due'=>time(),'owner'=>get_current_user_id()],['generation'=>$uuid,'attempts'=>$job->attempts])===1);
    schedule(time());
    return new \WP_REST_Response(['job'=>$uuid],202);
}
