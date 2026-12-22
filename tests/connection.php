<?php
if (!defined('WP_CLI') || home_url()!=='https://example.test') exit(1);
wp_set_current_user(1);
global $wpdb;
$wpdb->query("TRUNCATE TABLE {$wpdb->prefix}wpctl_jobs");
foreach(['wpctl_config','wpctl_direct','wpctl_backup','wpctl_pending_backup'] as $key)delete_option($key);
function assert_link($ok,$label){if(!$ok)throw new RuntimeException($label);echo "PASS $label\n";}
function blocked_link($fn,$label){try{$fn();}catch(InvalidArgumentException $e){echo "PASS $label\n";return;}throw new RuntimeException($label);}
foreach(['view','config','engineer','restore'] as $cap)wp_get_current_user()->add_cap('wpctl_local_'.$cap);
$link=['ui'=>'https://example.org','token'=>bin2hex(random_bytes(32))];
$original="server {\n    server_name example.test;\n    location / {\n        proxy_pass http://backend;\n    }\n}\n";
$body=$original;$failed=false;$count=0;
add_filter('pre_http_request',function($prev,$args,$url)use(&$body,&$count,&$failed,$link,$original){
    if($url==='https://example.test/')return ['response'=>['code'=>$failed && $body!==$original?502:200],'body'=>'','headers'=>[]];
    if(strpos($url,'https://example.org/api/')!==0)return new WP_Error('isolated');
    if($args['headers']['Authorization']!=='Bearer '.$link['token'] || $args['redirection']!==0)throw new RuntimeException('auth');
    $row=['name'=>'demo','filepath'=>'/etc/nginx/sites-available/demo','status'=>'enabled','description'=>'keep'];
    switch($url){
        case 'https://example.org/api/sites':$out=['data'=>[$row]];break;
        case 'https://example.org/api/config?path=sites-available%2Fdemo':$out=$row+['content'=>$body];break;
        case 'https://example.org/api/sites/demo':
            $out=$row;
            if($args['method']==='POST'){
                $data=json_decode($args['body'],true);
                if($data['description']!=='keep'||$data['post_action']!=='reload_nginx')throw new RuntimeException('metadata');
                $count++;$body=$data['content'];
            }break;
        default:throw new RuntimeException('route');
    }
    return ['response'=>['code'=>200],'body'=>json_encode($out),'headers'=>[]];
},10,3);
WPCTL\connect_site($link);
assert_link(strpos(get_option('wpctl_direct'),$link['token'])===false,'encrypted');
$body=str_replace('example.test','example.test other.test',$body);
blocked_link(function()use($link){WPCTL\connect_site($link);},'shared host');
$body=$original;
$fetch=function(){
    WPCTL\direct_action('status',[]);
    $s=WPCTL\snapshot(WPCTL\saved_connection());
    WPCTL\direct_action('preview',['revision'=>$s['rev'],'mode'=>'simple','cache'=>'keep']);
    return WPCTL\unseal(get_transient('wpctl_diff_1'));
};
$p=$fetch();
ob_start();WPCTL\screen();$html=ob_get_clean();
assert_link(strpos($html,$link['token'])===false && strpos($html,'検証して反映')!==false,'preview without token');
$body.="# external\n";
blocked_link(function()use($p){WPCTL\direct_action('apply',$p);},'stale preview');
assert_link(!$count,'zero writes');
$body=$original;
blocked_link(function()use($body){WPCTL\candidate($body,['mode'=>'raw','raw'=>$body."include other;\n"]);},'reject include');
WPCTL\direct_action('apply',$fetch());
assert_link($body!==$original && $count===1,'apply');
$failed=true;
WPCTL\direct_action('restore',['confirm'=>1]);
assert_link($body===$original && $count===2,'manual restore during outage');
$good=get_option('wpctl_backup');
$failed=true;
WPCTL\direct_action('apply',$fetch());
assert_link($body===$original && $count===4,'automatic recovery on 502');
assert_link($good===get_option('wpctl_backup') && !get_option('wpctl_pending_backup'),'preserve last backup');
blocked_link(function()use($body){WPCTL\candidate("proxy_no_cache 1;\n".$body,['mode'=>'simple','cache'=>'keep']);},'inherited policy');
$body=WPCTL\candidate($original,['mode'=>'detail','cache'=>'on','pages'=>'on','zone'=>'demo','minutes'=>10,'exclude'=>'/trial-private']);
$settings=WPCTL\config();
$settings['warm_timeout']=33;
update_option('wpctl_config',$settings,false);
$answers=['HIT','HIT','MISS','HIT','MISS','HIT'];
$publicMock=function($previous,$args,$url) use (&$answers) {
    if ($url!=='https://example.test/trial/') return $previous;
    assert_link((int)$args['timeout']===33,'public timeout');
    return ['response'=>['code'=>200],'headers'=>['X-WPCTL-Cache'=>array_shift($answers)],'body'=>''];
};
add_filter('pre_http_request',$publicMock,100,3);
WPCTL\verify_public_pages(WPCTL\saved_connection(),'/trial/');
assert_link(WPCTL\cache_ready() && !WPCTL\generation_active(),'public purge independent of Basic');
WPCTL\invalidate('/trial/');
WPCTL\warm('/trial/');
assert_link(!$answers,'public warm checks HIT');
remove_filter('pre_http_request',$publicMock,100);
$body=$original;
WPCTL\connect_site(['disconnect'=>1,'confirm'=>1]);
foreach(['view','config','engineer','restore'] as $cap)wp_get_current_user()->remove_cap('wpctl_local_'.$cap);

// 閉じた管理画面に依存しない CLI での処理を再現する。
$user=wp_get_current_user();
$user->add_cap('wpctl_local_purge');
update_option('wpctl_direct',WPCTL\seal(['generation'=>true,'background'=>true,'domain'=>'example.test']),false);
$seen=[];$reject=false;
add_filter('pre_http_request',function($prev,$args,$url)use(&$seen,&$reject){
    if ($url!=='https://example.test/warm/') return $prev;
    assert_link((int)$args['timeout']===33,'background timeout');
    $ticket=$args['headers']['X-WPCTL-Warm'];
    $file=WPCTL\ticket_dir().'/'.sha1($ticket.'GET /warm/ HTTP/1.1').'-'.wp_date('YmdHi');
    assert_link(is_file($file) && empty($args['cookies']) && !isset($args['headers']['Authorization']) && $args['redirection']===0,'scoped anonymous request');
    $seen[]=$file;
    return ['response'=>['code'=>$reject?401:200],'body'=>'','headers'=>['X-WPCTL-Cache'=>count($seen)%2?'MISS':'HIT']];
},99,3);
WPCTL\enqueue(['/warm/'=>['priority'=>50,'action'=>'now']],1);
WPCTL\tick();
WPCTL\tick();
assert_link(count(array_unique($seen))===4 && !$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}wpctl_jobs"),'worker confirms both encodings');
$reject=true;
blocked_link(function(){WPCTL\background_warm('/warm/');},'reject HTTP 401');
blocked_link(function(){WPCTL\background_warm('/wp-admin/');},'excluded admin');
assert_link(!array_filter($seen,'is_file'),'tickets removed on success and failure');
delete_option('wpctl_direct');
$user->remove_cap('wpctl_local_purge');

$headers=['X-WPCTL-Cache'=>'MISS','X-Cache'=>'HIT'];
$mock=function($previous,$args,$url) use (&$headers) {
    return ['response'=>['code'=>200],'headers'=>$headers,'body'=>''];
};
add_filter('pre_http_request',$mock,99,3);
assert_link(WPCTL\cache_request('/trial/')==='MISS','prefer plugin cache status');
unset($headers['X-WPCTL-Cache']);
assert_link(WPCTL\cache_request('/trial/')==='HIT','legacy cache status');
remove_filter('pre_http_request',$mock,99);

$alias='server {
    server_name example.test www.example.test;
    location / {
        if ($host = "www.example.test" ) {
            return 301 https://example.test$request_uri;
        }
        proxy_pass https://backend/;
        proxy_cache demo;
    }
}';
assert_link(WPCTL\canonical_hosts($alias,'example.test'),'canonical redirect');
assert_link(!WPCTL\canonical_hosts(str_replace('https://example.test','https://other.test',$alias),'example.test'),'reject cross-site redirect');
assert_link(!WPCTL\canonical_hosts(str_replace('www.example.test','shop.example.test',$alias),'example.test'),'reject another host');
$redirected=WPCTL\candidate($alias,['mode'=>'detail','cache'=>'keep','pages'=>'on','minutes'=>10,'exclude'=>'/private']);
assert_link(strpos($redirected,'return 301')<strpos($redirected,'# wpctl begin'),'preserve redirect first');
