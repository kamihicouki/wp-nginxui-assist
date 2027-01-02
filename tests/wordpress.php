<?php
// 隔離したテスト用 WordPress で wp eval-file を使って実行。
if (!defined('WP_CLI') || home_url() !== 'https://example.test') exit(1);
function check_ctl($ok, $name) {
    if (!$ok) throw new RuntimeException($name);
    echo "PASS $name\n";
}
global $wpdb;
$wpdb->query("TRUNCATE TABLE {$wpdb->prefix}wpctl_jobs");
add_filter('wpctl_direct_purge','__return_true');
wp_set_current_user(1);
$user=wp_get_current_user();
$user->add_cap('wpctl_local_purge');
$user->add_cap('wpctl_local_rules');
check_ctl(WPCTL\permitted('local','purge') && !WPCTL\permitted('other','purge') && !WPCTL\permitted('local','apply'),'permissions');
$c=WPCTL\defaults();
$legacy=$c;
unset($legacy['warm_timeout']);
check_ctl(WPCTL\parse_config($legacy)['warm_timeout']===25,'legacy timeout');
foreach ([5,25,60] as $seconds) {
    $form=WPCTL\from_editor(['rule'=>[],'warm_timeout'=>(string)$seconds]);
    check_ctl(WPCTL\parse_config($form)['warm_timeout']===$seconds,'timeout editor '.$seconds);
}
foreach ([4,61,'25',25.5,null,true,[]] as $invalid) {
    try { WPCTL\parse_config($legacy+['warm_timeout'=>$invalid]); throw new RuntimeException('invalid timeout'); }
    catch (InvalidArgumentException $e) {}
}
$c['warm_timeout']=32;
$c['enabled']=true;
$c['rules'][]=['type'=>'post','event'=>'post','targets'=>['home','/checkout/'],'priority'=>99,'action'=>'later'];
check_ctl(WPCTL\parse_config($c+['secret'=>'discard'])==$c,'roundtrip');
foreach (['https://evil.test/','//evil.test/','/../','/%2e%2e/'] as $bad) check_ctl(!WPCTL\valid_path($bad),'unsafe path');
WPCTL\execute('local','draft',['config'=>json_encode($c)]);
$d=get_transient('wpctl_draft_1');
WPCTL\execute('local','save',['key'=>$d['key']]);
check_ctl(WPCTL\config()==$c,'import');
WPCTL\register_events();
$id=wp_insert_post(['post_title'=>'Test','post_name'=>'one','post_type'=>'post','post_status'=>'publish']);
$p=WPCTL\plan($id,'post',$c);
check_ctl($p['/']['action']==='later' && $p['/checkout/']['action']==='purge','priority and exclusions');
wp_update_post(['ID'=>$id,'post_name'=>'two']);
wp_update_post(['ID'=>$id,'post_title'=>'Changed']);
$rows=$wpdb->get_results("SELECT path, phase FROM {$wpdb->prefix}wpctl_jobs",OBJECT_K);
check_ctl($rows['/one/']->phase==='purge' && $rows['/two/']->phase==='now','old URL');
check_ctl(count($rows)===count($p)+1,'dedupe');
add_filter('pre_http_request',function($prev,$args,$url){
    return ['response'=>['code'=>200,'message'=>'OK'],'headers'=>[],'body'=>'{"status":"purged"}','cookies'=>[]];
},10,3);
WPCTL\tick();
check_ctl($wpdb->get_var("SELECT phase FROM {$wpdb->prefix}wpctl_jobs WHERE path='/two/'")==='warm','purge before warm');
WPCTL\tick();
check_ctl((int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}wpctl_jobs")===1,'deferred warm');
wp_update_post(['ID'=>$id,'post_status'=>'draft']);
check_ctl($wpdb->get_var("SELECT phase FROM {$wpdb->prefix}wpctl_jobs WHERE path='/two/'")==='purge','unpublish');
wp_delete_post($id,true);
delete_option('wpctl_config');
wp_clear_scheduled_hook('wpctl_tick');
ob_start();
WPCTL\screen();
$html=ob_get_clean();
check_ctl(strpos($html,'ルール変更を確認')!==false && strpos($html,'この変更を検証')===false,'capability-filtered screen');
$edited=WPCTL\from_editor(['warm'=>'on','exclude'=>"/form\n/form\n/estimate",'rule'=>[]]);
check_ctl(WPCTL\parse_config($edited)['policy']['exclude']===['/form','/estimate'],'portable exclusions');
check_ctl(!WPCTL\can_warm('/form/step/',$edited) && WPCTL\can_warm('/article/',$edited),'custom form exclusion');
foreach (['/contact/','/inquiry','/application/step','/wp-json/contact-form-7/','/sub/wp-admin/admin-ajax.php'] as $path)
    check_ctl(!WPCTL\can_warm($path,WPCTL\defaults()),'default exclusion '.$path);
check_ctl(strpos($html,'name="exclude"')!==false,'exclusion editor');
check_ctl(WPCTL\permitted('local','permissions') && !WPCTL\permitted('ghost','permissions'),'role management scope');
list($roles,$caps)=WPCTL\role_scope('local');
$grants=[];
foreach ($roles as $slug=>$role) foreach ($caps as $key=>$label)
    if (!empty($role['capabilities']['wpctl_local_'.$key])) $grants[$slug][$key]='1';
$save=['complete'=>WPCTL\role_revision('local',$roles,$caps),'grant'=>$grants];
$save['grant']['editor']['monitor']='1';
$save['grant']['editor']['manage_options']='1';
WPCTL\save_permissions('local',$save);
check_ctl(get_role('editor')->has_cap('wpctl_local_monitor') && !get_role('editor')->has_cap('manage_options') && !get_role('editor')->has_cap('wpctl_other_monitor'),'role isolation');
try { WPCTL\save_permissions('local',$save); throw new RuntimeException('stale save'); }
catch (InvalidArgumentException $e) { check_ctl(true,'stale role form refused'); }
list($roles,$caps)=WPCTL\role_scope('local');
WPCTL\save_permissions('local',['grant'=>$grants,'complete'=>WPCTL\role_revision('local',$roles,$caps)]);
check_ctl(!get_role('editor')->has_cap('wpctl_local_monitor'),'revoke');
check_ctl(count(get_option('wpctl_history'))>=3,'cache history');
$user->add_cap('wpctl_local_monitor');
ob_start(); WPCTL\screen(); $html=ob_get_clean();
check_ctl(strpos($html,'更新履歴')!==false && strpos($html,'削除成功')!==false,'monitor');
$user->remove_cap('wpctl_local_monitor');
ob_start();
WPCTL\operation_result('local','certificates',wp_json_encode(['items'=>[['id'=>5,'name'=>'<script>','days_left'=>12]]]));
$summary=ob_get_clean();
check_ctl(strpos($summary,'残り 12 日')!==false && strpos($summary,'<script>')===false,'safe resource summary');
ob_start();
WPCTL\operation_result('local','log_report',wp_json_encode(['kind'=>'access','page'=>1,'lines'=>8,'counts'=>['POST 500'=>2]]));
$summary=ob_get_clean();
check_ctl(strpos($summary,'POST 500')!==false,'log summary');
check_ctl(WPCTL\purge_url(home_url('/sample/')),'manual purge');
check_ctl(!WPCTL\purge_url('https://other.example/sample/') && !WPCTL\purge_url('/wp-admin/',true),'manual purge scope');
check_ctl($wpdb->get_var("SELECT phase FROM {$wpdb->prefix}wpctl_jobs WHERE path='/sample/'")==='purge','manual job');
$user->remove_cap('wpctl_local_purge');
check_ctl(!WPCTL\purge_url('/sample/'),'manual permission');
$user->add_cap('wpctl_local_purge');
ob_start();
WPCTL\operation_result('local','test',wp_json_encode(['/sample/'=>['priority'=>3,'action'=>'later']]));
$view=ob_get_clean();
check_ctl(strpos($view,'削除後5分')!==false,'readable plan');

$rule=['type'=>'post','event'=>'post','selected'=>['home','self'],'targets'=>'related:prices, tax:genre','priority'=>'60','action'=>'now'];
$edited=WPCTL\from_editor(['rule'=>[$rule]]);
check_ctl($edited['rules'][0]['targets']===['home','self','related:prices','tax:genre'],'guided and advanced targets');

$remove=wp_insert_post(['post_title'=>'Delete check','post_type'=>'post','post_status'=>'publish']);
$removedPath=WPCTL\path_of(get_permalink($remove));
wp_delete_post($remove,true);
check_ctl($wpdb->get_var($wpdb->prepare("SELECT phase FROM {$wpdb->prefix}wpctl_jobs WHERE path=%s",$removedPath))==='purge','deleted posts never warm');
WPCTL\enqueue(['/priority/'=>['priority'=>900,'action'=>'now']],1);
WPCTL\enqueue(['/priority/'=>['priority'=>5,'action'=>'purge']]);
$queued=$wpdb->get_row("SELECT * FROM {$wpdb->prefix}wpctl_jobs WHERE path='/priority/'");
check_ctl((int)$queued->priority===900 && $queued->phase==='purge' && !$queued->owner,'priority retained without permissions or stale warm');

// 4カテゴリ統合 UI の構成と権限フィルタ、旧タブ ID の非残存を確認する。
$_SERVER['REQUEST_METHOD']='GET';
$_POST=[];
ob_start();
WPCTL\screen();
$ui=ob_get_clean();
foreach (['id="wc-local-home"','id="wc-local-security"','id="wc-local-rules"','id="wc-local-system"'] as $panel_id)
    check_ctl(strpos($ui,$panel_id)!==false,'category panel '.$panel_id);
foreach (['id="wc-local-link"','id="wc-local-server"','id="wc-local-access"','id="wc-local-history"'] as $legacy_id)
    check_ctl(strpos($ui,$legacy_id)===false,'legacy panel removed '.$legacy_id);
check_ctl(strpos($ui,'href="#wc-local-system"')!==false && strpos($ui,'class="wpctl-sec-app is-wp-embedded"')!==false && strpos($ui,'<iframe')===false,'security tab renders inline dashboard without iframe');

$hideAdmin=static function($caps){ unset($caps['manage_options']); return $caps; };
add_filter('user_has_cap',$hideAdmin);
ob_start();
WPCTL\screen();
$editor_ui=ob_get_clean();
remove_filter('user_has_cap',$hideAdmin);
check_ctl(strpos($editor_ui,'id="wc-local-security"')===false && strpos($editor_ui,'id="wc-local-rules"')!==false,'non-admin hides security tab');

// 役割別バッジ表記・最終確認時点の補足・接続・システム誘導文言を確認する。
check_ctl(strpos($ui,'キャッシュ接続: 連携済み')!==false && strpos($ui,'セキュリティ: 診断ドライラン')!==false,'role-specific header badges');
check_ctl(strpos($ui,'>接続: ')===false && strpos($ui,'>保護: ')===false,'legacy header badge labels removed');
remove_filter('wpctl_direct_purge','__return_true');
delete_option('wpctl_direct');
ob_start(); WPCTL\workspace_header('local',['purge','connect','status']); $unlinked_header=ob_get_clean();
check_ctl(strpos($unlinked_header,'キャッシュ接続: 未接続')!==false,'disconnected header badge');
update_option('wpctl_direct',WPCTL\seal(['domain'=>WPCTL\site_domain(),'name'=>'example.conf','checked'=>time(),'diagnosis'=>'テスト判定']),false);
ob_start(); WPCTL\workspace_header('local',['purge','connect','status']); $partial_header=ob_get_clean();
check_ctl(strpos($partial_header,'キャッシュ接続: 個別更新未設定')!==false,'partial connection header badge');
ob_start(); WPCTL\connection_panel(); $conn_html=ob_get_clean();
check_ctl(strpos($conn_html,'（最終確認時点の判定）')!==false,'diagnosis timestamp note');
update_option('wpctl_direct',WPCTL\seal(['domain'=>WPCTL\site_domain(),'generation'=>true,'background'=>true,'name'=>'example.conf','checked'=>time(),'diagnosis'=>'テスト判定']),false);
if (WPCTL\apache_rule_issue(ABSPATH.'.htaccess')) {
    ob_start(); WPCTL\background_notice(); $notice_html=ob_get_clean();
    check_ctl(strpos($notice_html,'「接続・システム」で認証設定を照合し')!==false && strpos($notice_html,'Nginx UI の「接続設定」')===false,'background notice wording');
}
delete_option('wpctl_direct');
add_filter('wpctl_direct_purge','__return_true');
