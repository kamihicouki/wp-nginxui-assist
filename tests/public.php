<?php
define('ABSPATH',__DIR__);
function add_action() {}
function site_url() {return 'https://example.test'.($GLOBALS['prefix']??'');}
foreach (['rules','generation','static','direct'] as $f) require dirname(__DIR__).'/includes/'.$f.'.php';
$d=['mode'=>'detail','cache'=>'on','assets'=>'on','pages'=>'on','zone'=>'demo','minutes'=>10,'exclude'=>"/checkout\n/wp-content/themes/club"];
foreach (['',"    proxy_set_header Host \$host;\n"] as $headers) {
    $base=$headers."    location / {\n        proxy_pass http://127.0.0.1:8443;\n    }\n";
    if (isset($argv[1])) {
        $fast=['refresh'=>'on','browser'=>'fingerprint']+$d;
        if ($argv[1]==='swr') {
            $fast['freshness']='swr';
            $base=$headers."    proxy_cache_background_update on;\n    proxy_cache_use_stale updating;\n".substr($base,strlen($headers));
            $after="    proxy_cache_background_update on;\n    proxy_cache_use_stale updating;\n";
            $loc="    location / {\n        proxy_pass http://127.0.0.1:8443;\n    }\n";
            $server="server {\n".$loc.$after."}\n";
            $test=WPCTL\candidate($server,$fast);
            if (WPCTL\restored_asset_config($test)===$test) throw new Exception('restore reused stale key');
            foreach (["server {\n    location /other {\n".$after."    }\n".$loc."}\n",
                      "server {\n".$loc."}\nserver {\n".$after."}\n",
                      str_replace('proxy_pass','proxy_cache_background_update off; proxy_pass',$server)] as $bad) {
                try { WPCTL\candidate($bad,$fast); throw new Exception('wrong scope'); }
                catch (InvalidArgumentException $expected) {}
            }
            $strict=WPCTL\candidate($base,['freshness'=>'strict']+$fast);
            $base=WPCTL\candidate($strict,['cache'=>'keep']+$fast);
            if (WPCTL\candidate($base,['cache'=>'keep','freshness'=>'strict']+$fast)!==$strict) throw new Exception('switch');
        }
        $new=WPCTL\candidate($base,$fast);
        if (WPCTL\candidate($new,['cache'=>'keep']+$fast)!==$new) throw new Exception('refresh repeat');
        if ($headers) {echo $new;exit;}
        continue;
    }
    $config=WPCTL\candidate($base,$d);
    if (WPCTL\candidate($config,['cache'=>'keep']+$d)!==$config) throw new Exception('repeat');
    foreach ([['cache'=>'off'],['assets'=>'off','pages'=>'off']] as $off) {
        $plain=WPCTL\candidate($config,$off+$d);
        if (preg_match('/__wpctl_asset|wpctl_cookie|auth_request|wpctl_request/',$plain)) throw new Exception('off');
    }
}
echo $config;

$rich=['minutes'=>37,'cookie'=>'club','exclude'=>"/special\n/members",'gzip'=>'on','from'=>'/old','to'=>'/new']+$d;
$updated=WPCTL\candidate($base,$rich);
$fields=WPCTL\managed_fields($updated);
if ($fields!==['minutes'=>37,'zone'=>'demo','cookie'=>'club','gzip'=>'on','from'=>'/old','to'=>'/new','exclude'=>['/special','/members']]) throw new Exception('form values');
function get_option($name,$fallback) {return $fallback;}
if (WPCTL\candidate($updated,['mode'=>'simple','cache'=>'keep'])!==$updated) throw new Exception('simple loses settings');
$edit=['exclude'=>'/special']+$rich;
if (WPCTL\candidate($updated,$edit)!==$updated) throw new Exception('unexpected removal');
$replaced=WPCTL\candidate($updated,['replace_excludes'=>'1']+$edit);
if (WPCTL\managed_fields($replaced)['exclude']!==['/special']) throw new Exception('explicit removal');

$pagesOnly=WPCTL\candidate($updated,['assets'=>'off']+$rich);
if (strpos($pagesOnly,'wpctl_cookie')!==false || strpos($pagesOnly,'# wpctl public pages')===false) throw new Exception('pages-only cookie');
if (WPCTL\candidate($pagesOnly,['assets'=>'off']+$rich)!==$pagesOnly) throw new Exception('pages-only repeat');

$prefix='/cms';
$nested=WPCTL\candidate($base,$d);
foreach (['/cms/wp-content/plugins/wp-nginxui-assist/includes/public-revision.php','(GET|HEAD)::/cms'] as $expected)
    if (strpos($nested,$expected)===false) throw new Exception('nested install');
