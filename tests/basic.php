<?php
define('ABSPATH',__DIR__);
function add_action() {}
foreach (['rules','generation','direct'] as $f) require dirname(__DIR__).'/includes/'.$f.'.php';
$s="    proxy_set_header Authorization \$http_authorization;\nlocation / {\n    proxy_pass https://127.0.0.1:8443;\n}\n";
$d=['mode'=>'detail','cache'=>'basic','zone'=>'demo','minutes'=>10,'exclude'=>'/checkout'];
$x=WPCTL\candidate($s,$d);
$d['cache']='keep';
if (WPCTL\candidate($x,$d)!==$x || substr_count($x,'# wpctl cookies begin')!==1) throw new Exception('repeat');
$d['cache']='off';
$off=WPCTL\candidate($x,$d);
if (strpos($off,'auth_request')!==false || strpos($off,'wpctl_cookie')!==false || strpos($off,'proxy_cache off;')===false) throw new Exception('off');
echo $x;
