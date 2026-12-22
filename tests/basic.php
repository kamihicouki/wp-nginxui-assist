<?php
define('ABSPATH',__DIR__);
function add_action() {}
foreach (['rules','generation','static','direct'] as $f) require dirname(__DIR__).'/includes/'.$f.'.php';
$s="    proxy_set_header Authorization \$http_authorization;\nlocation / {\n    proxy_pass https://127.0.0.1:8443;\n}\n";
$d=['mode'=>'detail','cache'=>'basic','assets'=>'on','zone'=>'demo','minutes'=>10,'exclude'=>"/checkout\n/wp-content/themes/club" ];
$x=WPCTL\candidate($s,$d);
$d['cache']='keep';
if (WPCTL\candidate($x,$d)!==$x || substr_count($x,'# wpctl cookies begin')!==1) throw new Exception('repeat');
$d['cache']='off';
$off=WPCTL\candidate($x,$d);
if (strpos($off,'auth_request')!==false || strpos($off,'wpctl_cookie')!==false || strpos($off,'proxy_cache off;')===false) throw new Exception('off');
echo $x;
$folder=realpath(sys_get_temp_dir()).'/wpctl-'.bin2hex(random_bytes(12));
$base=$folder.'/wp-content/themes/demo';
mkdir($base,0700,true);
$file=$base.'/style.css';
$path='/wp-content/themes/demo/style.css?ver=1';
file_put_contents($file,'a');
$old=WPCTL\asset_revision($folder,$path);
file_put_contents($file,'b');
if (!$old || WPCTL\asset_revision($folder,$path)===$old) throw new Exception('stale asset');
symlink($file,$base.'/link.css');
foreach (['/wp-content/themes/demo/link.css','/wp-content/themes/demo/style.css?secret=x','/wp-content/themes/demo/../demo/style.css','/wp-content/uploads/private/x.png'] as $name) {
    if (WPCTL\asset_revision($folder,$name)!==false) throw new Exception('scope');
}
unlink($base.'/link.css');
unlink($file);
rmdir($base);
rmdir(dirname($base));
rmdir(dirname($base,2));
rmdir($folder);
