<?php
define('ABSPATH',__DIR__);
function add_action() {}
foreach (['rules','generation','static','direct'] as $f) require dirname(__DIR__).'/includes/'.$f.'.php';
$d=['mode'=>'detail','cache'=>'on','assets'=>'on','zone'=>'demo','minutes'=>10,'exclude'=>'/checkout'];
foreach (['',"    proxy_set_header Host \$host;\n"] as $headers) {
    $base=$headers."    location / {\n        proxy_pass http://127.0.0.1:8443;\n    }\n";
    $config=WPCTL\candidate($base,$d);
    if (WPCTL\candidate($config,['cache'=>'keep']+$d)!==$config) throw new Exception('repeat');
    foreach ([['cache'=>'off'],['assets'=>'off']] as $off) {
        $plain=WPCTL\candidate($config,$off+$d);
        if (preg_match('/__wpctl_asset|wpctl_cookie|auth_request|wpctl_request/',$plain)) throw new Exception('off');
    }
}
echo $config;
