<?php
function add_action() {}
define('ABSPATH',__DIR__);
require dirname(__DIR__).'/includes/rules.php';
require dirname(__DIR__).'/includes/static.php';
require dirname(__DIR__).'/includes/direct.php';
$mode=$argv[1];
$base="location / {\n    ".$mode."_pass backend;\n}\n";
$data=['mode'=>'detail','cache'=>'keep','minutes'=>1,'exclude'=>"/special\n/inquiry\n/application"];
$s=WPCTL\candidate($base,$data);
if(WPCTL\candidate($s,$data)!==$s)throw new Exception('not idempotent');
$redirect="location / {\n    return 301 https://example.test;\n}\n";
if(WPCTL\candidate($redirect.$base,$data)!==$redirect.$s)throw new Exception('redirect');
$cached=str_replace($mode.'_pass',$mode."_cache zone;\n    ".$mode.'_pass',$base);
$data['cache']='off';
if(substr_count(WPCTL\candidate($cached,$data),$mode.'_cache off;')!==1)throw new Exception('cache off');
echo explode('# wpctl end',explode('# wpctl begin',$s)[1])[0];
