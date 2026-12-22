<?php
define('ABSPATH',__DIR__.'/');
function add_action() {}
require dirname(__DIR__).'/includes/rules.php';
require dirname(__DIR__).'/includes/background.php';
$tmp=tmpfile();
$path=stream_get_meta_data($tmp)['uri'];
$base="AuthType Basic\nAuthUserFile /private/test\n";
$rule=WPCTL\apache_rule();
foreach ([
    [$base.$rule,true],
    [str_replace("\n","\r\n",$base.$rule),true],
    [$base."Require valid-user",false],
    [str_replace('tickets','other',$base.$rule),false],
    [$base.$rule."\nRequire all granted",false],
    [$rule,false],
] as [$value,$ok]) {
    file_put_contents($path,$value);
    if ((WPCTL\apache_rule_issue($path)==='')!==$ok) throw new RuntimeException('unexpected status');
}
fclose($tmp);
if (!WPCTL\apache_rule_issue($path)) throw new RuntimeException('missing file');
echo "PASS 7 checks\n";
foreach (['Require valid-user',WPCTL\apache_body(),str_replace(WPCTL\ticket_dir(),'/old/cache/tickets',$rule)] as $old) {
    $tmp=tmpfile();
    $file=stream_get_meta_data($tmp)['uri'];
    $text=$base.$old."\n# BEGIN WordPress\n# END WordPress\n";
    fwrite($tmp,$text);
    fflush($tmp);
    if (!WPCTL\sync_apache_rule($file,false) || file_get_contents($file)!==$text) throw new Exception('preview');
    if (!WPCTL\sync_apache_rule($file,true) || WPCTL\sync_apache_rule($file,true)) throw new Exception('repeat');
    if (file_get_contents($file)!==str_replace($old,$rule,$text)) throw new Exception('scope');
    fclose($tmp);
    if (file_exists($file)) unlink($file);
}
foreach ([$rule."\n".$rule,str_replace('Require valid-user','Require all granted',$rule),'Require valid-user'."\nRequire ip 127.0.0.1"] as $invalid) {
    try {WPCTL\apache_candidate($base.$invalid);throw new Exception('conflict');}
    catch (InvalidArgumentException $e) {}
}
echo "PASS managed block\n";

require dirname(__DIR__).'/includes/repair.php';
$baseline=$base.$rule."\n# WordPress\n";
$policy=['original'=>$baseline,'hash'=>WPCTL\repair_policy($baseline),'mode'=>0600];
foreach ([$base."Require valid-user\n# WordPress\n",$base."# WordPress\n",$baseline] as $after) {
    if (WPCTL\repair_candidate($after,$policy)!==$baseline) throw new Exception('recovery');
}
if (WPCTL\repair_candidate($base."Require valid-user\n# edited\n",$policy)!==$base.$rule."\n# edited\n") throw new Exception('unmanaged');
foreach ([str_replace('/private/test','/other',$baseline),$base."Require all granted\n",$base."Require valid-user\nRequire ip 127.0.0.1"] as $after) {
    try {WPCTL\repair_candidate($after,$policy);throw new Exception('unsafe recovery');}
    catch (InvalidArgumentException $e) {}
}
$file=sys_get_temp_dir().'/wpctl-'.bin2hex(random_bytes(12));
WPCTL\repair_missing($file,$policy);
if (file_get_contents($file)!==$baseline || (fileperms($file)&0777)!==0600) throw new Exception('missing');
try {WPCTL\repair_missing($file,$policy);throw new Exception('overwrite');}
catch (InvalidArgumentException $e) {}
unlink($file);
echo "PASS recovery\n";
if (!WPCTL\ticket_path('/%e8%b2%b7%e5%8f%96/')) throw new Exception('Japanese slug');
foreach (['/%2F','/%25','/%0a','/%ff','/%zz','/x//y','/x.php'] as $invalid)
    if (WPCTL\ticket_path($invalid)) throw new Exception('unsafe ticket');
