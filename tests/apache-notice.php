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
