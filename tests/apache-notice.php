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
