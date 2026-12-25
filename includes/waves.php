<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 301 は同一オリジンの公開ページへ一度だけ移動する。元のチケットは転送しない。
function speed_target($location,$from) {
    $origin='https://'.site_domain();
    if (strpos($location,$origin.'/')===0) $location=substr($location,strlen($origin));
    if ($location===$from || !crawl_safe($location)) return false;
    $id=url_to_postid(home_url($location));
    if ($id && (get_post_status($id)!=='publish' || get_post_field('post_password',$id)!=='' ||
        !is_post_type_viewable(get_post_type($id)))) return false;
    return $location;
}

function speed_request($path,$encoding,$token='') {
    $headers=['Accept-Encoding'=>$encoding];
    if ($token) $headers['X-WPCTL-Rebuild']=$token;
    return [home_url($path),$headers];
}

function speed_response($r) {
    if (is_wp_error($r)) return ['error'=>'通信エラー'];
    return ['code'=>wp_remote_retrieve_response_code($r),'cache'=>wp_remote_retrieve_header($r,'X-WPCTL-Cache'),
        'build'=>wp_remote_retrieve_header($r,'X-WPCTL-Build'),'location'=>wp_remote_retrieve_header($r,'Location')];
}

// URLごとに送信順を保ち、異なるURLの通信だけを同時に実行する。
function speed_multi_available() {
    if (!function_exists('curl_multi_init') || defined('WP_PROXY_HOST')) return false;
    // サイト固有のHTTPポリシーを維持するため、通信を変更するフックがある場合はWPに委ねる。
    foreach (['http_request_args','http_api_curl','https_ssl_verify','https_local_ssl_verify','http_request_timeout'] as $hook)
        if (has_filter($hook)) return false;
    return true;
}

function speed_http($requests) {
    $out=[];
    if (count($requests)===1 || !speed_multi_available()) {
        foreach ($requests as $k=>[$url,$headers]) {
            $out[$k]=speed_response(wp_safe_remote_get($url,['headers'=>$headers,'cookies'=>[],
                'redirection'=>0,'timeout'=>warm_timeout(config()),'decompress'=>false,'limit_response_size'=>8388608]));
        }
        return $out;
    }
    $multi=curl_multi_init();
    $handles=[];
    try {
        foreach ($requests as $k=>[$url,$headers]) {
            $out[$k]=['error'=>'通信エラー'];
            if (strpos($url,'https://'.site_domain().'/')!==0 || !wp_http_validate_url($url)
                || (new \WP_Http())->block_request($url)) continue;
            $pre=apply_filters('pre_http_request',false,['method'=>'GET','headers'=>$headers,'redirection'=>0,
                'cookies'=>[],'timeout'=>warm_timeout(config()),'sslverify'=>true,'reject_unsafe_urls'=>true],$url);
            if ($pre!==false) { $out[$k]=speed_response($pre); continue; }
            $h=curl_init($url);
            $lines=[];
            foreach ($headers as $key=>$value) $lines[]=$key.': '.$value;
            $meta[$k]=['cache'=>'','build'=>'','location'=>''];
            curl_setopt_array($h,[CURLOPT_HTTPHEADER=>$lines,CURLOPT_FOLLOWLOCATION=>false,
                CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,
                CURLOPT_TIMEOUT=>warm_timeout(config()),CURLOPT_WRITEFUNCTION=>function($ch,$chunk){return strlen($chunk);},
                CURLOPT_HEADERFUNCTION=>function($ch,$line) use (&$meta,$k) {
                    $names=['x-wpctl-cache'=>'cache','x-wpctl-build'=>'build','location'=>'location'];
                    $parts=explode(':',$line,2);
                    $name=$names[strtolower($parts[0])]??null;
                    if ($name && isset($parts[1])) $meta[$k][$name]=trim($parts[1]);
                    return strlen($line);
                }]);
            if (curl_multi_add_handle($multi,$h)===CURLM_OK) $handles[$k]=$h;
        }
        do {
            $rc=curl_multi_exec($multi,$running);
            if ($running && curl_multi_select($multi,0.25)===-1) usleep(10000);
        } while ($running && $rc===CURLM_OK);
        while ($info=curl_multi_info_read($multi)) {
            $h=$info['handle'];
            $k=array_search($h,$handles,true);
            if ($k!==false && !$info['result']) $out[$k]=$meta[$k]+['code'=>curl_getinfo($h,CURLINFO_HTTP_CODE)];
            elseif ($k!==false && $info['result']===CURLE_OPERATION_TIMEDOUT) $out[$k]=['error'=>'タイムアウト'];
        }
    } finally {
        foreach ($handles as $h) curl_multi_remove_handle($multi,$h);
        curl_multi_close($multi);
    }
    return $out;
}

function speed_flow($path,$mode,$redirect=true) {
    if (!crawl_safe($path)) return ['result'=>'excluded'];
    $generated=$mode==='force';
    foreach (['gzip, deflate, br, zstd','identity'] as $encoding) {
        $token=$mode==='force'?bin2hex(random_bytes(32)):'';
        $file=null;
        if ($token) {
            $dir=ticket_dir();
            if (!is_dir($dir)) ensure(wp_mkdir_p($dir));
            $file=$dir.'/refresh-'.hash('sha256',$token."\n".$path);
            ensure(file_put_contents($file,'1',LOCK_EX)===1);
        }
        try {
            $r=yield speed_request($path,$encoding,$token);
        } finally {
            if ($file && is_file($file)) unlink($file);
        }
        if (($r['code']??0)===301 && $redirect) {
            $to=speed_target($r['location'],$path);
            if (!$to) return ['error'=>'301 転送先を確認してください'];
            return ['redirect'=>$to];
        }
        $first=$r['cache']??'';
        for ($step=0;$step<=1;$step++) {
            if (isset($r['error'])) return $r;
            if ($r['code']!==200) return ['error'=>'HTTP '.(int)$r['code']];
            if ($token) {
                if ($r['build']!==hash('sha256',$token) || $r['cache']!==($step?'HIT':'BYPASS'))
                    return ['error'=>'生成識別子またはHITの不一致'];
                if ($step) break;
            } else {
                if ($r['cache']==='HIT') break;
                if (in_array($r['cache'],['STALE','UPDATING'],true)) return ['result'=>'refresh'];
                if ($r['cache']==='BYPASS' || ($step && $first==='MISS' && $r['cache']==='MISS')) return ['result'=>'excluded'];
                if ($step || !in_array($r['cache'],['EXPIRED','MISS'],true)) return ['error'=>'HITの不一致'];
                $generated=true;
            }
            $r=yield speed_request($path,$encoding);
        }
    }
    return ['result'=>$generated?'generated':'hit'];
}

function speed_execute($rows,$mode,$redirect) {
    $flows=$results=[];
    foreach ($rows as $i=>$row) {
        $flows[$i]=speed_flow($row->path,$mode,$redirect);
    }
    while ($flows) {
        $requests=[];
        foreach ($flows as $i=>$flow) {
            try {
                if ($flow->valid()) { $requests[$i]=$flow->current(); continue; }
                $results[$i]=$flow->getReturn();
            } catch (\Throwable $e) { $results[$i]=['error'=>'生成準備エラー']; }
            unset($flows[$i]);
        }
        if (!$requests) break;
        try { $answers=speed_http($requests); }
        catch (\Throwable $e) { $answers=[]; }
        foreach ($requests as $i=>$request) {
            try { $flows[$i]->send($answers[$i]??['error'=>'通信エラー']); }
            catch (\Throwable $e) { $results[$i]=['error'=>'生成エラー']; unset($flows[$i]); }
        }
    }
    return $results;
}

function speed_wave($rows,$mode) {
    $start=microtime(true);
    speed_count('starts',count($rows));
    $results=speed_execute($rows,$mode,true);
    // 元の組の処理を終えてから移転先をまとめる。複数の旧URLでチケットが競合しない。
    $verified=$targets=[];
    foreach ($results as $i=>$answer) {
        if ($mode==='force' && ($answer['result']??'')==='generated') $verified[$rows[$i]->path]=$answer;
        if (isset($answer['redirect'])) {
            $target=$answer['redirect'];
            $targets[$target]=(object)['path'=>$target];
        }
    }
    $targets=array_diff_key($targets,$verified);
    if ($targets) $verified+=speed_execute($targets,'force',false);
    foreach ($results as $i=>$answer) {
        if (isset($answer['redirect'])) $results[$i]=$verified[$answer['redirect']]+$answer;
    }
    $ok=count(array_filter($results,function($r){return in_array($r['result']??'',['generated','hit'],true);}));
    speed_sample(count(array_column($results,'error'))>0,microtime(true)-$start,$ok);
    return $results;
}
