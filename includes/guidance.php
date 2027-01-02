<?php
namespace WPCTL;
defined('ABSPATH') || exit;
function help_tip($title,$body) {
    static $n=0;
    $id='wc-help-'.(++$n);
    echo '<span class="wc-help"><button type="button" aria-label="'.esc_attr($title).'の説明" aria-expanded="false" aria-controls="'.$id.'">?</button><span id="'.$id.'" role="tooltip">'.esc_html($body).'</span></span>';
}
function event_label($event) {
    return $event==='post'?'通常保存':apply_filters('wpctl_event_label',$event,$event);
}
function target_label($target) {
    $labels=['self'=>'更新した記事','home'=>'トップページ','parent'=>'親ページ'];
    if (strpos($target,'tax:')===0) {
        $tax=get_taxonomy(substr($target,4));
        return ($tax?$tax->label:substr($target,4)).'の一覧';
    }
    if (strpos($target,'related:')===0) return apply_filters('wpctl_related_label','関連ページ（'.substr($target,8).'）',substr($target,8));
    return $labels[$target] ?? $target;
}
function actions() {
    return ['now'=>'削除してすぐ再生成','later'=>'削除して5分後から再生成','purge'=>'削除のみ'];
}
function rule_title($r) {
    $type=get_post_type_object($r['type']);
    $event=event_label($r['event']);
    return ($type?$type->label:$r['type']).' ｜ '.$event.' → '.implode('、',array_map(__NAMESPACE__.'\\target_label',$r['targets']));
}
function rule_review($old,$new) {
    echo '<div class="wc-guide"><h3>保存する前に</h3>';
    echo '<p>ルール '.count($old['rules']).' 件 → '.count($new['rules']).' 件。';
    echo $new['enabled']?'次の更新から自動削除します。':'自動削除は停止します。';
    echo $new['warm']?'再生成は各ルールに従います。':'全ルールが削除のみになります。';
    echo ' 事前生成の待ち時間 '.warm_timeout($old).' 秒 → '.warm_timeout($new).' 秒。';
    echo ' 保存だけではキャッシュを削除しません。</p>';
    foreach ($new['rules'] as $r) echo '<p>'.esc_html(rule_title($r).' ／ '.($new['warm']?actions()[$r['action']]:'削除のみ').' ／ 優先度 '.$r['priority']).'</p>';
    echo '<details><summary>設定の変更前と変更後を比較</summary><pre>'.esc_html(pretty($old)."\n→\n".pretty($new)).'</pre></details></div>';
}
function rule_test_panel($site) {
    echo '<details class="wc-fold"><summary>更新対象の試算（投稿 ID で確認）</summary><div class="wc-fold-body">';
    echo '<p>投稿 ID を指定すると、対象ページと処理内容を確認できます。試算ではキャッシュを変更しません。</p>';
    form($site,'test');
    echo '<label>投稿 ID <input type="number" name="post_id" min="1" required></label> <label>操作 <select name="event">';
    foreach(events() as $event) echo '<option value="'.esc_attr($event).'">'.esc_html(event_label($event)).'</option>';
    echo '</select></label> ';
    button('対象を試算');
    echo '</div></details>';
}
function editor($site) {
    $c=config();
    form($site,'draft');
    echo '<div class="wc-card"><input type="hidden" name="mode_present" value="1"><input type="hidden" name="editor" value="1">';
    echo '<div class="wc-toggle-grid">';
    foreach (['enabled'=>['保存時に自動更新','投稿を保存したときに古いキャッシュを削除します。停止すると手動更新のみになります。'],
              'automatic'=>['おまかせで関連ページも更新','管理画面や REST API の保存後に順次反映します。オフにすると下の指定ルールだけを使います。'],
              'warm'=>['削除後にページを事前生成','最初の訪問者が待たずに済むよう、サーバーにページを取得させます。負荷を抑える場合は停止します。']] as $key=>$v) {
        $checked = $key === 'automatic' ? ($c['automatic'] ?? true) : $c[$key];
        echo '<label><input type="checkbox" name="'.$key.'" '.checked(true,$checked,false).'> '.$v[0].'</label>';
        help_tip($v[0],$v[1]);
    }
    echo '</div>';
    echo '<p><label>事前生成のタイムアウト <input type="number" class="small-text" name="warm_timeout" min="5" max="60" required value="'.warm_timeout($c).'"> 秒</label>（5〜60秒、標準25秒）';
    help_tip('事前生成の待ち時間','ページの取得1回ごとの上限です。時間切れで再試行が続く場合は長くしてください。キャッシュの保存期間は変わりません。');
    echo '</p></div>';
    echo '<h4>カスタムルール（おまかせより優先）</h4>';
    foreach (['post'=>'投稿','page'=>'固定ページ'] as $type=>$label) {
        if (!in_array($type,array_column($c['rules'],'type'),true))
            echo '<p><label><input type="checkbox" name="template_'.$type.'"> '.$label.'の保存時にそのページを優先して再生成</label></p>';
    }
    echo '<p>同じページが重なったときは優先度の高い方、同じ優先度なら上のルールを使います。</p>';
    $count=count($c['rules']);
    if ($count<100) $c['rules'][]=['type'=>'','event'=>'post','targets'=>['self'],'priority'=>50,'action'=>'now'];
    $types=get_post_types(['public'=>true],'objects');
    foreach ($c['rules'] as $i=>$r) {
        $name='rule['.$i.']';
        echo '<details class="wc-rule"><summary>'.($i===$count?'＋ ルールを追加':esc_html(rule_title($r))).'<span>'.($i===$count?'':esc_html($c['warm']?actions()[$r['action']]:'削除のみ')).'</span></summary>';
        echo '<label>どの記事を <select name="'.$name.'[type]"><option value="">選択してください</option>';
        $choices=$types;
        if ($r['type'] && !isset($choices[$r['type']])) $choices[$r['type']]=(object)['label'=>$r['type']];
        foreach ($choices as $slug=>$object) echo '<option value="'.esc_attr($slug).'" '.selected($slug,$r['type'],false).'>'.esc_html($object->label).'</option>';
        echo '</select></label> <label>いつ <select name="'.$name.'[event]">';
        foreach(array_unique(array_merge(events(),[$r['event']])) as $event)
            echo '<option value="'.esc_attr($event).'" '.selected($event,$r['event'],false).'>'.esc_html(event_label($event)).'</option>';
        echo '</select></label><fieldset><legend>更新するページ</legend>';
        $basic=array_unique(array_merge(['self','home','parent','tax:category'],array_filter($r['targets'],static function($t){
            return strpos($t,'related:')===0 || strpos($t,'tax:')===0;
        })));
        foreach($basic as $t) echo '<label><input type="checkbox" name="'.$name.'[selected][]" value="'.esc_attr($t).'" '.checked(in_array($t,$r['targets'],true),true,false).'>'.esc_html(target_label($t)).'</label> ';
        echo '</fieldset><details><summary>高度な設定・追加のパス</summary><label>そのほかの対象 <input name="'.$name.'[targets]" value="'.esc_attr(implode(',',array_diff($r['targets'],$basic))).'" placeholder="/news/"></label>';
        help_tip('そのほかの対象','固定パス、tax:分類名、related:フック名をカンマ区切りで追加できます。');
        echo '</details><p><label>更新方法 <select name="'.$name.'[action]">';
        foreach(actions() as $v=>$label) echo '<option value="'.$v.'" '.selected($v,$r['action'],false).'>'.$label.'</option>';
        echo '</select></label>';
        help_tip('更新方法','すぐ再生成は次のキュー処理で開始します。遅延はアクセス集中時に便利です。削除のみなら次の閲覧時に生成します。');
        echo '<label>優先度 <input type="number" min="0" max="999" name="'.$name.'[priority]" value="'.(int)$r['priority'].'"></label>';
        if ($i<$count) echo '<label><input type="checkbox" name="'.$name.'[remove]">このルールを削除</label>';
        echo '</p><p class="wc-effect" aria-live="polite"></p></details>';
    }
    echo '<details><summary>事前生成しないページ（'.count($c['policy']['exclude']).' 件）</summary><p>申し込みや注文など、訪問者ごとに内容が変わるパスを1行ずつ指定します。パスの先頭が一致するページは削除のみになります。Nginx への反映は別途必要です。</p><textarea aria-label="除外パス" name="exclude" rows="4" class="large-text">'.esc_textarea(implode("\n",$c['policy']['exclude'])).'</textarea></details>';
    echo '<input type="hidden" name="editor_complete" value="1">';
    button('ルール変更を確認');
}
