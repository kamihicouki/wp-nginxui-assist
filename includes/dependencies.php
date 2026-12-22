<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function install_dependencies() {
    global $wpdb;
    dbDelta("CREATE TABLE {$wpdb->prefix}wpctl_links (
        source char(64) NOT NULL,
        target char(64) NOT NULL,
        path text NOT NULL,
        revision char(32) NOT NULL,
        seen bigint NOT NULL,
        PRIMARY KEY  (source,target),
        KEY target (target),
        KEY seen (seen)
    ) ".$wpdb->get_charset_collate().";");
    if ($wpdb->get_var("SHOW TABLES LIKE '".$wpdb->esc_like($wpdb->prefix.'wpctl_links')."'")===$wpdb->prefix.'wpctl_links')
        update_option('wpctl_links_schema',1,false);
}

function revision_of($path) {
    $f=dirname(__DIR__,3).'/cache/wpctl/'.hash('sha256',$path);
    return is_file($f)?(string)file_get_contents($f):'initial';
}
function dep_key($key) { return hash('sha256',$key); }

function remember($key) {
    global $wpctl_trace;
    if (!isset($wpctl_trace) || !is_string($key)) return;
    if (isset($wpctl_trace[$key])) return;
    if (count($wpctl_trace)>=999) {
        $wpctl_trace['overflow']=true;
        return;
    }
    $wpctl_trace[$key]=true;
}

function store_dependencies($path,$revision,$keys) {
    global $wpdb;
    if (!$keys || revision_of($path)!==$revision) return;
    $table=$wpdb->prefix.'wpctl_links';
    $target=dep_key($path);
    $stamp=time();
    $lock='assist_'.substr($target,0,40);
    if (!$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$lock))) return;
    try {
        if (revision_of($path)!==$revision) return;
        // 同じ参照集合なら日ごとの更新まで書き込みを省く。
        $sources=array_map(__NAMESPACE__.'\\dep_key',array_keys($keys));
        sort($sources);
        $digest=dep_key(implode('',$sources));
        $current=$wpdb->get_row($wpdb->prepare(
            "SELECT COUNT(*) AS n, MIN(seen) AS stamp, MAX(source=%s) AS same_set FROM $table WHERE target=%s AND revision=%s",
            $digest,$target,$revision));
        if ($current && $current->same_set && (int)$current->n===count($sources)+1 && $current->stamp>$stamp-DAY_IN_SECONDS) return;
        $sources[]=$digest;
        $tail=$wpdb->prepare(',%s,%s,%s,%d)',$target,$path,$revision,$stamp);
        // source は SHA-256 の16進表現だけ。可変のパスと世代は一度だけエスケープする。
        foreach (array_chunk($sources,200) as $chunk) {
            $rows=array_map(static function($source)use($tail){return "('$source'".$tail;},$chunk);
            if (false===$wpdb->query("INSERT INTO $table (source,target,path,revision,seen) VALUES ".implode(',',$rows).
                ' ON DUPLICATE KEY UPDATE revision=VALUES(revision),seen=VALUES(seen)')) return;
        }
        if (isset($keys['overflow'])) update_option('wpctl_incomplete',time(),false);
        if (revision_of($path)===$revision) {
            $keep=implode("','",$sources);
            $wpdb->query($wpdb->prepare("DELETE FROM $table WHERE target=%s AND source NOT IN ('$keep')",$target));
        }
        if (mt_rand(1,100)===1) $wpdb->query("DELETE FROM $table WHERE seen<UNIX_TIMESTAMP()-2592000 LIMIT 500");
    } finally { $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock)); }
}

// 親やタームが必須の一覧だけを絞る。否定や OR の条件は広い側に倒す。
function list_sources($query,$type,$prefix) {
    $key=$prefix.':'.$type;
    $parent=$query->get('post_parent');
    if (is_numeric($parent) && (int)$parent>=0) return [$key.':parent:'.(int)$parent];
    $tax=(array)$query->get('tax_query');
    if (strtoupper($tax['relation']??'AND')==='AND') {
        foreach ($tax as $clause) {
            if (!is_array($clause) || empty($clause['terms']) || ($clause['field']??'term_id')!=='term_id'
                || !in_array(strtoupper($clause['operator']??'IN'),['IN','AND'],true)) continue;
            $ids=array_filter(array_map('absint',(array)$clause['terms']));
            if ($ids) return array_map(static function($id)use($key){return $key.':term:'.$id;},$ids);
        }
    }
    return [$key];
}

function list_changes($post,$prefix) {
    $keys=[];
    foreach ([$post->post_type,'any'] as $type) {
        $base=$prefix.':'.$type;
        $keys[]=$base;
        $keys[]=$base.':parent:'.(int)$post->post_parent;
        foreach (get_object_taxonomies($post) as $taxonomy) {
            $terms=get_the_terms($post,$taxonomy);
            if (!is_array($terms)) continue;
            foreach ($terms as $term) foreach (array_merge([$term->term_id],get_ancestors($term->term_id,$taxonomy,'taxonomy')) as $tid)
                $keys[]=$base.':term:'.$tid;
        }
    }
    return $keys;
}

function trace_page() {
    global $wpctl_trace;
    $cfg=config();
    if (empty($cfg['enabled']) || !($cfg['automatic']??true) || !get_option('wpctl_links_schema') ||
        is_user_logged_in() || is_preview() || is_404() || is_search() || is_feed() || is_embed() ||
        (defined('DONOTCACHEPAGE') && DONOTCACHEPAGE) || ($_SERVER['REQUEST_METHOD']??'')!=='GET') return;
    $path=$_SERVER['REQUEST_URI']??'';
    if (!ticket_path($path) || !can_warm($path,array_merge($cfg,['warm'=>true]))) return;
    if (is_singular() && (post_password_required() || get_post_status()!=='publish' || get_permalink()!==home_url($path))) return;
    $revision=revision_of($path);
    $wpctl_trace=['url:'.$path=>true];
    if (is_singular()) remember('post:'.get_queried_object_id());
    if (is_category() || is_tag() || is_tax()) remember('term:'.get_queried_object_id());
    if (is_home()) remember('list:post');
    if (is_post_type_archive()) foreach ((array)get_query_var('post_type') as $type) remember('list:'.$type);
    add_action('wpctl_dependency',__NAMESPACE__.'\\remember');
    add_filter('get_post_metadata',function($value,$id,$key){
        if ($key && $key[0]!=='_') remember('meta:'.$id.':'.$key);
        return $value;
    },10,3);
    add_filter('acf/pre_load_value',function($v,$id,$f) {
        if (!empty($f['name'])) remember('meta:'.$id.':'.$f['name']);
        return $v;
    },10,3);
    add_filter('wp_get_attachment_url',function($url,$id){remember('post:'.$id);return $url;},10,2);
    add_filter('the_title',function($title,$id=0){if ($id) remember('title:'.$id);return $title;},10,2);
    add_action('pre_get_posts',function($query){
        if ($query->is_singular()) return;
        if ($query->get('post__in')) {
            foreach ((array)$query->get('post__in') as $id) remember('post:'.(int)$id);
            return;
        }
        foreach ((array)($query->get('post_type')?:'post') as $type) {
            $meta=$query->get('meta_key');
            if ($meta) remember('query:'.$type.':'.$meta);
            foreach ((array)$query->get('meta_query') as $part)
                if (is_array($part) && isset($part['key']) && is_string($part['key'])) remember('query:'.$type.':'.$part['key']);
            if (strpos(wp_json_encode($query->get('orderby')),'modified')!==false) {
                foreach (list_sources($query,$type,'modified-list') as $source) remember($source);
            }
        }
    });
    add_filter('the_posts',function($posts,$query){
        foreach ($posts as $post) if ($post instanceof \WP_Post) remember('post:'.$post->ID);
        $tax=$query->tax_query->queried_terms??[];
        $bounded=false;
        foreach ($tax as $name=>$term) foreach ((array)($term['terms']??[]) as $value) {
            if (($term['field']??'term_id')==='term_id' && is_numeric($value)) {
                remember('term:'.$value);$bounded=true;
            }
        }
        if (!$bounded && !$query->get('post__in') && !$query->is_singular()) {
            foreach ((array)($query->get('post_type')?:'post') as $type) {
                foreach (list_sources($query,$type,'list') as $source) remember($source);
            }
        }
        if ($query->get('orderby')==='modified') foreach ($posts as $p)
            if ($p instanceof \WP_Post) remember('modified:'.$p->ID);
        return $posts;
    },10,2);
    add_action('shutdown',function()use($path,$revision){
        global $wpctl_trace;
        $keys=$wpctl_trace;unset($wpctl_trace);
        if ((int)http_response_code()!==200 || (defined('DONOTCACHEPAGE') && DONOTCACHEPAGE)) return;
        foreach(headers_list() as $h) if (preg_match('/^(set-cookie:|cache-control:.*(private|no-store))/i',$h)) return;
        store_dependencies($path,$revision,$keys);
    },5);
}
add_action('template_redirect',__NAMESPACE__.'\\trace_page',99);

function related_paths($keys) {
    global $wpdb;
    if (!$keys || !get_option('wpctl_links_schema')) return [];
    $ids=implode(',',array_map(function($k){return "'".dep_key($k)."'";},array_unique($keys)));
    return $wpdb->get_col("SELECT DISTINCT path FROM {$wpdb->prefix}wpctl_links WHERE source IN ($ids)")?:[];
}
function assist_paths($paths,$cfg,$keys,$urls=[]) {
    $blocked=refresh_active()?get_option('wpctl_blocked_paths',[]):[];
    foreach (array_merge($urls,related_paths($keys)) as $url) {
        $path=path_of($url);
        if (!$path || in_array(rawurldecode($path),$blocked,true) || isset($paths[$path]) || !ticket_path($path) || !can_warm($path,array_merge($cfg,['warm'=>true]))) continue;
        $paths[$path]=['priority'=>50,'action'=>$cfg['warm']?'now':'purge'];
    }
    return $paths;
}

// 本文更新の事前試算と、一覧への出入りを伴う操作を区別する。
function plan($id,$event,$cfg,$membership=false) {
    $paths=explicit_plan($id,$event,$cfg);
    if (!($cfg['automatic']??true)) return $paths;
    $post=get_post($id);
    if (!$post || $post->post_status!=='publish' || !is_post_type_viewable($post->post_type) || $post->post_password!=='') return $paths;
    global $wpctl_meta,$wpctl_structural,$wpctl_changes;
    $changes=$wpctl_changes[$id]??[];
    $page=$post->post_type==='page' && $event==='post';
    $membership=$membership || !empty($changes['membership']);
    $metaOnly=!empty($wpctl_meta[$id]) && empty($wpctl_structural[$id]);
    $keys=[];
    if (!$metaOnly || !empty($changes['modified']) || $membership)
        $keys=array_merge(['modified:'.$id],list_changes($post,'modified-list'));
    $urls=[get_permalink($post)];
    foreach (array_keys($wpctl_meta[$id]??[]) as $field) {
        $keys[]='meta:'.$id.':'.$field;
        $keys[]='query:'.$post->post_type.':'.$field;
        $keys[]='query:any:'.$field;
        while (($i=strrpos($field,'_'))!==false) {
            $field=substr($field,0,$i);
            $keys[]='meta:'.$id.':'.$field;
        }
    }
    if (!$metaOnly || $membership) {
        $keys[]='post:'.$id;
        if (!$page || $membership || isset($changes['post_title'])) $keys[]='title:'.$id;
    }
    if ($membership || (!$page && !$metaOnly)) {
        foreach ($changes['removed_terms']??[] as $tid=>$taxonomy) {
            foreach (array_merge([$tid],get_ancestors($tid,$taxonomy,'taxonomy')) as $old) {
                $keys[]='term:'.$old;
                foreach ([$post->post_type,'any'] as $type) {
                    $keys[]='modified-list:'.$type.':term:'.$old;
                    $keys[]='list:'.$type.':term:'.$old;
                }
                $url=get_term_link((int)$old,$taxonomy);
                if (is_string($url)) $urls[]=$url;
            }
        }
        $keys=array_merge($keys,list_changes($post,'list'));
        if ($post->post_type==='post') $urls[]=home_url('/');
        if ($archive=get_post_type_archive_link($post->post_type)) $urls[]=$archive;
        if ($post->post_parent && $post->post_type==='page' && get_post_status($post->post_parent)==='publish' && !get_post_field('post_password',$post->post_parent)) {
            $urls[]=get_permalink($post->post_parent);
        }
        foreach (get_object_taxonomies($post,'objects') as $tax) {
            if (!$tax->public) continue;
            $terms=get_the_terms($id,$tax->name);
            if (!is_array($terms)) continue;
            foreach ($terms as $term) foreach (array_merge([$term->term_id],get_ancestors($term->term_id,$tax->name,'taxonomy')) as $tid) {
                $keys[]='term:'.$tid;
                $urls[]=get_term_link((int)$tid,$tax->name);
            }
        }
    }
    return assist_paths($paths,$cfg,apply_filters('wpctl_dependency_keys',$keys,$post,$event),$urls);
}

function prioritize_edit($id,$paths) {
    $self=path_of(get_permalink($id));
    if ($self && isset($paths[$self]) && $paths[$self]['action']==='now') {
        // 設定可能な最大値999より上。バッチや明示した遅延・除外は変更しない。
        $paths[$self]['priority']=1000;
        $paths=[$self=>$paths[$self]]+$paths;
    }
    return $paths;
}

function enqueue_edit($id,$paths) {
    $paths=prioritize_edit($id,$paths);
    $immediate=$paths && reset($paths)['priority']===1000 && refresh_active()
        && (!generation_active() || background_active());
    $saved=enqueue($paths,0,null,$immediate);
    if ($immediate) {
        add_action('shutdown',__NAMESPACE__.'\\dispatch_edit',PHP_INT_MAX);
    }
    return $saved;
}

function skip_unchanged($id,$new,$before) {
    global $wpctl_meta,$wpctl_structural,$wpctl_changes;
    $skip=current_filter()==='wp_after_insert_post' && isset($wpctl_structural[$id]) &&
        !$wpctl_structural[$id] && empty($wpctl_meta[$id]) && $new===$before;
    unset($wpctl_meta[$id],$wpctl_structural[$id],$wpctl_changes[$id]);
    return $skip;
}
function changes_membership($old,$data) {
    foreach (['post_status','post_name','post_parent','post_password','post_date','menu_order','post_author','post_type'] as $field)
        if (isset($data[$field]) && (string)$old->$field!==(string)$data[$field]) return true;
    return false;
}

function track_changes() {
    global $wpctl_meta,$wpctl_structural;
    add_action('post_updated',function($id,$new,$old){
        global $wpctl_structural,$wpctl_changes;
        if (changes_membership($old,(array)$new)) $wpctl_changes[$id]['membership']=true;
        if ($old->post_modified_gmt!==$new->post_modified_gmt) $wpctl_changes[$id]['modified']=true;
        if ($old->post_title!==$new->post_title) $wpctl_changes[$id]['post_title']=true;
        if (!isset($wpctl_structural[$id])) $wpctl_structural[$id]=false;
        foreach (['post_status','post_name','post_title','post_content','post_excerpt','post_parent','post_password','post_date','menu_order','post_author'] as $field)
            if ((string)$old->$field!==(string)$new->$field) $wpctl_structural[$id]=true;
    },10,3);
    foreach (['added','updated','deleted'] as $op) {
        add_action($op.'_post_meta',function($mid,$id,$key) {
            global $wpctl_meta;
            if (in_array($_SERVER['REQUEST_METHOD']??'',['GET','HEAD'],true) && !is_admin() && !wp_doing_cron() && !(defined('WP_CLI') && WP_CLI)) return;
            if (!$key || in_array($key,['_edit_lock','_edit_last','_wp_old_slug'],true) || wp_is_post_revision($id)) return;
            $wpctl_meta[$id][ltrim($key,'_')]=true;
        },10,3);
        add_action($op.'_term_meta',function($mid,$id,$key) {
            if (config()['automatic']??true) enqueue(assist_paths([],config(),['term:'.$id,'meta:term_'.$id.':'.$key]));
        },10,3);
    }
    add_action('set_object_terms',function($id,$terms,$tt,$taxonomy,$append,$old){
        global $wpctl_structural,$wpctl_changes;
        if (array_diff($tt,$old) || (!$append && array_diff($old,$tt))) {
            $wpctl_structural[$id]=true;
            $wpctl_changes[$id]['membership']=true;
            if (!$append) foreach (array_diff($old,$tt) as $ttid) {
                $term=get_term_by('term_taxonomy_id',$ttid,$taxonomy);
                if ($term) $wpctl_changes[$id]['removed_terms'][$term->term_id]=$taxonomy;
            }
        }
    },10,6);
    add_action('shutdown',function(){
        global $wpctl_meta,$wpctl_structural;
        foreach (array_keys((array)$wpctl_meta+(array)$wpctl_structural) as $id)
            if (!empty($wpctl_meta[$id]) || !empty($wpctl_structural[$id])) enqueue_edit($id,plan($id,'post',config()));
    },3);
    // Posts 2 Posts の関連付け変更時は削除前に両端を取得する。
    $connections=function($ids){
        if (!function_exists('p2p_get_connection') || !(config()['automatic']??true)) return;
        foreach ((array)$ids as $id) {
            $link=p2p_get_connection($id);
            if (!$link || !function_exists('p2p_type')) continue;
            $type=p2p_type($link->p2p_type);
            if (!$type || !isset($type->side['from'],$type->side['to']) || $type->side['from']->get_object_type()!=='post' || $type->side['to']->get_object_type()!=='post') continue;
            foreach ([(int)$link->p2p_from,(int)$link->p2p_to] as $postId) {
                if ($postId>0) enqueue(plan($postId,'post',config(),true));
            }
        }
    };
    add_action('p2p_created_connection',$connections);
    add_action('p2p_delete_connections',$connections);
    add_action('wpctl_dependency_changed',function($key) {
        if (is_string($key) && (config()['automatic']??true)) enqueue(assist_paths([],config(),[$key]));
    });
}
