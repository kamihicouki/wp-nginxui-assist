<?php
namespace WPCTL;

// PHP と Nginx は同じ公開パスの許可リストを使う。
function asset_pattern() {
    return '/(?:wp-includes/|wp-content/(?:themes/|plugins/|uploads/[0-9]{4}/[0-9]{2}/))(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*[.](?:css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf)(?:[?](?:v|ver)=[A-Za-z0-9._-]+)?';
}

function asset_revision($root,$uri) {
    if (!preg_match('~^'.asset_pattern().'$~D',$uri)) return false;
    $file=$root.explode('?',$uri,2)[0];
    if (realpath($file)!==$file || !is_file($file) || !is_readable($file)) return false;
    return @hash_file('sha256',$file);
}
