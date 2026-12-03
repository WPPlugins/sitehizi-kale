<?php
/**
 * SEO Onarım kanalı (0.9.75, 0.9.76 başlık/para birimi/link) — analiz.sitehizi.com "SEO Onarım" ekranında ONAYLANAN düzeltmeleri uygular.
 *
 * Güvenlik:
 *  - Ayrı anahtar (ghkale_seo_fix_secret); köprü (bridge.php) ve karantina anahtarından bağımsız.
 *  - Her istek HMAC-SHA256 (X-SH-Signature), 5 dakikalık zaman penceresi, tek kullanımlık nonce (10 dk).
 *  - Lisans istemez (0.9.121; WordPress.org kuralı: yerel işlem kilitlenmez). 'license' alanı eski panel uyumu için hep true.
 *  - Türler: meta açıklama ve sayfa başlığı (SEO eklentisinin alanı); görsel alt metni, şemada para birimi
 *    ("TL" → "TRY") ve kalıcı yönlendirmeye giden iç link (son adrese) sayfa çıktısı kuralıdır: veritabanındaki
 *    yazı içeriği DEĞİŞMEZ, kural kaldırılınca her şey eski haline döner.
 *    Yazı içeriği, H1, noindex, yönlendirme, robots.txt bu kanaldan DEĞİŞMEZ.
 *  - Her değişiklikten önce eski değer saklanır; geri alma aynı kanaldan.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SEO_FIX_LOG_MAX', 1000);

function ghkale_seo_fix_secret() {
    return ghkale_secret_get('ghkale_seo_fix_secret');
}

/** Teknikaudit'e yapıştırılacak tek satırlık kod: base64({"u": REST adresi, "k": anahtar}) */
function ghkale_seo_fix_pair_code() {
    $k = ghkale_seo_fix_secret();
    if ($k === '') return '';
    return 'SHSEO1.' . rtrim(strtr(base64_encode(wp_json_encode(array(
        'u' => rest_url('sitehizi-shield/v1/seo-fix'),
        'k' => $k,
    ))), '+/', '-_'), '=');
}

function ghkale_seo_fix_generate() {
    ghkale_secret_set('ghkale_seo_fix_secret', bin2hex(random_bytes(32)));
    update_option('ghkale_seo_fix_since', time(), false);
}

function ghkale_seo_fix_disconnect() {
    delete_option('ghkale_seo_fix_secret');
    delete_option('ghkale_seo_fix_since');
}

/** Kurulu SEO eklentisi: rankmath | yoast | aioseo | none */
function ghkale_seo_fix_seo_plugin() {
    if (defined('RANK_MATH_VERSION') || class_exists('RankMath')) return 'rankmath';
    if (defined('WPSEO_VERSION')) return 'yoast';
    if (defined('AIOSEO_VERSION') || function_exists('aioseo')) return 'aioseo';
    return 'none';
}

add_action('rest_api_init', function () {
    register_rest_route('sitehizi-shield/v1', '/seo-fix', array(
        'methods'             => 'POST',
        'callback'            => 'ghkale_seo_fix_handle',
        // Kapı imza doğrulamasıdır (aşağıda); imzasız istek hiçbir işlem yapmaz.
        'permission_callback' => '__return_true',
    ));
});

function ghkale_seo_fix_reply($data, $code = 200) {
    return new WP_REST_Response($data, $code);
}

function ghkale_seo_fix_handle(WP_REST_Request $request) {
    $secret = ghkale_seo_fix_secret();
    if ($secret === '') return ghkale_seo_fix_reply(array('ok' => false, 'err' => 'not_paired'), 403);

    $body = $request->get_body();
    $sig = (string) $request->get_header('X-SH-Signature');
    if ($sig === '' || !hash_equals(hash_hmac('sha256', $body, $secret), $sig)) {
        return ghkale_seo_fix_reply(array('ok' => false, 'err' => 'bad_signature'), 403);
    }
    $p = json_decode($body, true);
    if (!is_array($p)) return ghkale_seo_fix_reply(array('ok' => false, 'err' => 'bad_body'), 400);
    $ts = isset($p['ts']) ? (int) $p['ts'] : 0;
    if (abs(time() - $ts) > 300) return ghkale_seo_fix_reply(array('ok' => false, 'err' => 'stale'), 403);
    $nonce = isset($p['nonce']) ? preg_replace('/[^a-f0-9]/', '', (string) $p['nonce']) : '';
    if (strlen($nonce) < 16) return ghkale_seo_fix_reply(array('ok' => false, 'err' => 'bad_nonce'), 403);
    $nk = 'ghkale_sf_n_' . substr(md5($nonce), 0, 20);
    if (get_transient($nk)) return ghkale_seo_fix_reply(array('ok' => false, 'err' => 'replay'), 403);
    set_transient($nk, 1, 600);

    $op = isset($p['op']) ? (string) $p['op'] : '';
    if ($op === 'ping') {
        return ghkale_seo_fix_reply(array(
            'ok' => true, 'version' => GHKALE_SHIELD_VERSION, 'seo' => ghkale_seo_fix_seo_plugin(),
            'license' => true, 'home' => home_url('/'), 'alt_rules' => count(ghkale_seo_alt_rules()),
            'types' => array('meta', 'alt', 'title', 'currency', 'link'),
        ));
    }
    $items = isset($p['items']) && is_array($p['items']) ? array_slice($p['items'], 0, 50) : array();
    $out = array();
    foreach ($items as $it) {
        $id = isset($it['id']) ? (int) $it['id'] : 0;
        if ($op === 'apply') $r = ghkale_seo_fix_apply_item($id, $it);
        elseif ($op === 'undo') $r = ghkale_seo_fix_undo_item($id);
        else $r = array('ok' => false, 'err' => 'bad_op');
        $out[] = array('id' => $id) + $r;
    }
    return ghkale_seo_fix_reply(array('ok' => true, 'results' => $out));
}

/* ------------------------------------------------------------------ kayıt */

function ghkale_seo_fix_log_all() {
    $l = get_option('ghkale_seo_fix_log', array());
    return is_array($l) ? $l : array();
}

function ghkale_seo_fix_log_put($id, $rec) {
    $l = ghkale_seo_fix_log_all();
    $l[(string) $id] = $rec;
    if (count($l) > GHKALE_SEO_FIX_LOG_MAX) $l = array_slice($l, -GHKALE_SEO_FIX_LOG_MAX, null, true);
    update_option('ghkale_seo_fix_log', $l, false);
}

function ghkale_seo_fix_log_del($id) {
    $l = ghkale_seo_fix_log_all();
    unset($l[(string) $id]);
    update_option('ghkale_seo_fix_log', $l, false);
}

/* ------------------------------------------------------------- uygulama */

function ghkale_seo_fix_apply_item($id, $it) {
    if ($id <= 0) return array('ok' => false, 'err' => 'bad_id');
    if (isset(ghkale_seo_fix_log_all()[(string) $id])) return array('ok' => false, 'err' => 'already_applied');
    $type = isset($it['type']) ? (string) $it['type'] : '';
    if ($type === 'meta' || $type === 'title') {
        $field = $type === 'title' ? 'title' : 'desc';
        $url = isset($it['url']) ? esc_url_raw((string) $it['url']) : '';
        $val = isset($it['value']) ? sanitize_text_field((string) $it['value']) : '';
        $len = function_exists('mb_strlen') ? mb_strlen($val) : strlen($val);
        if ($val === '' || $len > ($field === 'title' ? 90 : 300)) return array('ok' => false, 'err' => 'bad_value');
        // Rank Math %değişken% kalıplarını işler: başlık düz metin kalsın
        if ($field === 'title' && preg_match('/%[a-z_]+%/i', $val)) return array('ok' => false, 'err' => 'bad_value');
        $t = ghkale_seo_fix_resolve_url($url);
        if (!$t) return array('ok' => false, 'err' => 'not_found');
        if ($t['kind'] === 'home') return array('ok' => false, 'err' => 'home_in_seo_settings');
        $seo = ghkale_seo_fix_seo_plugin();
        if ($seo === 'aioseo') return array('ok' => false, 'err' => 'aioseo_unsupported');
        $prev = ghkale_seo_fix_meta_get($t, $seo, $field);
        if (!ghkale_seo_fix_meta_set($t, $seo, $val, $field)) return array('ok' => false, 'err' => 'write_failed');
        ghkale_seo_fix_log_put($id, array('type' => 'meta', 'field' => $field, 'target' => $t, 'seo' => $seo, 'prev' => $prev, 'new' => $val, 'at' => time()));
        ghkale_seo_fix_purge($t);
        return array('ok' => true, 'prev' => $prev, 'target' => $t['kind'] . ':' . $t['id']);
    }
    if ($type === 'alt') {
        $map = isset($it['value']) && is_array($it['value']) ? $it['value'] : array();
        if (!$map || count($map) > 50) return array('ok' => false, 'err' => 'bad_value');
        $rules = ghkale_seo_alt_rules();
        $prev = array();
        foreach ($map as $src => $alt) {
            $k = ghkale_seo_alt_key((string) $src);
            if ($k === '') continue;
            $prev[$k] = array_key_exists($k, $rules) ? $rules[$k] : null;
            $rules[$k] = sanitize_text_field((string) $alt); // '' = süs görseli
        }
        if (!$prev) return array('ok' => false, 'err' => 'bad_value');
        update_option('ghkale_seo_alt_rules', $rules, true);
        ghkale_seo_fix_log_put($id, array('type' => 'alt', 'prev' => $prev, 'at' => time()));
        ghkale_seo_fix_purge(null);
        return array('ok' => true, 'prev' => $prev);
    }
    if ($type === 'currency' || $type === 'link') {
        $from = isset($it['from']) ? trim((string) $it['from']) : '';
        $to = isset($it['to']) ? trim((string) $it['to']) : '';
        if ($type === 'currency') {
            $k = function_exists('mb_strtoupper') ? mb_strtoupper($from, 'UTF-8') : strtoupper($from);
            if ($k === '' || strlen($k) > 30 || !preg_match('/^[A-Z]{3}$/', $to)) return array('ok' => false, 'err' => 'bad_value');
            $opt = 'ghkale_seo_cur_rules';
        } else {
            $to = esc_url_raw($to);
            $k = ghkale_seo_link_key($from);
            $home = wp_parse_url(home_url('/'), PHP_URL_HOST);
            $strip = function ($h) { return preg_replace('/^www\./', '', strtolower((string) $h)); };
            // Yalnız bu sitenin adresleri: başka siteye link çevrilmez
            if ($k === '' || !$to || $strip(wp_parse_url($from, PHP_URL_HOST)) !== $strip($home) || $strip(wp_parse_url($to, PHP_URL_HOST)) !== $strip($home)) {
                return array('ok' => false, 'err' => 'bad_value');
            }
            if (ghkale_seo_link_key($to) === $k) return array('ok' => false, 'err' => 'same_target');
            $opt = 'ghkale_seo_link_rules';
        }
        $rules = ghkale_seo_rules($opt);
        $prev = array($k => array_key_exists($k, $rules) ? $rules[$k] : null);
        $rules[$k] = $to;
        update_option($opt, $rules, true);
        ghkale_seo_fix_log_put($id, array('type' => $type, 'opt' => $opt, 'prev' => $prev, 'at' => time()));
        ghkale_seo_fix_purge(null);
        return array('ok' => true, 'prev' => $prev);
    }
    return array('ok' => false, 'err' => 'bad_type');
}

function ghkale_seo_fix_undo_item($id) {
    $l = ghkale_seo_fix_log_all();
    $rec = isset($l[(string) $id]) ? $l[(string) $id] : null;
    if (!$rec) return array('ok' => false, 'err' => 'not_applied');
    if ($rec['type'] === 'meta') {
        ghkale_seo_fix_meta_set($rec['target'], $rec['seo'], (string) $rec['prev'], isset($rec['field']) ? $rec['field'] : 'desc');
        ghkale_seo_fix_purge($rec['target']);
    } elseif ($rec['type'] === 'currency' || $rec['type'] === 'link') {
        $rules = ghkale_seo_rules($rec['opt']);
        foreach ($rec['prev'] as $k => $old) {
            if ($old === null) unset($rules[$k]); else $rules[$k] = $old;
        }
        update_option($rec['opt'], $rules, true);
        ghkale_seo_fix_purge(null);
    } elseif ($rec['type'] === 'alt') {
        $rules = ghkale_seo_alt_rules();
        foreach ($rec['prev'] as $k => $old) {
            if ($old === null) unset($rules[$k]); else $rules[$k] = $old;
        }
        update_option('ghkale_seo_alt_rules', $rules, true);
        ghkale_seo_fix_purge(null);
    }
    ghkale_seo_fix_log_del($id);
    return array('ok' => true);
}

/** Adres → yazı/sayfa, terim ya da ana sayfa. Bulunamazsa null. */
function ghkale_seo_fix_resolve_url($url) {
    if (!$url || wp_parse_url($url, PHP_URL_HOST) !== wp_parse_url(home_url('/'), PHP_URL_HOST)) return null;
    $norm = function ($u) { return untrailingslashit(preg_replace('#[?\#].*$#', '', strtolower((string) $u))); };
    if ($norm($url) === $norm(home_url('/'))) {
        $front = (int) get_option('page_on_front');
        return $front ? array('kind' => 'post', 'id' => $front) : array('kind' => 'home', 'id' => 0);
    }
    $pid = url_to_postid($url);
    $path = trim((string) wp_parse_url($url, PHP_URL_PATH), '/');
    // url_to_postid() yazılar sayfasında (page_for_posts) 0 döner; hiyerarşik türlerde yoldan çöz
    if (!$pid && $path !== '') {
        $pg = get_page_by_path(urldecode($path), OBJECT, get_post_types(array('public' => true, 'hierarchical' => true)));
        if ($pg) $pid = (int) $pg->ID;
    }
    if ($pid && get_post_status($pid) === 'publish') return array('kind' => 'post', 'id' => (int) $pid);
    $slug = $path !== '' ? basename($path) : '';
    if ($slug !== '') {
        foreach (get_taxonomies(array('public' => true)) as $tax) {
            $term = get_term_by('slug', sanitize_title(urldecode($slug)), $tax);
            if ($term && !is_wp_error($term)) {
                $link = get_term_link($term);
                if (!is_wp_error($link) && $norm($link) === $norm($url)) {
                    return array('kind' => 'term', 'id' => (int) $term->term_id, 'tax' => $tax);
                }
            }
        }
    }
    return null;
}

/** Alan adları: $field 'desc' (meta açıklama) | 'title' (sayfa başlığı) */
function ghkale_seo_fix_meta_key($seo, $field, $kind) {
    $k = array(
        'desc'  => array('rankmath' => 'rank_math_description', 'yoast' => '_yoast_wpseo_metadesc', 'yoast_tax' => 'wpseo_desc', 'none' => '_ghkale_seo_desc'),
        'title' => array('rankmath' => 'rank_math_title', 'yoast' => '_yoast_wpseo_title', 'yoast_tax' => 'wpseo_title', 'none' => '_ghkale_seo_title'),
    );
    $f = isset($k[$field]) ? $k[$field] : $k['desc'];
    if ($seo === 'yoast' && $kind === 'term') return $f['yoast_tax'];
    return isset($f[$seo]) ? $f[$seo] : $f['none'];
}

function ghkale_seo_fix_meta_get($t, $seo, $field = 'desc') {
    $key = ghkale_seo_fix_meta_key($seo, $field, $t['kind']);
    if ($t['kind'] === 'post') return (string) get_post_meta($t['id'], $key, true);
    if ($seo === 'yoast') {
        $o = get_option('wpseo_taxonomy_meta', array());
        return isset($o[$t['tax']][$t['id']][$key]) ? (string) $o[$t['tax']][$t['id']][$key] : '';
    }
    return (string) get_term_meta($t['id'], $key, true);
}

function ghkale_seo_fix_meta_set($t, $seo, $val, $field = 'desc') {
    $key = ghkale_seo_fix_meta_key($seo, $field, $t['kind']);
    if ($t['kind'] === 'post') {
        if ($val === '') { delete_post_meta($t['id'], $key); return true; }
        update_post_meta($t['id'], $key, $val);
        return get_post_meta($t['id'], $key, true) === $val;
    }
    if ($seo === 'yoast') {
        $o = get_option('wpseo_taxonomy_meta', array());
        if (!is_array($o)) $o = array();
        if ($val === '') unset($o[$t['tax']][$t['id']][$key]);
        else $o[$t['tax']][$t['id']][$key] = $val;
        update_option('wpseo_taxonomy_meta', $o);
        return true;
    }
    if ($val === '') { delete_term_meta($t['id'], $key); return true; }
    update_term_meta($t['id'], $key, $val);
    return get_term_meta($t['id'], $key, true) === $val;
}

/** Önbellek eklentileri: hedef sayfayı (ya da alt metinde tüm siteyi) temizle. Yoksa sessizce geç. */
function ghkale_seo_fix_purge($t) {
    if ($t && $t['kind'] === 'post') {
        clean_post_cache($t['id']);
        do_action('litespeed_purge_post', $t['id']);
        if (function_exists('rocket_clean_post')) rocket_clean_post($t['id']);
    } else {
        do_action('litespeed_purge_all');
        if (function_exists('rocket_clean_domain')) rocket_clean_domain();
    }
    do_action('ghkale_seo_fix_purged', $t);
}

/* ---------------------------------------- SEO eklentisi yoksa açıklamayı bas */

add_action('wp_head', function () {
    if (ghkale_seo_fix_seo_plugin() !== 'none') return;
    $d = '';
    if (is_singular()) $d = (string) get_post_meta(get_queried_object_id(), '_ghkale_seo_desc', true);
    elseif (is_category() || is_tag() || is_tax()) $d = (string) get_term_meta(get_queried_object_id(), '_ghkale_seo_desc', true);
    if ($d !== '') echo '<meta name="description" content="' . esc_attr($d) . '">' . "\n";
}, 2);

// SEO eklentisi yoksa onaylanan başlık (tema title-tag desteğiyle; desteklemiyorsa doğrulama "farklı başlık" der)
add_filter('pre_get_document_title', function ($title) {
    if (ghkale_seo_fix_seo_plugin() !== 'none') return $title;
    $t = '';
    if (is_singular()) $t = (string) get_post_meta(get_queried_object_id(), '_ghkale_seo_title', true);
    elseif (is_category() || is_tag() || is_tax()) $t = (string) get_term_meta(get_queried_object_id(), '_ghkale_seo_title', true);
    return $t !== '' ? $t : $title;
}, 99);

/* -------------------------------------------- alt metin: sayfa çıktısı kuralı */

function ghkale_seo_alt_rules() {
    $r = get_option('ghkale_seo_alt_rules', array());
    return is_array($r) ? $r : array();
}

/** Teknikaudit onarimImgKey() ile AYNI: HTML varlıkları çözülür, sorgu dizesi atılır, küçük harf. */
function ghkale_seo_alt_key($src) {
    $s = html_entity_decode((string) $src, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $s = preg_replace('/[?#].*$/', '', $s);
    if (strpos($s, '//') === 0) $s = 'https:' . $s;
    return strtolower(rtrim($s, '/'));
}

/** Yalnız alt özniteliği HİÇ olmayan <img>'ye kuraldaki alt eklenir; var olan alt'a dokunulmaz. */
function ghkale_seo_alt_filter_html($html) {
    $rules = ghkale_seo_alt_rules();
    if (!$rules || stripos($html, '<img') === false) return $html;
    $home = home_url('/');
    return preg_replace_callback('/<img\b[^>]*>/i', function ($m) use ($rules, $home) {
        $tag = $m[0];
        if (preg_match('/\salt(?:\s*=|[\s\/>])/i', $tag)) return $tag;
        // Tembel yükleme (LiteSpeed, Perfmatters, WP Rocket) gerçek adresi data-* özniteliğinde tutar
        $src = '';
        foreach (array('data-lazy-src', 'data-src', 'src') as $at) {
            if (preg_match('/\s' . $at . '\s*=\s*(["\'])(.*?)\1/i', $tag, $sm) && stripos($sm[2], 'data:') !== 0) { $src = $sm[2]; break; }
        }
        if ($src === '') return $tag;
        if (strpos($src, '/') === 0 && strpos($src, '//') !== 0) $src = untrailingslashit($home) . $src;
        $k = ghkale_seo_alt_key($src);
        if (!array_key_exists($k, $rules)) return $tag;
        $attr = ' alt="' . esc_attr($rules[$k]) . '"';
        return preg_replace('/\s*(\/?)>$/', $attr . ' $1>', $tag, 1);
    }, $html);
}

/* ------------------------------- şemada para birimi ve iç link: sayfa çıktısı kuralı */

function ghkale_seo_rules($opt) {
    $r = get_option($opt, array());
    return is_array($r) ? $r : array();
}

/** Teknikaudit onarimLinkKey() ile AYNI: şema yok, host küçük harf, www KORUNUR, sondaki "/" ve #parça yok; sorgu dizeli adres → ''. */
function ghkale_seo_link_key($u) {
    $u = html_entity_decode(trim((string) $u), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $u = preg_replace('/#.*$/s', '', $u);
    if (strpos($u, '?') !== false) return '';
    if (strpos($u, '//') === 0) $u = 'https:' . $u;
    if (!preg_match('#^https?://([^/]+)(/.*)?$#i', $u, $m)) return '';
    return strtolower($m[1] . rtrim(isset($m[2]) ? $m[2] : '', '/'));
}

/** <a href> eski (yönlendirilen) adresse son adrese çevrilir; #parça korunur. Göreli ("../x") href'e dokunulmaz. */
function ghkale_seo_link_filter_html($html) {
    $rules = ghkale_seo_rules('ghkale_seo_link_rules');
    if (!$rules || stripos($html, '<a') === false) return $html;
    $p = wp_parse_url(home_url('/'));
    $origin = (isset($p['scheme']) ? $p['scheme'] : 'https') . '://' . (isset($p['host']) ? $p['host'] : '');
    return preg_replace_callback('/<a\b[^>]*>/i', function ($m) use ($rules, $origin) {
        return preg_replace_callback('/(\shref\s*=\s*)(["\'])(.*?)\2/i', function ($h) use ($rules, $origin) {
            $href = $h[3];
            $abs = html_entity_decode($href, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if (strpos($abs, '/') === 0 && strpos($abs, '//') !== 0) $abs = $origin . $abs;
            $k = ghkale_seo_link_key($abs);
            if ($k === '' || !isset($rules[$k])) return $h[0];
            $frag = strpos($abs, '#') !== false ? substr($abs, strpos($abs, '#')) : '';
            return $h[1] . $h[2] . esc_url($rules[$k] . $frag) . $h[2];
        }, $m[0], 1);
    }, $html);
}

/** JSON-LD bloklarında priceCurrency: kuraldaki hatalı değer ISO koduna çevrilir. */
function ghkale_seo_cur_filter_html($html) {
    $rules = ghkale_seo_rules('ghkale_seo_cur_rules');
    if (!$rules || stripos($html, 'priceCurrency') === false) return $html;
    return preg_replace_callback('#(<script\b[^>]*application/ld\+json[^>]*>)(.*?)(</script>)#is', function ($m) use ($rules) {
        $js = preg_replace_callback('/("priceCurrency"\s*:\s*)"((?:[^"\\\\]|\\\\.)*)"/u', function ($c) use ($rules) {
            $d = json_decode('"' . $c[2] . '"');
            if (!is_string($d)) return $c[0];
            $k = function_exists('mb_strtoupper') ? mb_strtoupper(trim($d), 'UTF-8') : strtoupper(trim($d));
            return isset($rules[$k]) ? $c[1] . '"' . $rules[$k] . '"' : $c[0];
        }, $m[2]);
        return $m[1] . $js . $m[3];
    }, $html);
}

function ghkale_seo_filter_page_html($html) {
    return ghkale_seo_cur_filter_html(ghkale_seo_link_filter_html(ghkale_seo_alt_filter_html((string) $html)));
}

add_action('template_redirect', function () {
    if (is_admin() || wp_doing_ajax() || is_feed() || (defined('REST_REQUEST') && REST_REQUEST) || is_embed()) return;
    if (!ghkale_seo_alt_rules() && !ghkale_seo_rules('ghkale_seo_link_rules') && !ghkale_seo_rules('ghkale_seo_cur_rules')) return;
    // WordPress 6.9+: çekirdeğin şablon çıktısı tamponu (yalnız HTML şablon yanıtlarına uygulanır, tamponu çekirdek açıp kapatır).
    if (function_exists('wp_should_output_buffer_template_for_enhancement')) {
        add_filter('wp_template_enhancement_output_buffer', 'ghkale_seo_filter_page_html');
        return;
    }
    // Daha eski WordPress: kendi tamponumuz, istek sonunda (shutdown, en erken öncelik) aynı düzeyde kapatılır.
    $level = ob_get_level();
    ob_start(function ($buf) {
        foreach (headers_list() as $h) {
            if (stripos($h, 'content-type:') === 0 && stripos($h, 'text/html') === false) return $buf;
        }
        return ghkale_seo_filter_page_html($buf);
    });
    add_action('shutdown', function () use ($level) {
        if (ob_get_level() === $level + 1) {
            ob_end_flush();
        }
    }, 0);
}, 1);

/* ------------------------------------------------ yönetim: Bağlantı sayfası kartı */

add_action('admin_post_ghkale_seo_fix_generate', function () {
    if (!current_user_can('manage_options')) wp_die('forbidden', 403);
    check_admin_referer('ghkale_seo_fix_generate');
    ghkale_seo_fix_generate();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge#seo-onarim'));
    exit;
});

add_action('admin_post_ghkale_seo_fix_disconnect', function () {
    if (!current_user_can('manage_options')) wp_die('forbidden', 403);
    check_admin_referer('ghkale_seo_fix_disconnect');
    ghkale_seo_fix_disconnect();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge#seo-onarim'));
    exit;
});

function ghkale_seo_fix_render_card() {
    $code = ghkale_seo_fix_pair_code();
    $log = ghkale_seo_fix_log_all();
    $seo = array('rankmath' => 'Rank Math', 'yoast' => 'Yoast SEO', 'aioseo' => 'All in One SEO (henüz desteklenmiyor)', 'none' => 'yok (açıklamayı Kale yazar)');
    ?>
    <section class="card" id="seo-onarim">
        <h2>SEO Onarım (analiz.sitehizi.com)</h2>
        <p>ANALİZ/TR'nin <strong>SEO Onarım</strong> ekranında onayladığınız düzeltmeler bu bağlantıyla sitenize yazılır: meta açıklama, sayfa başlığı, görsel alt metni, şemada para birimi ("TL" → "TRY") ve taşınmış sayfaya giden iç linkler. Yazı içeriği veritabanında değişmez; alt metin, para birimi ve link düzeltmeleri sayfa gösterilirken uygulanır. Noindex ve yönlendirmelere dokunulmaz. Her değişikliğin eski değeri saklanır, panelden geri alınabilir.</p>
        <p>SEO eklentisi: <strong><?php echo esc_html($seo[ghkale_seo_fix_seo_plugin()]); ?></strong>
</p>
    <?php if ($code): ?>
        <p>Bağlantı kodu (analiz.sitehizi.com › SEO Onarım sayfasındaki kod alanına yapıştırın):</p>
        <p><input type="text" readonly value="<?php echo esc_attr($code); ?>" style="width:100%;max-width:640px;font-family:monospace" onclick="this.select()"></p>
        <p>Uygulanmış düzeltme: <?php echo (int) count($log); ?> · Alt metin kuralı: <?php echo (int) count(ghkale_seo_alt_rules()); ?> · Link kuralı: <?php echo (int) count(ghkale_seo_rules('ghkale_seo_link_rules')); ?> · Para birimi kuralı: <?php echo (int) count(ghkale_seo_rules('ghkale_seo_cur_rules')); ?></p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display:inline">
            <?php wp_nonce_field('ghkale_seo_fix_disconnect'); ?>
            <input type="hidden" name="action" value="ghkale_seo_fix_disconnect">
            <button type="submit" class="button">Bağlantıyı kaldır</button>
        </form>
        <p class="description">Bağlantıyı kaldırmak uygulanmış düzeltmeleri geri almaz; yeni düzeltme gelmesini durdurur.</p>
    <?php else: ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_seo_fix_generate'); ?>
            <input type="hidden" name="action" value="ghkale_seo_fix_generate">
            <button type="submit" class="button button-primary">Bağlantı kodu oluştur</button>
        </form>
    <?php endif; ?>
    </section>
    <?php
}
