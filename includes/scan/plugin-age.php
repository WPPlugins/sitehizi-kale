<?php
/**
 * Bakımı bırakılmış ve WordPress.org'dan kaldırılmış eklentiler.
 *
 * Kurulu her eklenti (etkin ya da değil -- kapalı eklentinin dosyaları da
 * dışarıdan çağrılabilir) WordPress.org eklenti bilgisi API'sine sorulur:
 *  - closed: true  → eklenti dizinden kaldırılmış. Güncelleme artık gelmez;
 *    kaldırılma çoğu zaman bir güvenlik sorunu ya da kural ihlali yüzündendir.
 *  - last_updated 2 yıldan eski → bakımı bırakılmış olabilir. Bu bir kalite
 *    puanı değil: yeni bir açık çıkarsa kapatan bir sürüm gelmeyebilir.
 *  - "Plugin not found" → WordPress.org eklentisi değil (ücretli/özel), atlanır.
 * Aynı klasör adını taşıyan ücretli bir eklentiyi WordPress.org'dakiyle
 * karıştırmamak için eklenti adları da karşılaştırılır.
 *
 * Sayfa açılışında ağ isteği yapılmaz: günlük görev en çok
 * GHKALE_PA_BATCH eklentiyi yeniler, her sonuç GHKALE_PA_TTL saklanır.
 * Sağlık kontrolü yalnız bu önbelleği okur.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_PA_OPTION', 'ghkale_plugin_age');
define('GHKALE_PA_TTL', 7 * DAY_IN_SECONDS);
define('GHKALE_PA_BATCH', 40);
define('GHKALE_PA_STALE_DAYS', 730);

/** Kurulu eklentiler: dosya => array(slug, ad, etkin mi). Kale'nin kendisi hariç. */
function ghkale_pa_installed() {
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $own = plugin_basename(GHKALE_SHIELD_PLUGIN_FILE);
    $out = array();
    foreach (get_plugins() as $file => $data) {
        if ($file === $own) {
            continue;
        }
        $dir = dirname($file);
        $slug = $dir === '.' ? basename($file, '.php') : $dir;
        if (!preg_match('/^[a-z0-9][a-z0-9._-]*$/i', $slug)) {
            continue;
        }
        $out[$file] = array(
            'slug'   => strtolower($slug),
            'name'   => (string) ($data['Name'] ?? $slug),
            'active' => is_plugin_active($file),
        );
    }
    return $out;
}

/** İki eklenti adı aynı eklentiyi mi anlatıyor (büyük/küçük harf, işaretler yok sayılır). */
function ghkale_pa_same_name($a, $b) {
    // WordPress.org adı HTML karakter kodlu ve çoğu zaman uzatılmış gelir:
    // "Cimo &#8211; Free Instant Image Optimizer &amp; WebP Converter".
    $words = function ($s) {
        $s = strtolower(remove_accents(html_entity_decode(wp_strip_all_tags((string) $s), ENT_QUOTES | ENT_HTML5, 'UTF-8')));
        return array_values(array_unique(array_filter(preg_split('/[^a-z0-9]+/', $s), function ($w) {
            return strlen($w) >= 3;
        })));
    };
    $a = $words($a);
    $b = $words($b);
    if (!$a || !$b) {
        return false;
    }
    if (implode('', $a) === implode('', $b)) {
        return true;
    }
    // Kısa addaki kelimelerin en az %60'ı uzun adda geçiyorsa aynı eklenti.
    list($short, $long) = count($a) <= count($b) ? array($a, $b) : array($b, $a);
    return count(array_intersect($short, $long)) / count($short) >= 0.6;
}

/**
 * Tek eklentiyi WordPress.org'a sorar.
 * Dönüş: array('state' => 'ok'|'closed'|'not_wporg', 'last_updated' => ts|null,
 *              'closed_date' => 'Y-m-d'|null, 'reason' => string, 'wp_name' => string)
 * ya da ağ/API hatasında null (önbellekteki eski sonuç korunur).
 */
function ghkale_pa_fetch($slug) {
    $url = add_query_arg(array(
        'action' => 'plugin_information',
        'request[slug]' => $slug,
        'request[fields][sections]' => 0,
        'request[fields][description]' => 0,
        'request[fields][versions]' => 0,
        'request[fields][screenshots]' => 0,
        'request[fields][reviews]' => 0,
        'request[fields][banners]' => 0,
        'request[fields][contributors]' => 0,
        'request[fields][ratings]' => 0,
        'request[fields][tags]' => 0,
        'request[fields][icons]' => 0,
    ), 'https://api.wordpress.org/plugins/info/1.2/');
    $r = wp_remote_get($url, array('timeout' => 10));
    if (is_wp_error($r)) {
        return null;
    }
    $code = wp_remote_retrieve_response_code($r);
    $j = json_decode(wp_remote_retrieve_body($r), true);
    if (!is_array($j)) {
        return null;
    }
    $base = array('last_updated' => null, 'closed_date' => null, 'reason' => '', 'wp_name' => (string) ($j['name'] ?? ''));
    if (!empty($j['closed'])) {
        return array('state' => 'closed', 'closed_date' => (string) ($j['closed_date'] ?? ''), 'reason' => (string) ($j['reason'] ?: '')) + $base;
    }
    if (isset($j['error'])) {
        // "Plugin not found." 404 ile gelir; başka bir hata geçici sayılır.
        return ($code === 404 || stripos((string) $j['error'], 'not found') !== false) ? array('state' => 'not_wporg') + $base : null;
    }
    $ts = isset($j['last_updated']) ? strtotime((string) $j['last_updated']) : false;
    return array('state' => 'ok', 'last_updated' => $ts ?: null) + $base;
}

/** Süresi dolmuş ya da hiç sorulmamış eklentileri yeniler (en çok GHKALE_PA_BATCH). */
function ghkale_pa_refresh($force = false) {
    $store = get_option(GHKALE_PA_OPTION, array());
    $store = is_array($store) ? $store : array();
    $installed = ghkale_pa_installed();
    $slugs = array();
    foreach ($installed as $p) {
        $slugs[$p['slug']] = true;
    }
    // Kaldırılmış eklentilerin kayıtları atılır.
    $store = array_intersect_key($store, $slugs);
    $n = 0;
    foreach (array_keys($slugs) as $slug) {
        if (!$force && isset($store[$slug]) && time() - (int) $store[$slug]['at'] < GHKALE_PA_TTL) {
            continue;
        }
        if ($n++ >= GHKALE_PA_BATCH) {
            break;
        }
        $res = ghkale_pa_fetch($slug);
        if ($res !== null) {
            $store[$slug] = $res + array('at' => time());
        }
    }
    update_option(GHKALE_PA_OPTION, $store, false);
    return $store;
}

function ghkale_pa_reason_text($reason) {
    $map = array(
        'security-issue' => 'güvenlik sorunu nedeniyle',
        'guideline-violation' => 'WordPress.org kurallarına aykırılık nedeniyle',
        'licensing-trademark-violation' => 'lisans/marka ihlali nedeniyle',
        'author-request' => 'geliştiricisinin isteğiyle',
        'unused' => 'kullanılmadığı için',
        'merged-into-core' => 'WordPress\'in kendisine eklendiği için',
        'unattended' => 'bakımı yapılmadığı için',
    );
    return $map[$reason] ?? '';
}

/** Yerine Kale'nin kendi koruması geçen bilinen eklentiler: slug => öneri. */
function ghkale_pa_replacements() {
    return array(
        'limit-login-attempts' => 'Kale\'nin giriş kilidi aynı korumayı sağlar; bu eklentiyi kaldırabilirsiniz.',
    );
}

/**
 * Önbellekten bulgular: array('closed' => [...], 'stale' => [...]).
 * Her madde: name, slug, active, years|closed_date, reason, tip.
 * Önbellek hiç dolmadıysa null.
 */
function ghkale_pa_findings() {
    $store = get_option(GHKALE_PA_OPTION, array());
    if (!is_array($store) || !$store) {
        return null;
    }
    $tips = ghkale_pa_replacements();
    $out = array('closed' => array(), 'stale' => array());
    foreach (ghkale_pa_installed() as $file => $p) {
        $r = $store[$p['slug']] ?? null;
        if (!$r || $r['state'] === 'not_wporg') {
            continue;
        }
        if ($r['wp_name'] !== '' && !ghkale_pa_same_name($r['wp_name'], $p['name'])) {
            continue; // aynı klasör adı, başka eklenti (ör. ücretli sürüm)
        }
        $item = array('name' => $p['name'], 'slug' => $p['slug'], 'file' => $file, 'active' => $p['active'], 'tip' => $tips[$p['slug']] ?? '');
        if ($r['state'] === 'closed') {
            $out['closed'][] = $item + array('closed_date' => $r['closed_date'], 'reason' => ghkale_pa_reason_text($r['reason']));
        } elseif ($r['last_updated'] && time() - $r['last_updated'] > GHKALE_PA_STALE_DAYS * DAY_IN_SECONDS) {
            $out['stale'][] = $item + array('years' => (int) floor((time() - $r['last_updated']) / (365 * DAY_IN_SECONDS)), 'last_updated' => $r['last_updated']);
        }
    }
    usort($out['stale'], function ($a, $b) {
        return $a['last_updated'] <=> $b['last_updated'];
    });
    return $out;
}

/** Sağlık kontrolü H-32. Önbellek henüz dolmadıysa null (madde gösterilmez). */
function ghkale_pa_health_check() {
    $f = ghkale_pa_findings();
    if ($f === null) {
        return null;
    }
    $base = array('id' => 'H-32', 'label' => 'Bakımı bırakılmış eklentiler');
    if (!$f['closed'] && !$f['stale']) {
        return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null,
            'desc' => 'WordPress.org\'dan kaldırılmış ya da 2 yıldır güncelleme almamış eklenti yok.');
    }
    $state = function ($x) {
        return $x['active'] ? '' : ' (etkin değil)';
    };
    $usage = function ($x) {
        return function_exists('ghkale_pu_summary_text') ? ghkale_pu_summary_text($x['file']) : '';
    };
    $parts = array();
    foreach ($f['closed'] as $x) {
        $when = $x['closed_date'] ? ' ' . date_i18n('j F Y', strtotime($x['closed_date'])) . ' tarihinde' : '';
        $parts[] = $x['name'] . $state($x) . ': WordPress.org\'dan' . $when . ($x['reason'] ? ' ' . $x['reason'] : '') . ' kaldırılmış; kaldırıldığı sürece güncelleme gelmez.' . ($x['tip'] ? ' ' . $x['tip'] : '') . $usage($x);
    }
    foreach ($f['stale'] as $x) {
        $parts[] = $x['name'] . $state($x) . ': ' . $x['years'] . ' yıldır güncellenmiyor (son sürüm ' . date_i18n('F Y', $x['last_updated']) . ').' . ($x['tip'] ? ' ' . $x['tip'] : '') . $usage($x);
    }
    $fix = 'Eklentiler ekranında her eklentinin altında nerede kullanıldığı yazar. Kullanılmayan eklentiyi yedek aldıktan sonra silin; etkin olmayan eklentinin dosyaları da sitede durur ve açığı varsa kullanılabilir. '
        . 'Kullandığınız eklentinin yerine güncel bir alternatif koyun, sonra silin. Hemen değiştiremiyorsanız Kale\'nin zafiyet uyarılarını açık tutun.';
    return $base + array(
        'pass' => false,
        'severity' => $f['closed'] ? 'high' : 'medium',
        'desc' => implode(' ', $parts),
        'fix' => $fix,
    );
}

add_action('ghkale_pa_cron', function () {
    ghkale_pa_refresh();
    if (function_exists('ghkale_pu_refresh')) {
        ghkale_pu_refresh();
    }
});
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_pa_cron')) {
        wp_schedule_event(time() + 2 * MINUTE_IN_SECONDS, 'daily', 'ghkale_pa_cron');
    }
});
// Yeni eklenti kurulunca/güncellenince ertesi günü beklemeden sorulsun.
add_action('upgrader_process_complete', function () {
    if (!wp_next_scheduled('ghkale_pa_cron_once')) {
        wp_schedule_single_event(time() + MINUTE_IN_SECONDS, 'ghkale_pa_cron_once');
    }
});
add_action('ghkale_pa_cron_once', function () {
    ghkale_pa_refresh();
    if (function_exists('ghkale_pu_refresh')) {
        ghkale_pu_refresh();
    }
});
