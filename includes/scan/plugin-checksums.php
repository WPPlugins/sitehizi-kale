<?php
/**
 * Eklenti bütünlüğü: wordpress.org'dan kurulan eklentilerin dosyaları,
 * o sürümün resmi özetleriyle (downloads.wordpress.org/plugin-checksums)
 * karşılaştırılır -- çekirdekteki GH-CORE kontrolünün eklenti karşılığı.
 * Saldırgan meşru bir eklentinin dosyasına kod eklerse, kod bilinen bir
 * kalıba uymasa bile yakalanır.
 *
 *  - Özeti tutan dosya: kural taramasından geçmez (hem hız hem yanlış alarm
 *    azalır; "bilinen eklenti dosyası" bulgularının çoğu buradan gelir).
 *  - Özeti tutmayan dosya: GH-PLUGIN (yüksek) + kural taraması yine çalışır.
 *  - Eklentide olmayan PHP dosyası: GH-PLUGIN-EXTRA.
 *  - Ücretli/özel eklentiler (404) atlanır.
 *  - Koruma: bir eklentide dosyaların çoğu tutmuyorsa (aynı adlı başka bir
 *    eklenti, geliştirme sürümü) o eklenti için bulgu yazılmaz.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_PLUGIN_CHECKSUMS_URL', 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json');

/** Klasör adı => sürüm (yalnız klasörlü eklentiler). */
function ghkale_plugin_checksums_versions() {
    static $map = null;
    if ($map !== null) {
        return $map;
    }
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $map = array();
    foreach (get_plugins() as $file => $data) {
        $dir = dirname($file);
        if ($dir !== '.' && !empty($data['Version'])) {
            $map[$dir] = array('version' => $data['Version'], 'name' => $data['Name']);
        }
    }
    return $map;
}

/**
 * Eklentinin resmi özetleri: array('yol' => md5 | array(md5...)), wordpress.org'da
 * yoksa false, geçici hatada null (önbelleğe alınmaz, sonraki tarama yeniden dener).
 */
function ghkale_plugin_checksums_get($slug, $version) {
    static $memo = array();
    $k = $slug . '@' . $version;
    if (array_key_exists($k, $memo)) {
        return $memo[$k];
    }
    $cache_key = 'ghkale_pcs_' . md5($k);
    $cached = get_transient($cache_key);
    if ($cached !== false) {
        return $memo[$k] = ($cached === 'none' ? false : $cached);
    }
    $res = wp_remote_get(sprintf(GHKALE_PLUGIN_CHECKSUMS_URL, rawurlencode($slug), rawurlencode($version)), array('timeout' => 20));
    $code = is_wp_error($res) ? 0 : (int) wp_remote_retrieve_response_code($res);
    if ($code === 404) {
        set_transient($cache_key, 'none', WEEK_IN_SECONDS);
        return $memo[$k] = false;
    }
    $data = $code === 200 ? json_decode(wp_remote_retrieve_body($res), true) : null;
    if (!is_array($data) || empty($data['files']) || !is_array($data['files'])) {
        return $memo[$k] = null;
    }
    $map = array();
    foreach ($data['files'] as $path => $h) {
        if (isset($h['md5'])) {
            $map[$path] = $h['md5'];
        }
    }
    set_transient($cache_key, $map, 30 * DAY_IN_SECONDS);
    return $memo[$k] = $map;
}

function ghkale_plugin_checksums_md5_ok($expected, $actual) {
    return is_array($expected) ? in_array($actual, $expected, true) : $expected === $actual;
}

/**
 * Tarama döngüsünden çağrılır. Dönüş: 'verified' (özet tuttu, kural
 * taraması atlanabilir), 'checked' (sapma kaydedildi, taramaya devam),
 * null (eklenti dosyası değil ya da özet yok).
 */
function ghkale_plugin_checksums_check($abs_path, $relative, &$state) {
    $crel = ghkale_canon_rel($relative);
    if (strpos($crel, 'wp-content/plugins/') !== 0) {
        return null;
    }
    $parts = explode('/', $crel, 4);
    if (count($parts) < 4) {
        return null; // tek dosyalı eklenti ya da plugins kökü
    }
    $slug = $parts[2];
    $inner = $parts[3];
    $versions = ghkale_plugin_checksums_versions();
    if (!isset($versions[$slug])) {
        return null;
    }
    $map = ghkale_plugin_checksums_get($slug, $versions[$slug]['version']);
    if (!$map) {
        return null;
    }
    if (!isset($state[$slug])) {
        $state[$slug] = array('checked' => 0, 'dev' => array());
    }
    if (isset($map[$inner])) {
        $state[$slug]['checked']++;
        if (ghkale_plugin_checksums_md5_ok($map[$inner], (string) @md5_file($abs_path))) {
            return 'verified';
        }
        $state[$slug]['dev'][] = array('abs' => $abs_path, 'kind' => 'modified');
        return 'checked';
    }
    if (preg_match('~\.(php\d?|phtml|phar)$~i', $inner) && !ghkale_scan_is_blank_index_stub($abs_path)) {
        $state[$slug]['dev'][] = array('abs' => $abs_path, 'kind' => 'extra');
        return 'checked';
    }
    return null;
}

/** Döngüden sonra: koruma eşiğini uygulayıp bulguları yazar, yazılan sayıyı döner. */
function ghkale_plugin_checksums_record($scan_id, $state) {
    $versions = ghkale_plugin_checksums_versions();
    $skipped = array();
    $count = 0;
    foreach ($state as $slug => $s) {
        $mods = count(array_filter($s['dev'], function ($d) { return $d['kind'] === 'modified'; }));
        // Dosyaların çoğu tutmuyorsa bu, wordpress.org'daki eklentinin kendisi değil.
        if ($mods > 10 && $s['checked'] > 0 && $mods / $s['checked'] > 0.3) {
            $skipped[$slug] = $mods;
            continue;
        }
        $name = $versions[$slug]['name'] ?? $slug;
        $ver = $versions[$slug]['version'] ?? '';
        foreach ($s['dev'] as $d) {
            $rule = $d['kind'] === 'modified'
                ? array('id' => 'GH-PLUGIN', 'severity' => 'high', 'label' => sprintf('"%s" %s eklentisinin dosyası wordpress.org\'daki orijinalinden farklı — eklenti dosyasına sonradan kod eklenmiş ya da değiştirilmiş', $name, $ver))
                : array('id' => 'GH-PLUGIN-EXTRA', 'severity' => 'high', 'label' => sprintf('"%s" %s eklentisinin orijinalinde olmayan PHP dosyası — eklenti klasörüne sonradan eklenmiş', $name, $ver));
            ghkale_scan_record_finding($scan_id, 'plugin-deviation', $rule, $d['abs'], null, $slug . ' ' . $ver);
            $count++;
        }
    }
    update_option('ghkale_plugin_checksums_skipped', $skipped, false);
    return $count;
}

