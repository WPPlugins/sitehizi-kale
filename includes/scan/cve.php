<?php
/**
 * Known-CVE lookup for installed plugins/themes, proxied through Teknikaudit's
 * cached Wordfence Intelligence table (this site never calls Wordfence
 * directly -- their API key is shared/rate-limited to 1 request/30min across
 * all Teknikaudit users, see wordfence_sync.php on that side). Wordfence's own
 * Intelligence Terms and Conditions grant an irrevocable right to
 * sublicense/distribute this data provided MITRE/Wordfence attribution is
 * preserved -- see the 'attribution' field folded into ghkale_health_cve_checks()
 * below.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CVE_LOOKUP_URL', 'https://analiz.sitehizi.com/api/wordfence-cve-lookup.php');
// Product-level shared key -- baked into every GüvenHızI Kale install, NOT
// per-site/per-customer (unlike ghkale_bridge_secret()/ghkale_license_key()). The
// underlying CVE data is free/redistributable per Wordfence's own Intelligence
// ToS, so this key only deters casual scraping -- it isn't gating access to
// confidential data.
define('GHKALE_CVE_LOOKUP_KEY', 'cf5465d364747514571872edbdab844f754b4828b8e54ac34518ac7e7cbb7c80');

/**
 * Single slug+type+version lookup, 24h transient-cached -- a given version's
 * CVE status doesn't change once published, so a long cache is safe and
 * avoids re-hitting the endpoint on every health run for every installed
 * component. Network/HTTP failures are NOT cached (a transient hiccup
 * shouldn't hide a real vulnerability for 24h) -- treated as "no data" for
 * this run only.
 */
/**
 * Açık veritabanı sorgusuna eklenti/tema adı ve sürümü gönderilebilir mi:
 * kullanıcı bilinen açık kontrolü (auto_patch) anahtarını açmışsa ya
 * da site panel.sitehizi.com'a bağlıysa. Aksi hâlde hiçbir istek gitmez;
 * tarama bu bölümü "veri yok" sayar.
 */
function ghkale_cve_allowed() {
    return (function_exists('ghkale_hardening_is_enabled') && ghkale_hardening_is_enabled('auto_patch'))
        || (function_exists('ghkale_panel_connected') && ghkale_panel_connected());
}

function ghkale_cve_lookup($slug, $type, $version) {
    if (!ghkale_cve_allowed()) {
        return null;
    }
    $cache_key = 'ghkale_cve_' . md5($slug . '|' . $type . '|' . $version);
    $cached = get_transient($cache_key);
    if (is_array($cached)) {
        return $cached;
    }

    $url = add_query_arg(array(
        'slug'    => $slug,
        'type'    => $type,
        'version' => $version,
    ), GHKALE_CVE_LOOKUP_URL);

    $response = wp_remote_get($url, array(
        'timeout' => 8,
        'headers' => array('X-GH-Key' => GHKALE_CVE_LOOKUP_KEY),
    ));

    if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
        return null;
    }

    $data = json_decode(wp_remote_retrieve_body($response), true);
    if (!is_array($data)) {
        return null;
    }

    set_transient($cache_key, $data, 24 * HOUR_IN_SECONDS);
    return $data;
}

/**
 * Enumerates every installed plugin (active + inactive) and theme (active +
 * inactive) and checks each against the CVE feed. Unlike health.php's other
 * checks, this does NOT add one row per component -- most sites have 20-30
 * installed and a clean one doesn't need a row -- instead a single summary
 * row listing only actual findings, so the health table stays a "what's
 * wrong" list rather than a full inventory dump.
 */
function ghkale_health_cve_checks() {
    $findings = array();

    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }

    foreach (get_plugins() as $plugin_file => $plugin_data) {
        $slug = dirname($plugin_file);
        if ($slug === '.') {
            $slug = basename($plugin_file, '.php'); // single-file plugin, no own directory
        }
        $version = $plugin_data['Version'] ?? '';
        if ($slug === '' || $version === '') {
            continue;
        }
        $result = ghkale_cve_lookup($slug, 'plugin', $version);
        if ($result && !empty($result['found'])) {
            $findings[] = array_merge($result, array(
                'type_label' => 'Eklenti', 'name' => $plugin_data['Name'] ?: $slug, 'version' => $version,
            ));
        }
    }

    foreach (wp_get_themes() as $stylesheet => $theme) {
        $version = $theme->get('Version');
        if ($stylesheet === '' || $version === '') {
            continue;
        }
        $result = ghkale_cve_lookup($stylesheet, 'theme', $version);
        if ($result && !empty($result['found'])) {
            $findings[] = array_merge($result, array(
                'type_label' => 'Tema', 'name' => $theme->get('Name') ?: $stylesheet, 'version' => $version,
            ));
        }
    }

    if (!$findings) {
        return array(array(
            'id' => 'CVE-01', 'label' => 'Bilinen güvenlik açığı (Wordfence CVE veritabanı)', 'pass' => true, 'severity' => 'high',
            'desc' => 'Kurulu eklenti/temalarda bilinen (CVE kayıtlı) bir güvenlik açığı bulunamadı.',
            'fix' => null,
        ));
    }

    $rating_rank = array('Critical' => 4, 'High' => 3, 'Medium' => 2, 'Low' => 1);
    $worst = 'Low';
    foreach ($findings as $f) {
        $r = $f['cvss_rating'] ?: 'Low';
        if (($rating_rank[$r] ?? 0) > ($rating_rank[$worst] ?? 0)) {
            $worst = $r;
        }
    }
    $severity = in_array($worst, array('Critical', 'High'), true) ? 'critical' : 'high';

    $lines = array();
    foreach ($findings as $f) {
        $lines[] = "{$f['type_label']} \"{$f['name']}\" ({$f['version']}): {$f['cve']} — {$f['cvss_rating']} ({$f['title']})";
    }
    $attribution = $findings[0]['attribution'] ?? '';

    ghkale_bridge_report('vulnerable-component', array(
        'count' => count($findings),
        'worst_rating' => $worst,
    ));

    return array(array(
        'id' => 'CVE-01', 'label' => 'Bilinen güvenlik açığı (Wordfence CVE veritabanı)', 'pass' => false, 'severity' => $severity,
        'desc' => implode(' • ', $lines) . ($attribution ? " — {$attribution}" : ''),
        'fix' => 'Listelenen eklenti/temaları en güncel sürüme yükseltin; güncelleme yoksa kaldırmayı değerlendirin.',
    ));
}
