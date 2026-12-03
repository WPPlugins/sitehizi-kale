<?php
/**
 * Token izinleri: bağlanırken ve her denetimde hangi izinlerin çalıştığını
 * tek tek dener, eksikleri adıyla gösterir. Cloudflare /user/tokens/verify
 * izin listesini dönmüyor; /user/tokens/{id} ise ayrıca "API Tokens Read"
 * istiyor -- bu yüzden her izin, ona bağlı salt-okunur bir uç noktayla
 * yoklanır. Sınır: "Edit" izinlerinde yalnız OKUMA doğrulanabilir (yazma
 * denemesi zone'u değiştirir); Read verilmiş bir Edit izni ilk Düzelt'te
 * Cloudflare hatasıyla görünür.
 *
 * Ayrıca Cloudflare'in "izinleri önceden seçili token" bağlantısı üretilir
 * (dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=...).
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * key => array(etiket, gerekli tür, ne için, yoklama).
 * 'tpl' = şablon bağlantısındaki anahtar adayları. Belgelenen anahtarlar:
 * zone, zone_settings, firewall_services, page_rules, dns, analytics. WAF,
 * Cache Rules ve Bot Management için anahtar belgelenmemiş; Cloudflare
 * eşleşmeyen anahtarları sessizce atladığı için adaylar birlikte gönderilir.
 */
function ghkale_cf_permission_specs() {
    return array(
        'zone' => array('label' => 'Zone', 'type' => 'Read', 'for' => 'bağlantı', 'tpl' => array('zone'),
            'probe' => array('GET', '/zones/{zone}')),
        'zone_settings' => array('label' => 'Zone Settings', 'type' => 'Edit', 'for' => 'SSL, HTTPS, güvenlik seviyesi', 'tpl' => array('zone_settings'),
            'probe' => array('GET', '/zones/{zone}/settings/ssl')),
        'firewall_services' => array('label' => 'Firewall Services', 'type' => 'Edit', 'for' => 'IP yasak senkronu', 'tpl' => array('firewall_services'),
            'probe' => array('GET', '/zones/{zone}/firewall/access_rules/rules?per_page=1')),
        'waf' => array('label' => 'Zone WAF', 'type' => 'Edit', 'for' => 'hız sınırları, hazır kurallar, ülke koruması, Saldırı Modu', 'tpl' => array('zone_waf', 'waf'),
            'probe' => array('GET', '/zones/{zone}/rulesets/phases/http_request_firewall_custom/entrypoint')),
        'page_rules' => array('label' => 'Page Rules', 'type' => 'Read', 'for' => 'önbellek kuralı denetimi', 'tpl' => array('page_rules'),
            'probe' => array('GET', '/zones/{zone}/pagerules')),
        'cache_rules' => array('label' => 'Cache Rules', 'type' => 'Edit', 'for' => 'önbellek kuralı denetimi, Saldırı Modu', 'tpl' => array('cache_settings', 'cache_rules'),
            'probe' => array('GET', '/zones/{zone}/rulesets/phases/http_request_cache_settings/entrypoint')),
        'dns' => array('label' => 'DNS', 'type' => 'Read', 'for' => 'DNS proxy ve gerçek IP kontrolü', 'tpl' => array('dns'),
            'probe' => array('GET', '/zones/{zone}/dns_records?per_page=1')),
        'bot_management' => array('label' => 'Bot Management', 'type' => 'Edit', 'for' => 'Bot Mücadele Modu', 'tpl' => array('bot_management'),
            'probe' => array('GET', '/zones/{zone}/bot_management')),
        'analytics' => array('label' => 'Analytics', 'type' => 'Read', 'for' => 'son 24 saat trafiği', 'tpl' => array('analytics'),
            'probe' => 'graphql'),
    );
}

/**
 * İsteğe bağlı izinler (0.9.100): zorunlu listeye girmez, "eksik izin"
 * uyarısı vermez. Yalnız ilgili düğmeyi (strict hazırlığı: kullanılmayan
 * adresi sil, www yönlendirmesini Cloudflare'e taşı) kullanmak için gerekir.
 * Yönlendirme izninin şablon anahtarı belgelenmemiş; adaylar birlikte gider.
 */
function ghkale_cf_optional_permission_specs() {
    return array(
        // Yazma izni zararsız yoklanır: var olmayan kaydı PATCH'lemek izin
        // yoksa 403, varsa 404/400 döner (Cloudflare önce yetkiyi denetler).
        'dns_edit' => array('label' => 'DNS', 'type' => 'Edit', 'for' => 'kullanılmayan adresi tek tıkla silmek', 'tpl' => array('dns'),
            'probe' => array('PATCH', '/zones/{zone}/dns_records/00000000000000000000000000000000', array()), 'write_probe' => true),
        'redirect' => array('label' => 'Single Redirect', 'type' => 'Edit', 'for' => 'www yönlendirmesini Cloudflare\'e taşımak', 'tpl' => array('single_redirect', 'dynamic_redirect', 'dynamic_url_redirects'),
            'probe' => array('GET', '/zones/{zone}/rulesets/phases/http_request_dynamic_redirect/entrypoint')),
    );
}

/** İsteğe bağlı izinleri yoklar: array(key => true|false|null). Zone'u değiştirmez. */
function ghkale_cf_check_optional_permissions($token, $zone_id) {
    $out = array();
    foreach (ghkale_cf_optional_permission_specs() as $key => $spec) {
        $r = ghkale_cf_api_request($spec['probe'][0], str_replace('{zone}', $zone_id, $spec['probe'][1]), $token, $spec['probe'][2] ?? null);
        $code = (int) ($r['code'] ?? 0);
        if (!empty($spec['write_probe']) && in_array($code, array(400, 404), true)) {
            $out[$key] = true;
        } else {
            $out[$key] = ghkale_cf_permission_result($r);
        }
    }
    return $out;
}

/** İzinleri önceden seçili Cloudflare token oluşturma bağlantısı. $with_optional: isteğe bağlı izinler de seçili gelsin. */
function ghkale_cf_token_template_url($with_optional = false) {
    $keys = array();
    $specs = ghkale_cf_permission_specs();
    if ($with_optional) {
        foreach (ghkale_cf_optional_permission_specs() as $k => $spec) {
            // DNS: Read yerine Edit (aynı anahtar).
            if ($k === 'dns_edit') {
                unset($specs['dns']);
            }
            $specs['opt_' . $k] = $spec;
        }
    }
    foreach ($specs as $spec) {
        foreach ($spec['tpl'] as $k) {
            $keys[] = array('key' => $k, 'type' => strtolower($spec['type']));
        }
    }
    $host = preg_replace('~^www\.~i', '', (string) wp_parse_url(home_url(), PHP_URL_HOST));
    return 'https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=' . rawurlencode(wp_json_encode($keys))
        . '&accountId=' . rawurlencode('*') . '&zoneId=all&name=' . rawurlencode('SiteHızı Kale - ' . $host);
}

/**
 * Bir yoklama sonucunu true (izin var) / false (izin yok) / null (anlaşılamadı)
 * olarak yorumlar. "could not find entrypoint" = izin var, kural yok.
 */
function ghkale_cf_permission_result($r) {
    if (!empty($r['ok'])) {
        return true;
    }
    $err = (string) ($r['error'] ?? '');
    if (stripos($err, 'could not find entrypoint') !== false) {
        return true;
    }
    if ((int) ($r['code'] ?? 0) === 403 || preg_match('~auth|permission|not entitled|unauthori~i', $err)) {
        return false;
    }
    return null;
}

/** Tüm izinleri yoklar, sonucu saklar: array(key => true|false|null). */
function ghkale_cf_check_permissions($token = null, $zone_id = null) {
    $token = $token ?: ghkale_cf_get_token();
    $zone_id = $zone_id ?: ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array();
    }
    $out = array();
    foreach (ghkale_cf_permission_specs() as $key => $spec) {
        if ($spec['probe'] === 'graphql') {
            $r = ghkale_cf_graphql($token, 'query ($zone: String!, $since: Time!) { viewer { zones(filter: {zoneTag: $zone}) { httpRequests1hGroups(limit: 1, filter: {datetime_geq: $since}) { sum { requests } } } } }',
                array('zone' => $zone_id, 'since' => gmdate('Y-m-d\TH:00:00\Z', time() - HOUR_IN_SECONDS)));
        } else {
            $r = ghkale_cf_api_request($spec['probe'][0], str_replace('{zone}', $zone_id, $spec['probe'][1]), $token);
        }
        $out[$key] = ghkale_cf_permission_result($r);
    }
    update_option('ghkale_cf_permissions', array('checked_at' => time(), 'result' => $out, 'optional' => ghkale_cf_check_optional_permissions($token, $zone_id)), false);
    return $out;
}

function ghkale_cf_last_permissions() {
    $p = get_option('ghkale_cf_permissions', array());
    return is_array($p) && isset($p['result']) ? $p : null;
}

/** Eksik izinlerin okunur adları: array('Zone → DNS: Read', ...). */
function ghkale_cf_missing_permission_labels($result) {
    $specs = ghkale_cf_permission_specs();
    $out = array();
    foreach ((array) $result as $key => $ok) {
        if ($ok === false && isset($specs[$key])) {
            $out[$key] = 'Zone → ' . $specs[$key]['label'] . ': ' . $specs[$key]['type'];
        }
    }
    return $out;
}
