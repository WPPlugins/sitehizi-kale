<?php
/**
 * Cloudflare Guard beyin fırtınasının 4. maddesi (basit versiyon): "Ülke
 * bazlı erişim / wp-admin koruması". Seçilen ülke kodu (varsayılan TR)
 * dışından gelen wp-login.php/wp-admin isteklerine Cloudflare WAF Custom
 * Rules üzerinden "managed_challenge" (doğrulama ekranı) gösterir.
 *
 * BİLEREK sert "block" DEĞİL, "managed_challenge": bu istek WordPress'e
 * hiç ulaşmadan Cloudflare edge'inde uygulanan bir kural, yani bugüne
 * kadarki hiçbir kaçış yolu (WP-CLI, kurtarma kapısı, kendi-IP koruması)
 * buraya erişemiyor -- meşru bir kullanıcı (site sahibi yurt dışındayken
 * dahil) doğrulamayı geçip girebilir, sadece bot/otomatik saldırı
 * geçemez. Kullanıcıyla netleştirilmiş, bilinçli bir güvenlik tercihi
 * (sert "block" seçeneği de değerlendirildi, kendi-kendini-kilitleme
 * riski nedeniyle reddedildi).
 *
 * Managed WAF'ın (cloudflare-fix.php, ghkale_cf_enable_free_managed_waf)
 * "entrypoint'i PUT ile oku-değiştir-yaz" desenini birebir izler, ama
 * http_request_firewall_managed yerine http_request_firewall_custom
 * fazını kullanır -- WAF Custom Rules'un canlı olduğu faz budur.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CF_COUNTRY_GATE_DESC', 'SiteHızı Kale — Ülke Bazlı Giriş Koruması');

function ghkale_cf_country_gate_country() {
    $code = strtoupper(trim((string) get_option('ghkale_cf_country_gate_country', 'TR')));
    return preg_match('/^[A-Z]{2}$/', $code) ? $code : 'TR';
}

function ghkale_cf_country_gate_set_country($code) {
    $code = strtoupper(trim((string) $code));
    if (!preg_match('/^[A-Z]{2}$/', $code)) {
        return false;
    }
    update_option('ghkale_cf_country_gate_country', $code, false);
    return true;
}

/**
 * 0.9.99: admin-ajax.php ve admin-post.php hariç (ön yüzdeki sepet, form ve
 * arka plan görevleri bunları kullanır; yurt dışı ziyaretçinin formu ya da
 * WordPress'in kendi arka plan isteği doğrulamaya takılıp bozuluyordu) ve
 * sunucunun kendi IP'si hariç. 15.11.2026 sitehizi.com: en çok istek atan
 * adres sunucunun kendisiydi (Almanya), admin-ajax günde 369 istek.
 */
function ghkale_cf_country_gate_expression($country, $server_ip = null) {
    $expr = '(http.request.uri.path contains "wp-login.php" or (http.request.uri.path contains "/wp-admin"'
        . ' and not http.request.uri.path contains "/wp-admin/admin-ajax.php"'
        . ' and not http.request.uri.path contains "/wp-admin/admin-post.php"))'
        . ' and ip.geoip.country ne "' . $country . '"';
    if ($server_ip && filter_var($server_ip, FILTER_VALIDATE_IP)) {
        $expr .= ' and ip.src ne ' . $server_ip;
    }
    return $expr;
}

/** Sunucunun Cloudflare'in gördüğü dış IP'si (1 gün saklanır). */
function ghkale_cf_country_gate_server_ip() {
    $ip = get_transient('ghkale_cf_server_ip');
    if ($ip === false) {
        $ip = function_exists('ghkale_cf_attack_server_ip') ? (string) ghkale_cf_attack_server_ip() : '';
        set_transient('ghkale_cf_server_ip', $ip, DAY_IN_SECONDS);
    }
    return $ip !== '' ? $ip : null;
}

/**
 * Önceki sürümlerin kurduğu kural (admin-ajax'ı ve sunucuyu da kapsayan)
 * bir kez yeni ifadeyle yeniden yazılır. Yönetim ekranı açılınca ya da
 * günlük denetimde; kural yoksa hiçbir şey yapmaz.
 */
function ghkale_cf_country_gate_migrate() {
    if ((int) get_option('ghkale_cf_cg_expr_ver') >= 2 || !ghkale_cf_connected() || ghkale_cf_token_broken()) {
        return;
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    $status = ghkale_cf_country_gate_status($token, $zone_id);
    if ($status === null) {
        return; // okunamadı, sonra yeniden dene
    }
    if ($status === true) {
        $r = ghkale_cf_country_gate_apply($token, $zone_id, ghkale_cf_country_gate_country());
        if (empty($r['ok'])) {
            return;
        }
    }
    update_option('ghkale_cf_cg_expr_ver', 2, false);
}
// admin_init anonim admin-ajax/admin-post isteklerinde de çalışır: yalnız
// yönetici ekranında dene, yoksa dışarıdan CF API'ye istek tetiklenebilir.
add_action('admin_init', function () {
    if (!wp_doing_ajax() && current_user_can('manage_options')) {
        ghkale_cf_country_gate_migrate();
    }
});
add_action('ghkale_cf_daily_audit_cron', 'ghkale_cf_country_gate_migrate', 5);

/**
 * Custom Rules (WAF) fazındaki TÜM aktif kuralları okur. Zone'da hiç
 * özel kural yoksa Cloudflare "could not find entrypoint" hatası verir --
 * bu BİLİNMEYEN değil, kesin "henüz hiç kural yok" durumu (managed_waf_
 * status'taki aynı ayrım).
 */
function ghkale_cf_country_gate_get_custom_rules($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint", $token);
    if (!$r['ok']) {
        return array(
            'ok' => false,
            'not_found' => stripos($r['error'] ?? '', 'could not find entrypoint') !== false,
            'error' => $r['error'] ?? '',
            'rules' => array(),
        );
    }
    return array('ok' => true, 'rules' => (array) ($r['result']['rules'] ?? array()));
}

function ghkale_cf_country_gate_status($token, $zone_id) {
    $r = ghkale_cf_country_gate_get_custom_rules($token, $zone_id);
    if (!$r['ok']) {
        return $r['not_found'] ? false : null;
    }
    foreach ($r['rules'] as $rule) {
        if (ghkale_cf_desc_is($rule['description'] ?? '', GHKALE_CF_COUNTRY_GATE_DESC) && empty($rule['disabled'])) {
            return true;
        }
    }
    return false;
}

/** Kendi kuralımızı listeden çıkarır -- müşterinin kendi eklediği DİĞER tüm özel kurallar dokunulmadan korunur. */
function ghkale_cf_country_gate_strip_own_rule($rules) {
    return array_values(array_filter($rules, function ($r) {
        return !ghkale_cf_desc_is($r['description'] ?? '', GHKALE_CF_COUNTRY_GATE_DESC);
    }));
}

/** Kural yoksa oluşturur, varsa (ör. ülke kodu değiştiyse) günceller -- eskisini çıkarıp yenisini ekleyerek. */
function ghkale_cf_country_gate_apply($token, $zone_id, $country) {
    $existing = ghkale_cf_country_gate_get_custom_rules($token, $zone_id);
    $rules = $existing['ok'] ? $existing['rules'] : array();
    $rules = ghkale_cf_country_gate_strip_own_rule($rules);
    $rules[] = array(
        'action' => 'managed_challenge',
        'expression' => ghkale_cf_country_gate_expression($country, ghkale_cf_country_gate_server_ip()),
        'description' => GHKALE_CF_COUNTRY_GATE_DESC,
    );
    return ghkale_cf_api_request('PUT', "/zones/{$zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint", $token, array('rules' => $rules));
}

function ghkale_cf_country_gate_remove($token, $zone_id) {
    $existing = ghkale_cf_country_gate_get_custom_rules($token, $zone_id);
    if (!$existing['ok']) {
        return $existing['not_found'] ? array('ok' => true, 'no_change' => true) : array('ok' => false, 'error' => $existing['error']);
    }
    $filtered = ghkale_cf_country_gate_strip_own_rule($existing['rules']);
    if (count($filtered) === count($existing['rules'])) {
        return array('ok' => true, 'no_change' => true);
    }
    return ghkale_cf_api_request('PUT', "/zones/{$zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint", $token, array('rules' => $filtered));
}
