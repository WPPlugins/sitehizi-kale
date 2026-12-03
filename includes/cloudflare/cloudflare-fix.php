<?php
/**
 * Cloudflare Guard — Aşama 3: [Düzelt] butonları. Her düzeltme, ilgili
 * Cloudflare API çağrısını yapar ve önce/sonra değerini
 * wp_sitehizi_cf_audit_log tablosuna yazar. DNS proxy, origin IP ve
 * önbellek senkronizasyonu için ASLA otomatik düzeltme yapılmaz (brief'in
 * kendi kuralı — DNS değişikliği riskli, otomatik yapılmaz).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CF_AUDIT_LOG_TABLE', 'sitehizi_cf_audit_log');

function ghkale_cf_audit_log_table_name() {
    global $wpdb;
    return $wpdb->prefix . GHKALE_CF_AUDIT_LOG_TABLE;
}

function ghkale_cf_audit_install_table() {
    global $wpdb;
    $table = ghkale_cf_audit_log_table_name();
    $charset_collate = $wpdb->get_charset_collate();
    $sql = "CREATE TABLE {$table} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        check_key VARCHAR(64) NOT NULL,
        before_value VARCHAR(255) NULL,
        after_value VARCHAR(255) NULL,
        success TINYINT(1) NOT NULL DEFAULT 0,
        note TEXT NULL,
        created DATETIME NOT NULL,
        PRIMARY KEY (id)
    ) {$charset_collate};";
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    dbDelta($sql);
}

function ghkale_cf_log_fix($check_key, $before, $after, $success, $note = '') {
    global $wpdb;
    $wpdb->insert(ghkale_cf_audit_log_table_name(), array(
        'check_key' => $check_key,
        'before_value' => is_scalar($before) ? (string) $before : wp_json_encode($before),
        'after_value' => is_scalar($after) ? (string) $after : wp_json_encode($after),
        'success' => $success ? 1 : 0,
        'note' => $note,
        'created' => current_time('mysql'),
    ));
}

/** Basit "değeri şuna eşitle" tipi düzeltmeler — ssl/https/dev-mode/security-level. Bot Fight Mode zone ayarı olmadığı için ayrı dalda. */
function ghkale_cf_simple_fix_map() {
    return array(
        'ssl' => array('setting' => 'ssl', 'value' => 'strict'),
        'https_redirect' => array('setting' => 'always_use_https', 'value' => 'on'),
        'dev_mode' => array('setting' => 'development_mode', 'value' => 'off'),
        'security_level' => array('setting' => 'security_level', 'value' => 'medium'),
    );
}

define('GHKALE_CF_RATE_LIMIT_DESC', 'SiteHızı Kale — Giriş ve XML-RPC Hız Sınırı');

/**
 * wp-login.php ve xmlrpc.php için TEK bir hız sınırı kuralı (yeni nesil
 * http_ratelimit fazı). Tek kural çünkü ücretsiz plan yalnızca 1 hız
 * sınırı kuralına izin veriyor -- iki ayrı kural ücretsiz planda ikincisinde
 * patlardı. Değerler de ücretsiz planın sınırlarına göre (10 sn sayım
 * penceresi, 10 sn engel); her planda çalışır.
 *
 * Eylem bilerek "block": XML-RPC istemcileri (Jetpack, mobil uygulama)
 * challenge çözemez. 10 sn içinde 5 istek gerçek bir kullanıcı için fazla
 * (giriş = 1 GET + 1 POST), kaba kuvvet botu için çok az.
 *
 * Müşterinin kendi kuralları dokunulmadan korunur, yalnız bizim kuralımız
 * (description ile tanınır) çıkarılıp yeniden eklenir.
 */
function ghkale_cf_rate_limit_expression() {
    $base = rtrim((string) wp_parse_url(site_url(), PHP_URL_PATH), '/');
    return 'http.request.uri.path in {"' . $base . '/wp-login.php" "' . $base . '/xmlrpc.php"}';
}

function ghkale_cf_rate_limit_apply($token, $zone_id) {
    $existing = ghkale_cf_get_rate_limit_rules($token, $zone_id);
    if (!$existing['ok'] && !$existing['not_found']) {
        return array('ok' => false, 'error' => $existing['error'], 'code' => $existing['code']);
    }
    $rules = array_values(array_filter($existing['rules'], function ($r) {
        return !ghkale_cf_desc_is($r['description'] ?? '', GHKALE_CF_RATE_LIMIT_DESC);
    }));
    $rules[] = array(
        'action' => 'block',
        'expression' => ghkale_cf_rate_limit_expression(),
        'description' => GHKALE_CF_RATE_LIMIT_DESC,
        'ratelimit' => array(
            'characteristics' => array('cf.colo.id', 'ip.src'),
            'period' => 10,
            'requests_per_period' => 5,
            'mitigation_timeout' => 10,
        ),
    );
    return ghkale_cf_api_request('PUT', "/zones/{$zone_id}/rulesets/phases/http_ratelimit/entrypoint", $token, array('rules' => $rules));
}

/**
 * Bir denetim satırını düzeltir. Her zaman önce/sonra değerini loglar
 * (başarısız olsa bile — o zaman "sonra" = hata mesajı). DNS/Origin
 * IP/önbellek gibi info_only satırlar için çağrılmamalı — çağrılırsa
 * bilerek desteklenmeyen olarak reddedilir.
 */
function ghkale_cf_apply_fix($check_key) {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return new WP_Error('ghkale_cf_not_connected', 'Cloudflare bağlı değil.');
    }

    $simple = ghkale_cf_simple_fix_map();

    // Strict zone'daki tüm turuncu adlara uygulanır: önce bozulacak ad var mı bak.
    if ($check_key === 'ssl' && function_exists('ghkale_cf_strict_precheck')) {
        $pc = ghkale_cf_strict_precheck();
        if (empty($pc['ok'])) {
            $msg = ghkale_cf_strict_precheck_message($pc);
            ghkale_cf_log_fix('ssl', null, null, false, $msg);
            return new WP_Error('ghkale_cf_strict_blocked', $msg);
        }
    }

    if (isset($simple[$check_key])) {
        $def = $simple[$check_key];
        $before = ghkale_cf_zone_setting($token, $zone_id, $def['setting']);
        $r = ghkale_cf_zone_setting_set($token, $zone_id, $def['setting'], $def['value']);
        if (!$r['ok']) {
            ghkale_cf_log_fix($check_key, $before, null, false, $r['error']);
            return new WP_Error('ghkale_cf_fix_failed', 'Cloudflare\'de değiştirilemedi: ' . $r['error']);
        }
        $after = $r['result']['value'] ?? $def['value'];
        ghkale_cf_log_fix($check_key, $before, $after, true);
        return array('ok' => true, 'before' => $before, 'after' => $after);
    }

    if ($check_key === 'login_rate_limit' || $check_key === 'xmlrpc_rate_limit') {
        $path = $check_key === 'login_rate_limit' ? 'wp-login.php' : 'xmlrpc.php';
        if (ghkale_cf_has_rate_limit_for_path($token, $zone_id, $path) === true) {
            ghkale_cf_log_fix($check_key, 'açık', 'açık', true, 'Zaten mevcut bir kuralla eşleşti, yeni kural oluşturulmadı.');
            return array('ok' => true, 'already_exists' => true);
        }

        // Tek kural iki yolu birden kapsar -- biri düzeltilince diğeri de açık olur.
        $r = ghkale_cf_rate_limit_apply($token, $zone_id);
        if (!$r['ok']) {
            ghkale_cf_log_fix($check_key, 'kapalı', null, false, $r['error']);
            $hint = '';
            if (isset($r['code']) && (int) $r['code'] === 403) {
                $hint = ' (Token\'da "Zone → WAF: Edit" izni eksik olabilir.)';
            } elseif (stripos($r['error'], 'exceed') !== false) {
                $hint = ' (Cloudflare planınızdaki hız sınırı kuralı hakkı dolu olabilir; ücretsiz planda 1 kural var.)';
            }
            return new WP_Error('ghkale_cf_fix_failed', 'Hız sınırı kuralı oluşturulamadı: ' . $r['error'] . $hint);
        }
        ghkale_cf_log_fix($check_key, 'kapalı', 'açık', true, 'wp-login.php ve xmlrpc.php tek kuralla korunuyor.');
        return array('ok' => true);
    }

    if ($check_key === 'bot_fight_mode') {
        $before = ghkale_cf_bot_fight_mode($token, $zone_id);
        $r = ghkale_cf_api_request('PUT', "/zones/{$zone_id}/bot_management", $token, array('fight_mode' => true));
        if (!$r['ok']) {
            ghkale_cf_log_fix($check_key, $before, null, false, $r['error']);
            $hint = (isset($r['code']) && (int) $r['code'] === 403) ? ' (Token\'da "Zone → Bot Management: Edit" izni eksik olabilir.)' : '';
            return new WP_Error('ghkale_cf_fix_failed', 'Bot Mücadele Modu açılamadı: ' . $r['error'] . $hint);
        }
        $after = !empty($r['result']['fight_mode']) ? 'on' : 'off';
        ghkale_cf_log_fix($check_key, $before, $after, true);
        return array('ok' => true, 'before' => $before, 'after' => $after);
    }

    if ($check_key === 'managed_waf') {
        $r = ghkale_cf_enable_free_managed_waf($token, $zone_id);
        if (!$r['ok']) {
            ghkale_cf_log_fix($check_key, 'kapalı', null, false, $r['error']);
            return new WP_Error('ghkale_cf_fix_failed', 'Yönetilen WAF etkinleştirilemedi: ' . $r['error']);
        }
        if (!empty($r['already_exists'])) {
            ghkale_cf_log_fix($check_key, 'açık', 'açık', true, 'Zaten etkindi, tekrar eklenmedi.');
            return array('ok' => true, 'already_exists' => true);
        }
        ghkale_cf_log_fix($check_key, 'kapalı', 'açık', true);
        return array('ok' => true);
    }

    if ($check_key === 'country_gate') {
        $country = ghkale_cf_country_gate_country();
        $r = ghkale_cf_country_gate_apply($token, $zone_id, $country);
        if (!$r['ok']) {
            ghkale_cf_log_fix($check_key, 'kapalı', null, false, $r['error']);
            return new WP_Error('ghkale_cf_fix_failed', 'Ülke bazlı koruma kurulamadı: ' . $r['error']);
        }
        ghkale_cf_log_fix($check_key, 'kapalı', "açık ({$country})", true);
        return array('ok' => true);
    }

    return new WP_Error('ghkale_cf_fix_unsupported', 'Bu ayar için otomatik düzeltme desteklenmiyor.');
}

/**
 * Cloudflare Yönetilen WAF (Aşama 6, 2026-08-28) -- Wordfence'in ücretsiz
 * sürümünde bile bulunan, GüvenHızI'da eksik olan "gerçek zamanlı, istek
 * WordPress'e ulaşmadan engelleyen" katmanı kapatmak için. "Cloudflare
 * Managed Free Ruleset"i (ücretsiz planda dahi mevcut, Cloudflare'in kendi
 * güvenlik ekibinin tuttuğu, düşük yanlış-pozitifli standart kural seti)
 * zone'un http_request_firewall_managed fazına dağıtır.
 *
 * Ruleset ID'si BİLEREK sabit kodlanmadı -- Cloudflare'in resmi
 * dokümantasyonu bu ID'yi netleştirmiyordu (sadece Pro+'a özel "Cloudflare
 * Managed Ruleset"in ID'sini örnek veriyordu), bu yüzden her zaman API'den
 * taze okunuyor: zone'un mevcut ruleset listesinde kind=managed,
 * phase=http_request_firewall_managed VE adında "free" geçen kayıt aranır.
 * Gerçek bir zone'a (sitehizi.com, 2026-08-28) karşı doğrulandı: bu
 * eşleştirme "Cloudflare Managed Free Ruleset" kaydını doğru buluyor.
 */
function ghkale_cf_find_free_managed_ruleset($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets", $token);
    if (!$r['ok']) {
        return null;
    }
    foreach ((array) $r['result'] as $rs) {
        if (($rs['kind'] ?? '') === 'managed'
            && ($rs['phase'] ?? '') === 'http_request_firewall_managed'
            && stripos($rs['name'] ?? '', 'free') !== false) {
            return $rs['id'];
        }
    }
    return null;
}

/**
 * Zone'da hiç yönetilen WAF dağıtılmamışsa Cloudflare "could not find
 * entrypoint ruleset" hatası (kod 10003) döner -- bu BİLİNMEYEN bir hata
 * değil, kesin/net "kapalı" durumu (gerçek bir zone'da doğrulandı). Başka
 * bir hata (izin/ağ) olursa null (bilinmiyor) dönülür.
 */
function ghkale_cf_managed_waf_status($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint", $token);
    if (!$r['ok']) {
        if (stripos($r['error'] ?? '', 'could not find entrypoint') !== false) {
            return false;
        }
        return null;
    }
    foreach ((array) ($r['result']['rules'] ?? array()) as $rule) {
        if (($rule['action'] ?? '') === 'execute' && empty($rule['disabled'])) {
            return true;
        }
    }
    return false;
}

/**
 * Entrypoint'i PUT ile yazar -- bu, "hiç yoksa oluştur, varsa güncelle"
 * anlamına geliyor (gerçek testte ikisi de doğrulandı). Zaten BAŞKA
 * (bu fonksiyonun eklemediği) kurallar varsa PUT tüm listeyi değiştirdiği
 * için önce mevcut kurallar okunup korunuyor, üzerine SADECE yeni execute
 * kuralı ekleniyor.
 */
function ghkale_cf_enable_free_managed_waf($token, $zone_id) {
    if (ghkale_cf_managed_waf_status($token, $zone_id) === true) {
        return array('ok' => true, 'already_exists' => true);
    }
    $ruleset_id = ghkale_cf_find_free_managed_ruleset($token, $zone_id);
    if ($ruleset_id === null) {
        return array('ok' => false, 'error' => 'Bu zone için etkinleştirilebilir bir Cloudflare yönetilen kural seti bulunamadı.');
    }

    $existing = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint", $token);
    $rules = ($existing['ok'] && !empty($existing['result']['rules'])) ? $existing['result']['rules'] : array();
    $rules[] = array(
        'action' => 'execute',
        'action_parameters' => array('id' => $ruleset_id),
        'expression' => 'true',
        'description' => 'SiteHızı Kale — Cloudflare yönetilen WAF kuralları',
    );

    return ghkale_cf_api_request('PUT', "/zones/{$zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint", $token, array('rules' => $rules));
}
