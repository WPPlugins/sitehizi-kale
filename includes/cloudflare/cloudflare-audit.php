<?php
/**
 * Cloudflare Guard — Aşama 2: salt-okunur denetim motoru. Her kontrol
 * bağımsız çalışır; biri hata/timeout verirse SADECE o satır "bilinmiyor"
 * olur, tüm denetim çökmez (brief'in kendi güvenlik ilkesi: yanlış-pozitif
 * "kritik" göstermek, "bilinmiyor" göstermekten daha kötü).
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_cf_zone_setting($token, $zone_id, $setting) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/settings/{$setting}", $token);
    if (!$r['ok'] || !isset($r['result']['value'])) {
        return null;
    }
    return $r['result']['value'];
}

/**
 * Bot Fight Mode bir zone ayarı DEĞİL (/settings/bot_fight_mode → "Undefined
 * zone setting"); /bot_management uç noktasındaki fight_mode alanıdır ve
 * token'da "Bot Management" izni ister. 'on' / 'off' / null (okunamadı).
 */
function ghkale_cf_bot_fight_mode($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/bot_management", $token);
    if (!$r['ok'] || !isset($r['result']['fight_mode'])) {
        return null;
    }
    return $r['result']['fight_mode'] ? 'on' : 'off';
}

/**
 * Yeni nesil hız sınırı kuralları (http_ratelimit fazı). Eski /rate_limits
 * API'si Cloudflare tarafından kaldırıldı; eski kurallar bu faza taşındı,
 * bu yüzden tek kaynak burası. Zone'da hiç hız sınırı kuralı yoksa
 * Cloudflare "could not find entrypoint" döner -- bu bilinmiyor değil,
 * kesin "kural yok" durumu (country_gate'teki aynı ayrım).
 */
function ghkale_cf_get_rate_limit_rules($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/http_ratelimit/entrypoint", $token);
    if (!$r['ok']) {
        return array(
            'ok' => false,
            'not_found' => stripos($r['error'] ?? '', 'could not find entrypoint') !== false,
            'error' => $r['error'] ?? '',
            'code' => $r['code'] ?? null,
            'rules' => array(),
        );
    }
    return array('ok' => true, 'rules' => (array) ($r['result']['rules'] ?? array()));
}

/** Verilen path'i hedefleyen etkin bir hız sınırı kuralı var mı. Okunamazsa (izin/plan) "bilinmiyor" (null) döner. */
function ghkale_cf_has_rate_limit_for_path($token, $zone_id, $path_needle) {
    $r = ghkale_cf_get_rate_limit_rules($token, $zone_id);
    if (!$r['ok']) {
        return $r['not_found'] ? false : null;
    }
    foreach ($r['rules'] as $rule) {
        if (empty($rule['disabled']) && stripos($rule['expression'] ?? '', $path_needle) !== false) {
            return true;
        }
    }
    return false;
}

function ghkale_cf_dns_proxied($token, $zone_id, $domain) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?name=" . rawurlencode($domain) . "&per_page=5", $token);
    if (!$r['ok'] || empty($r['result'])) {
        return null;
    }
    foreach ((array) $r['result'] as $record) {
        if (in_array($record['type'] ?? '', array('A', 'AAAA', 'CNAME'), true)) {
            return (bool) ($record['proxied'] ?? false);
        }
    }
    return null;
}

/**
 * LiteSpeed Cache aktifse kendi CDN/Cloudflare alanının dolu olup
 * olmadığına bakar -- SADECE OKUMA, Cloudflare API'siyle ilgisi yok.
 * Diğer önbellek eklentileri (WP Rocket, W3TC) için henüz eklenmedi.
 */
function ghkale_cf_check_cache_sync() {
    // is_plugin_active() sadece wp-admin baglaminda otomatik yuklu -- bu
    // fonksiyon WP-Cron'dan da cagrilabildigi icin (ghkale_cf_daily_audit_cron)
    // burada acikca require ediliyor.
    if (!function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    if (!is_plugin_active('litespeed-cache/litespeed-cache.php') && !defined('LSCWP_V')) {
        return array('status' => 'unknown', 'note' => 'Bilinen bir önbellek eklentisi (LiteSpeed Cache) aktif değil.');
    }
    // LiteSpeed Cache 3.0+ her ayarı ayrı option'da tutar (litespeed.conf.*);
    // eski sürümler tek dizi (litespeed-cache-conf). İkisi de denenir.
    $conf = get_option('litespeed-cache-conf');
    if (get_option('litespeed.conf.cdn-cloudflare', null) !== null) {
        $configured = (bool) get_option('litespeed.conf.cdn-cloudflare') && get_option('litespeed.conf.cdn-cloudflare_key', '') !== '';
    } elseif (is_array($conf)) {
        $configured = !empty($conf['cdn-cloudflare-email']) && !empty($conf['cdn-cloudflare-key']);
    } else {
        return array('status' => 'unknown', 'note' => 'LiteSpeed Cache ayarları okunamadı.');
    }
    if (!$configured) {
        // Bağlantı yalnızca Cloudflare sayfaları (HTML) da önbelleğe alıyorsa
        // gerekir; varsayılan Cloudflare yalnız statik dosyaları önbellekler
        // (sürümlü adresler, eskime sorunu yok). Ana sayfa DYNAMIC/BYPASS
        // dönüyorsa uyarı yanlış alarm olur.
        $r = wp_remote_get(home_url('/'), array('timeout' => 10, 'redirection' => 2));
        $cf_status = is_wp_error($r) ? '' : strtoupper((string) wp_remote_retrieve_header($r, 'cf-cache-status'));
        if (in_array($cf_status, array('DYNAMIC', 'BYPASS'), true)) {
            return array('status' => 'not_needed', 'note' => 'Cloudflare sayfaları önbelleğe almıyor (yalnızca resim, CSS, JS); sayfa önbelleği LiteSpeed\'te. Ek bağlantı gerekmez.');
        }
    }
    return array(
        'status' => $configured ? 'on' : 'off',
        'note' => $configured
            ? ''
            : 'Cloudflare sayfaları da önbelleğe alıyor. LiteSpeed Cache → CDN → Cloudflare bölümünü açıp API token girin; yoksa içerik güncellenince Cloudflare bir süre eski sayfayı gösterebilir.',
    );
}

/**
 * Tum denetimi calistirip sonucu (kontrol basina status: on/off/unknown)
 * doner VE ghkale_cf_audit_result option'ina onbelleklenir. status yorumu
 * kontrole gore degisir (bazilarinda "on"=iyi, Gelistirici Modu'nda
 * "off"=iyi) -- bu yuzden 'good' alani ayrica hesaplanip UI'a verilir.
 */
function ghkale_cf_run_audit() {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();

    if (!$token || !$zone_id) {
        return new WP_Error('ghkale_cf_not_connected', 'Cloudflare bağlı değil.');
    }

    $domain = preg_replace('~^www\.~i', '', wp_parse_url(home_url(), PHP_URL_HOST));

    $checks = array();

    $ssl = ghkale_cf_zone_setting($token, $zone_id, 'ssl');
    $checks['ssl'] = array(
        'label' => 'SSL/TLS Modu',
        'desc' => 'Full (strict) olmalı, aksi halde sertifika sahteciliğine açık kapı bırakır.',
        'raw' => $ssl,
        'good' => $ssl === 'strict',
        'status_label' => $ssl === null ? 'bilinmiyor' : ($ssl === 'strict' ? 'Full (strict)' : ucfirst($ssl)),
    );
    // 0.9.100: strict bir adresi bozacaksa "tek tıkla düzelt" değil, hazırlık gerekir.
    if ($ssl !== null && $ssl !== 'strict' && function_exists('ghkale_cf_strict_precheck')) {
        $pc = ghkale_cf_strict_precheck();
        if (empty($pc['ok'])) {
            $checks['ssl']['strict_blocked'] = true;
            $checks['ssl']['note'] = !empty($pc['error'])
                ? $pc['error']
                : sprintf('Şu an Full (şifreli). Full (strict) açılmadan önce %d adresin hazırlanması gerekiyor; ne yapılacağı aşağıda.', count($pc['bad']));
        }
    }

    $https = ghkale_cf_zone_setting($token, $zone_id, 'always_use_https');
    $checks['https_redirect'] = array(
        'label' => 'HTTPS Yönlendirme',
        'desc' => 'Tüm istekleri HTTPS\'e yönlendirir.',
        'raw' => $https,
        'good' => $https === 'on',
        'status_label' => $https === null ? 'bilinmiyor' : ($https === 'on' ? 'Açık' : 'Kapalı'),
    );

    $devmode = ghkale_cf_zone_setting($token, $zone_id, 'development_mode');
    $checks['dev_mode'] = array(
        'label' => 'Geliştirici Modu',
        'desc' => 'Açık kalması önbelleği devre dışı bırakır, performansı düşürür.',
        'raw' => $devmode,
        'good' => $devmode === 'off', // TERS: kapali olmasi iyi
        'status_label' => $devmode === null ? 'bilinmiyor' : ($devmode === 'off' ? 'Kapalı (iyi)' : 'Açık'),
    );

    $seclevel = ghkale_cf_zone_setting($token, $zone_id, 'security_level');
    $seclevel_rank = array('off' => 0, 'essentially_off' => 1, 'low' => 2, 'medium' => 3, 'high' => 4, 'under_attack' => 5);
    $seclevel_good = $seclevel !== null && ($seclevel_rank[$seclevel] ?? 0) >= 3;
    $checks['security_level'] = array(
        'label' => 'Güvenlik Seviyesi',
        'desc' => 'Medium veya üstü olmalı.',
        'raw' => $seclevel,
        'good' => $seclevel_good,
        'status_label' => $seclevel === null ? 'bilinmiyor' : $seclevel,
    );

    $botfight = ghkale_cf_bot_fight_mode($token, $zone_id);
    $checks['bot_fight_mode'] = array(
        'label' => 'Bot Mücadele Modu',
        'desc' => 'Otomatik bot trafiğini azaltır.',
        'raw' => $botfight,
        'good' => $botfight === 'on',
        'status_label' => $botfight === null ? 'bilinmiyor' : ($botfight === 'on' ? 'Açık' : 'Kapalı'),
    );

    $login_rl = ghkale_cf_has_rate_limit_for_path($token, $zone_id, 'wp-login.php');
    $checks['login_rate_limit'] = array(
        'label' => 'Giriş Sayfası Hız Sınırı',
        'desc' => '/wp-login.php için istek sınırı tanımlı mı.',
        'raw' => $login_rl,
        'good' => $login_rl === true,
        'status_label' => $login_rl === null ? 'bilinmiyor' : ($login_rl ? 'Açık' : 'Kapalı'),
    );

    $xmlrpc_rl = ghkale_cf_has_rate_limit_for_path($token, $zone_id, 'xmlrpc.php');
    $checks['xmlrpc_rate_limit'] = array(
        'label' => 'XML-RPC Hız Sınırı',
        'desc' => '/xmlrpc.php için istek sınırı tanımlı mı.',
        'raw' => $xmlrpc_rl,
        'good' => $xmlrpc_rl === true,
        'status_label' => $xmlrpc_rl === null ? 'bilinmiyor' : ($xmlrpc_rl ? 'Açık' : 'Kapalı'),
    );

    $managed_waf = ghkale_cf_managed_waf_status($token, $zone_id);
    $checks['managed_waf'] = array(
        'label' => 'Yönetilen WAF (Gerçek Zamanlı Engelleme)',
        'desc' => 'Cloudflare\'in kendi yönetilen kural seti (ücretsiz planda dahi mevcut) — istek WordPress\'e hiç ulaşmadan bilinen saldırı kalıplarını engeller.',
        'raw' => $managed_waf,
        'good' => $managed_waf === true,
        'status_label' => $managed_waf === null ? 'bilinmiyor' : ($managed_waf ? 'Açık' : 'Kapalı'),
    );

    $country = ghkale_cf_country_gate_country();
    $country_gate = ghkale_cf_country_gate_status($token, $zone_id);
    $checks['country_gate'] = array(
        'label' => 'Ülke Bazlı Giriş Koruması',
        'desc' => "Sadece {$country} dışından gelen wp-login.php/wp-admin isteklerine Cloudflare'in doğrulama ekranını (Managed Challenge) gösterir — doğru parolayı engellemez, sadece bot/otomatik saldırıyı yavaşlatır.",
        'raw' => $country_gate,
        'good' => $country_gate,
        'status_label' => $country_gate === null ? 'bilinmiyor' : ($country_gate ? "Açık ({$country})" : 'Kapalı'),
    );

    $cache_rules = ghkale_cf_check_cache_rules($token, $zone_id);
    $checks['cache_rules'] = array(
        'label' => 'Önbellek Kuralları (Cache Poisoning)',
        'desc' => 'wp-admin/wp-login.php gibi oturumlu sayfaları da önbelleğe alabilecek geniş kapsamlı bir kural var mı.',
        'raw' => $cache_rules['good'],
        'good' => $cache_rules['good'],
        'status_label' => $cache_rules['status_label'],
        'note' => $cache_rules['note'],
        'info_only' => true,
    );

    $proxied = ghkale_cf_dns_proxied($token, $zone_id, $domain);
    $checks['dns_proxy'] = array(
        'label' => 'DNS Proxy Durumu',
        'desc' => 'Ana domain/www Cloudflare üzerinden (turuncu bulut) geçiyor mu.',
        'raw' => $proxied,
        'good' => $proxied === true,
        'status_label' => $proxied === null ? 'bilinmiyor' : ($proxied ? 'Açık' : 'Kapalı'),
        'info_only' => true,
    );

    // Bu kontrol kendi ayrı günlük cron'unda (crt.sh + DoH taraması yavaş
    // olabilir) çalışıp ghkale_cf_origin_check_result'a önbelleklenir -- burada
    // sadece en son sonuç okunur, ağ çağrısı yapılmaz.
    $origin = ghkale_cf_last_origin_check();
    if ($origin === null) {
        $checks['origin_ip'] = array(
            'label' => 'Gerçek Sunucu IP\'si',
            'desc' => 'Sunucunun gerçek IP\'si Cloudflare atlanarak erişilebiliyor mu.',
            'raw' => null,
            'good' => null,
            'status_label' => 'henüz taranmadı',
            'note' => 'Günlük arka plan taraması ilk çalıştığında burada görünecek, veya "Origin IP Tara" ile hemen başlatın.',
            'info_only' => true,
        );
    } else {
        $checks['origin_ip'] = array(
            'label' => 'Gerçek Sunucu IP\'si',
            'desc' => 'Sunucunun gerçek IP\'si Cloudflare atlanarak erişilebiliyor mu.',
            'raw' => $origin['good'],
            'good' => $origin['good'],
            'status_label' => $origin['status_label'],
            'note' => $origin['note'],
            'info_only' => true,
        );
    }

    // Bu 3 kontrol de origin_ip gibi kendi ayrı günlük cron'unda (DoH sorguları,
    // özellikle DKIM'in birden fazla seçici denemesi, yavaş olabilir) çalışıp
    // ghkale_cf_email_security_result'a önbelleklenir -- burada sadece okunur.
    $email = ghkale_cf_last_email_security_check();
    if ($email === null) {
        $email_placeholder = array('good' => null, 'status_label' => 'henüz taranmadı', 'note' => 'Günlük arka plan taraması ilk çalıştığında burada görünecek, veya "E-posta Güvenliğini Tara" ile hemen başlatın.');
        $checks['spf'] = array('label' => 'SPF Kaydı', 'desc' => 'Domain adına sahte mail gönderimini zorlaştırır.') + $email_placeholder + array('info_only' => true);
        $checks['dmarc'] = array('label' => 'DMARC Kaydı', 'desc' => 'Sahte/phishing maillerin nasıl işleneceğini belirtir.') + $email_placeholder + array('info_only' => true);
        $checks['dkim'] = array('label' => 'DKIM İmzası', 'desc' => 'Mail sağlayıcınızın giden mailleri kriptografik olarak imzalaması (kesin olmayan, bilinen seçicilerle sınırlı bir kontrol).') + $email_placeholder + array('info_only' => true);
    } else {
        $checks['spf'] = array('label' => 'SPF Kaydı', 'desc' => 'Domain adına sahte mail gönderimini zorlaştırır.') + $email['spf'] + array('info_only' => true);
        $checks['dmarc'] = array('label' => 'DMARC Kaydı', 'desc' => 'Sahte/phishing maillerin nasıl işleneceğini belirtir.') + $email['dmarc'] + array('info_only' => true);
        $checks['dkim'] = array('label' => 'DKIM İmzası', 'desc' => 'Mail sağlayıcınızın giden mailleri kriptografik olarak imzalaması (kesin olmayan, bilinen seçicilerle sınırlı bir kontrol).') + $email['dkim'] + array('info_only' => true);
    }

    $cache_sync = ghkale_cf_check_cache_sync();
    $checks['cache_sync'] = array(
        'label' => 'Önbellek Senkronizasyonu',
        'desc' => 'LiteSpeed Cache\'in kendi CDN/Cloudflare ayarında bağlantı yapılı mı — yapılı değilse içerik güncellendiğinde Cloudflare edge\'de eski sayfa kalabilir.',
        'raw' => $cache_sync['status'],
        'good' => in_array($cache_sync['status'], array('on', 'not_needed'), true),
        'status_label' => $cache_sync['status'] === 'unknown' ? 'bilinmiyor' : ($cache_sync['status'] === 'on' ? 'Ayarlı' : ($cache_sync['status'] === 'not_needed' ? 'Gerekmiyor' : 'Ayarlı değil')),
        'note' => $cache_sync['note'],
        'info_only' => true,
    );

    ghkale_cf_check_permissions($token, $zone_id);

    update_option('ghkale_cf_audit_result', $checks, false);
    update_option('ghkale_cf_audit_last_run', time(), false);

    return $checks;
}

function ghkale_cf_last_audit() {
    return get_option('ghkale_cf_audit_result', array());
}

function ghkale_cf_last_audit_time() {
    return (int) get_option('ghkale_cf_audit_last_run', 0);
}

add_action('ghkale_cf_daily_audit_cron', function () {
    if (ghkale_cf_connected() && !ghkale_cf_token_broken()) {
        ghkale_cf_run_audit();
    }
});
