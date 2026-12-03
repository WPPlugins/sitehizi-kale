<?php
/**
 * Cloudflare Guard — çekirdek: şifreleme + token/zone saklama + Cloudflare
 * API'ye doğrulama çağrısı. Token hiçbir merkezi sunucuya gönderilmiyor,
 * sadece bu sitenin kendi wp_options'ında (şifreli) tutuluyor -- bir
 * sitenin token'ı sızarsa diğer müşterileri etkilememesi için bilinçli
 * bir tasarım tercihi, değiştirilmemeli.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CF_API_BASE', 'https://api.cloudflare.com/client/v4');

/**
 * AES-256-CBC anahtarı sitenin kendi AUTH_KEY+SECURE_AUTH_KEY salt'larından
 * türetilir -- token hiçbir yerde ayrıca saklanmayan bir anahtarla şifrelenir.
 * Salt'lar değişirse (site taşınır, wp-config yeniden üretilirse) token
 * çözülemez hale gelir -- bilerek: bu durumda "yeniden bağlanın" gösterilir,
 * sessizce eski/yanlış bir token kullanılmaz.
 */
function ghkale_cf_encryption_key() {
    return hash('sha256', AUTH_KEY . SECURE_AUTH_KEY, true);
}

function ghkale_cf_encrypt($plain, $key = null) {
    $iv = random_bytes(16);
    $cipher = openssl_encrypt($plain, 'aes-256-cbc', $key !== null ? $key : ghkale_cf_encryption_key(), OPENSSL_RAW_DATA, $iv);
    if ($cipher === false) {
        return false;
    }
    return base64_encode($iv . $cipher);
}

function ghkale_cf_decrypt($encoded) {
    $raw = base64_decode((string) $encoded, true);
    if ($raw === false || strlen($raw) <= 16) {
        return null;
    }
    $iv = substr($raw, 0, 16);
    $cipher = substr($raw, 16);
    $plain = openssl_decrypt($cipher, 'aes-256-cbc', ghkale_cf_encryption_key(), OPENSSL_RAW_DATA, $iv);
    return $plain === false ? null : $plain;
}

/**
 * Kale'nin Cloudflare kurallarını açıklamasından tanır. 0.9.96'da açıklamalar
 * "SiteHızı Shield — …" yerine "SiteHızı Kale — …" oldu; müşterinin
 * Cloudflare'inde eski adla duran kurallar da Kale'nin sayılır (yoksa aynı
 * kural ikinci kez eklenirdi). Kural yeniden yazılınca yeni adı alır.
 */
function ghkale_cf_desc_is($actual, $desc) {
    $actual = (string) $actual;
    return $actual === $desc || $actual === str_replace('SiteHızı Kale', 'SiteHızı Shield', $desc);
}

function ghkale_cf_get_token() {
    $encrypted = get_option('ghkale_cf_token_encrypted', '');
    if (!$encrypted) {
        return null;
    }
    return ghkale_cf_decrypt($encrypted);
}

function ghkale_cf_zone_id() {
    return get_option('ghkale_cf_zone_id', '');
}

function ghkale_cf_connected() {
    return (bool) get_option('ghkale_cf_token_encrypted', '');
}

/** Token, salt degisikligi yuzunden cozulemez hale geldiyse -- "baglandi" gorunur ama gercekte kullanilamaz. */
function ghkale_cf_token_broken() {
    return ghkale_cf_connected() && ghkale_cf_get_token() === null;
}

function ghkale_cf_set_connection($token, $zone_id) {
    $encrypted = ghkale_cf_encrypt($token);
    if ($encrypted === false) {
        return false;
    }
    update_option('ghkale_cf_token_encrypted', $encrypted, false);
    update_option('ghkale_cf_zone_id', sanitize_text_field($zone_id), false);
    update_option('ghkale_cf_connected_since', time(), false);
    if (!wp_next_scheduled('ghkale_cf_daily_audit_cron')) {
        wp_schedule_event(time() + 5 * MINUTE_IN_SECONDS, 'daily', 'ghkale_cf_daily_audit_cron');
    }
    if (!wp_next_scheduled('ghkale_cf_daily_origin_check_cron')) {
        // Ana denetimden kasten farklı bir zamanda -- crt.sh/DoH sorguları
        // yavaş olabilir, ikisi ayni anda tetiklenmesin diye 15dk offset.
        wp_schedule_event(time() + 15 * MINUTE_IN_SECONDS, 'daily', 'ghkale_cf_daily_origin_check_cron');
    }
    if (!wp_next_scheduled('ghkale_cf_daily_email_security_cron')) {
        // Origin IP taramasindan da ayri bir zamanda -- DKIM kontrolu birden
        // fazla secici adayini sirayla sorguladigi icin yavas olabilir, ikisi
        // ayni anda calisip birbirini yavaslatmasin diye 30dk offset.
        wp_schedule_event(time() + 30 * MINUTE_IN_SECONDS, 'daily', 'ghkale_cf_daily_email_security_cron');
    }
    return true;
}

function ghkale_cf_disconnect() {
    delete_option('ghkale_cf_token_encrypted');
    delete_option('ghkale_cf_zone_id');
    delete_option('ghkale_cf_connected_since');
    delete_option('ghkale_cf_audit_result');
    delete_option('ghkale_cf_audit_last_run');
    delete_option('ghkale_cf_origin_check_result');
    delete_option('ghkale_cf_email_security_result');
    $timestamp = wp_next_scheduled('ghkale_cf_daily_audit_cron');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'ghkale_cf_daily_audit_cron');
    }
    $timestamp2 = wp_next_scheduled('ghkale_cf_daily_origin_check_cron');
    if ($timestamp2) {
        wp_unschedule_event($timestamp2, 'ghkale_cf_daily_origin_check_cron');
    }
    $timestamp3 = wp_next_scheduled('ghkale_cf_daily_email_security_cron');
    if ($timestamp3) {
        wp_unschedule_event($timestamp3, 'ghkale_cf_daily_email_security_cron');
    }
}

/**
 * Cloudflare API'ye tek bir istek. Token asla hata mesajlarina/loglara
 * plaintext yazilmaz -- sadece HTTP kodu ve Cloudflare'in kendi
 * "errors" alani (token'in kendisini icermez) disariya sizar.
 */
function ghkale_cf_api_request($method, $path, $token, $body = null) {
    $args = array(
        'method' => $method,
        'timeout' => 15,
        'headers' => array(
            'Authorization' => 'Bearer ' . $token,
            'Content-Type' => 'application/json',
        ),
    );
    if ($body !== null) {
        $args['body'] = wp_json_encode($body);
    }

    $response = wp_remote_request(GHKALE_CF_API_BASE . $path, $args);
    if (is_wp_error($response)) {
        return array('ok' => false, 'error' => $response->get_error_message());
    }

    $code = wp_remote_retrieve_response_code($response);
    $payload = json_decode(wp_remote_retrieve_body($response), true);

    if (!is_array($payload)) {
        return array('ok' => false, 'error' => "Cloudflare API HTTP {$code} döndürdü (beklenmeyen yanıt).");
    }
    if (empty($payload['success'])) {
        $msg = !empty($payload['errors'][0]['message']) ? $payload['errors'][0]['message'] : "HTTP {$code}";
        return array('ok' => false, 'error' => $msg, 'code' => $code);
    }
    return array('ok' => true, 'result' => $payload['result'] ?? null, 'result_info' => $payload['result_info'] ?? null);
}

/**
 * Token'i dogrular VE gerekli izinlerin (Zone Settings Edit, Firewall
 * Services Edit, WAF Edit, Zone Read) var olup olmadigini kontrol eder.
 * Cloudflare'in /user/tokens/verify uc noktasi izin DETAYLARINI DONMEZ
 * (sadece "active" durumunu) -- bu yuzden izin varligini asil ihtiyac
 * duyulan bir okuma cagrisiyla (zone ayarlarini cekmeyi deneyerek)
 * dolayli olarak dogruluyoruz.
 */
function ghkale_cf_verify_token($token, $zone_id) {
    $verify = ghkale_cf_api_request('GET', '/user/tokens/verify', $token);
    if (!$verify['ok']) {
        return array('ok' => false, 'error' => 'Token doğrulanamadı: ' . $verify['error']);
    }
    if (empty($zone_id)) {
        return array('ok' => true, 'zone_checked' => false);
    }

    $settings = ghkale_cf_api_request('GET', "/zones/{$zone_id}/settings/ssl", $token);
    if (!$settings['ok']) {
        return array('ok' => false, 'error' => 'Bu token Zone Settings okuma izni içermiyor, veya Zone ID yanlış: ' . $settings['error']);
    }
    return array('ok' => true, 'zone_checked' => true);
}

/** Tek bir zone ayarını yazar (SSL modu, security level vb.) — PATCH /zones/{zone}/settings/{setting}. */
function ghkale_cf_zone_setting_set($token, $zone_id, $setting, $value) {
    return ghkale_cf_api_request('PATCH', "/zones/{$zone_id}/settings/{$setting}", $token, array('value' => $value));
}

/** Bu sitenin ana domain'ine ait zone'u Cloudflare'den bulup Zone ID'yi otomatik onerir. */
function ghkale_cf_suggest_zone($token) {
    $domain = wp_parse_url(home_url(), PHP_URL_HOST);
    $domain = preg_replace('~^www\.~i', '', $domain);
    $result = ghkale_cf_api_request('GET', '/zones?name=' . rawurlencode($domain), $token);
    if (!$result['ok'] || empty($result['result'][0]['id'])) {
        return null;
    }
    return $result['result'][0]['id'];
}
