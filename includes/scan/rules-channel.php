<?php
/**
 * Faz 4: İmzalı kural kanalı. "İmzalı kanal (HMAC) saatlik çalışır; imza
 * tutmayan kural dosyası hiçbir koşulda yüklenmez. Gömülü default-rules.php
 * v1.0, kanal kapalıyken bile tam işlevsellik sağlar."
 *
 * Bu bir YAYIN kanalı (aynı kural seti tüm GüvenHızı kurulumlarına
 * dağıtılıyor) olduğundan simetrik HMAC (paylaşılan anahtar) yerine
 * asimetrik (RSA/Ed25519 imza + genel anahtar) mimari kriptografik olarak
 * daha sağlam olurdu -- paylaşılan anahtarı bilen HERKES sahte bir güncelleme
 * imzalayabilir. Ama mimari doküman açıkça "imzalı kanal (HMAC)" diyor ve bu
 * eklenti şu an tek bir kullanıcının kendi sunucusundan kendi kurulumlarına
 * dağıtım yapacağı tek-kiracılı bir aşamada -- bu ölçekte paylaşılan HMAC
 * anahtarı kabul edilebilir bir basitlik. Eklenti gerçekten üçüncü taraflara
 * dağıtılan bir SaaS ürününe dönüşürse bu notun asimetrik imzaya geçiş
 * ihtiyacını hatırlatması için burada bırakıldı.
 *
 * Güvenlik zinciri, imza + yapı olmak üzere İKİ AYRI doğrulama katmanı
 * içeriyor: (1) HMAC imzası tutmuyorsa TÜM yanıt reddedilir -- tek bir
 * kuralın bile içeriğine bakılmaz; (2) imza tutsa bile HER kural kendi
 * alanları (id/type/severity/pattern varlığı, regex'in gerçekten derlendiği)
 * için ayrıca doğrulanır -- geçerli şekilde imzalanmış ama bozuk/kötü niyetli
 * bir kural (ör. hatalı regex) taramayı çökertmesin veya beklenmedik
 * davranışa yol açmasın diye.
 */

if (!defined('ABSPATH')) {
    exit;
}

/*
 * 0.9.114: kanal yalnız Ed25519 ile imzalanmış kural setini kabul eder.
 * Özel anahtar panel sunucusunda (/etc/panel-sitehizi/rules_ed25519.key,
 * yalnız root); eklentide yalnız açık anahtar var. Eski paylaşılan HMAC
 * anahtarını bilen herkes sahte kural yayınlayabiliyordu. Ayrıca daha eski
 * sürümlü (imzası geçerli ama geri alınmış) bir set kabul edilmez.
 */
define('GHKALE_RULES_PUBLIC_KEY', 'acvouxLz1im4ZqW+EchTsZq9jIRPP6qcWiLX/sIAhJA=');

function ghkale_rules_channel_url() {
    return get_option('ghkale_rules_channel_url', '');
}

function ghkale_rules_channel_key() {
    return ghkale_secret_get('ghkale_rules_channel_key');
}

function ghkale_rules_channel_configured() {
    return (bool) ghkale_rules_channel_url();
}

function ghkale_rules_channel_set($url, $key = '') {
    $url = esc_url_raw($url);
    update_option('ghkale_rules_channel_url', stripos($url, 'https://') === 0 ? $url : '', false);
    delete_option('ghkale_rules_channel_key');
    if (ghkale_rules_channel_configured() && !wp_next_scheduled('ghkale_rules_channel_cron_fetch')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'ghkale_rules_channel_cron_fetch');
    }
}

function ghkale_rules_channel_disconnect() {
    delete_option('ghkale_rules_channel_url');
    delete_option('ghkale_rules_channel_key');
    delete_option('ghkale_rules_channel_ruleset');
    delete_option('ghkale_rules_channel_meta');
    $timestamp = wp_next_scheduled('ghkale_rules_channel_cron_fetch');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'ghkale_rules_channel_cron_fetch');
    }
}

/**
 * "Sunucu tarafı" imzalama -- kanalı kendi sunucusundan besleyecek kullanıcı
 * için: `wp eval` ile bu fonksiyonu çağırıp çıktıyı kendi dağıtım
 * uç noktasında servis edebilir. Zarf biçimi: {"payload": "<json>",
 * "signature": "<hex hmac>"}.
 */
function ghkale_rules_channel_sign($rules_array, $secret_key_b64, $version = null) {
    $payload = wp_json_encode(array(
        'version' => $version ?: gmdate('Y-m-d\TH:i:s\Z'),
        'rules' => $rules_array,
    ));
    $sig = sodium_crypto_sign_detached($payload, base64_decode($secret_key_b64));
    return wp_json_encode(array('payload' => $payload, 'sig_ed25519' => base64_encode($sig)));
}

function ghkale_rules_channel_verify_signature($payload_json, $sig_b64) {
    if (!$payload_json || !$sig_b64 || !function_exists('sodium_crypto_sign_verify_detached')) {
        return false;
    }
    $sig = base64_decode((string) $sig_b64, true);
    return $sig !== false && strlen($sig) === 64
        && sodium_crypto_sign_verify_detached($sig, (string) $payload_json, base64_decode(GHKALE_RULES_PUBLIC_KEY));
}

/** Tek bir kuralın yapısını doğrular -- imza geçse bile bu ayrıca çalışır. */
function ghkale_rules_validate_structure($rule) {
    if (!is_array($rule)) {
        return array('ok' => false, 'error' => 'Kural bir dizi (array) değil.');
    }
    foreach (array('id', 'type', 'severity', 'label') as $k) {
        if (empty($rule[$k])) {
            return array('ok' => false, 'error' => "Zorunlu alan eksik: {$k}");
        }
    }
    if (!in_array($rule['type'], array('content', 'path', 'composite'), true)) {
        return array('ok' => false, 'error' => 'Geçersiz tür: ' . $rule['type']);
    }
    if (!in_array($rule['severity'], array('critical', 'high', 'medium', 'low'), true)) {
        return array('ok' => false, 'error' => 'Geçersiz önem derecesi: ' . $rule['severity']);
    }
    if (in_array($rule['type'], array('content', 'path'), true)) {
        if (empty($rule['pattern'])) {
            return array('ok' => false, 'error' => "{$rule['id']}: pattern eksik.");
        }
        if (@preg_match($rule['pattern'], '') === false) {
            return array('ok' => false, 'error' => "{$rule['id']}: geçersiz regex.");
        }
    }
    if ($rule['type'] === 'composite') {
        if (empty($rule['patterns']) || !is_array($rule['patterns'])) {
            return array('ok' => false, 'error' => "{$rule['id']}: patterns eksik veya dizi değil.");
        }
        foreach ($rule['patterns'] as $p) {
            if (@preg_match($p, '') === false) {
                return array('ok' => false, 'error' => "{$rule['id']}: composite içinde geçersiz regex.");
            }
        }
        if (empty($rule['threshold']) || !is_int($rule['threshold'])) {
            return array('ok' => false, 'error' => "{$rule['id']}: threshold eksik veya tam sayı değil.");
        }
    }
    return array('ok' => true);
}

/**
 * Kanaldan tazeler: getir → zarfı ayrıştır → İMZA doğrula (tutmuyorsa TÜM
 * yanıt reddedilir) → HER kuralı yapısal olarak doğrula (biri bile
 * geçersizse TÜM güncelleme reddedilir, kısmi/bozuk bir kural seti asla
 * uygulanmaz) → geçerse sakla.
 */
function ghkale_rules_channel_fetch() {
    if (!ghkale_rules_channel_configured()) {
        return array('ok' => false, 'error' => 'Kanal URL veya anahtar yapılandırılmamış.');
    }

    $response = wp_remote_get(ghkale_rules_channel_url(), array('timeout' => 15));
    if (is_wp_error($response)) {
        return array('ok' => false, 'error' => $response->get_error_message());
    }
    $code = wp_remote_retrieve_response_code($response);
    if ($code !== 200) {
        return array('ok' => false, 'error' => "Kanal HTTP {$code} döndürdü.");
    }

    $envelope = json_decode(wp_remote_retrieve_body($response), true);
    if (!is_array($envelope) || !isset($envelope['payload'], $envelope['sig_ed25519'])) {
        return array('ok' => false, 'error' => 'Kanal yanıtı beklenen zarf biçiminde değil (payload/sig_ed25519).');
    }

    if (!ghkale_rules_channel_verify_signature($envelope['payload'], $envelope['sig_ed25519'])) {
        return array('ok' => false, 'error' => 'İMZA DOĞRULAMASI BAŞARISIZ — bu kural seti reddedildi, gömülü varsayılan kurallar kullanılmaya devam ediyor.');
    }

    $parsed = json_decode($envelope['payload'], true);
    if (!is_array($parsed) || !isset($parsed['rules']) || !is_array($parsed['rules'])) {
        return array('ok' => false, 'error' => 'İmza geçerli ama içerik beklenen biçimde değil.');
    }

    $prev = get_option('ghkale_rules_channel_meta');
    $new_ver = isset($parsed['version']) ? (string) $parsed['version'] : '';
    if (is_array($prev) && !empty($prev['version']) && strcmp($new_ver, (string) $prev['version']) < 0) {
        return array('ok' => false, 'error' => 'Kanal daha eski bir kural seti gönderdi (' . $new_ver . ' < ' . $prev['version'] . ') — reddedildi.');
    }

    foreach ($parsed['rules'] as $rule) {
        $valid = ghkale_rules_validate_structure($rule);
        if (!$valid['ok']) {
            return array('ok' => false, 'error' => 'İmza geçerliydi ama kural doğrulaması başarısız oldu, TÜM güncelleme reddedildi: ' . $valid['error']);
        }
    }

    update_option('ghkale_rules_channel_ruleset', $parsed['rules'], false);
    update_option('ghkale_rules_channel_meta', array(
        'version' => isset($parsed['version']) ? $parsed['version'] : null,
        'fetched_at' => current_time('mysql'),
        'rule_count' => count($parsed['rules']),
    ), false);

    return array('ok' => true, 'rule_count' => count($parsed['rules']));
}

add_action('ghkale_rules_channel_cron_fetch', function () {
    if (ghkale_rules_channel_configured()) {
        ghkale_rules_channel_fetch();
    }
});

/**
 * Taramanın gerçekte kullandığı fonksiyon (scanner.php'de tek satır
 * değişiklikle ghkale_scan_default_rules() yerine bu çağrılıyor). Kanal
 * kurallarını gömülü sete ID bazlı olarak birleştirir (kanal aynı ID'yi
 * override edebilir veya yeni ID ekleyebilir). Kanal boşsa/yapılandırılmamışsa
 * SAF gömülü seti döner -- "kanal kapalıyken bile tam işlevsellik" burada.
 */
function ghkale_scan_active_rules() {
    $embedded = ghkale_scan_default_rules();
    $channel_rules = get_option('ghkale_rules_channel_ruleset', array());
    if (!$channel_rules) {
        return $embedded;
    }
    $by_id = array();
    foreach ($embedded as $r) {
        $by_id[$r['id']] = $r;
    }
    foreach ($channel_rules as $r) {
        $by_id[$r['id']] = $r;
    }
    return array_values($by_id);
}
