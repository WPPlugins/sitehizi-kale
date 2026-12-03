<?php
/**
 * Bağlantı sırlarının veritabanında şifreli saklanması (0.9.111).
 *
 * Köprü anahtarı, panel site token'ı, SEO Onarım anahtarı, kural kanalı ve
 * lisans anahtarı eskiden wp_options'ta düz metin duruyordu: yalnız
 * veritabanı sızarsa (başka bir eklentideki SQL açığı, açıkta kalan bir
 * veritabanı yedeği) hepsi birlikte giderdi. Artık AES-256-GCM ile, anahtarı
 * wp-config.php'deki AUTH_KEY + SECURE_AUTH_KEY'den türetilerek saklanır;
 * yalnız veritabanını ele geçiren biri bunları çözemez.
 *
 * Cloudflare token'ı 0.9.x'ten beri kendi biçimiyle (AES-256-CBC, aynı
 * salt'lardan) şifreli; o biçime dokunulmaz, yalnız salt yenilemesinde
 * yeniden şifrelenir (aşağıda).
 *
 * Salt'lar Kale dışında değişirse (site taşınıp wp-config yeniden üretilirse)
 * şifreli değerler çözülemez: o bağlantı "kopmuş" sayılır ve yönetim
 * ekranında yeniden bağlanma uyarısı çıkar. Sessizce yanlış değer kullanılmaz.
 *
 * Bilinçli olarak KAPSAM DIŞI: karantina anahtarı (salt değişince karantinadaki
 * dosyalar geri gelemezdi; kasa dosyaları zaten diskte, yalnız DB sızıntısı
 * onları açmaz) ve 2FA sırları (salt değişince bütün yöneticiler kilitlenirdi).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SECRET_PREFIX', 'gh1:');

/** Şifreli saklanan seçenekler. */
function ghkale_secret_options() {
    return array('ghkale_bridge_secret', 'ghkale_panel_site_token', 'ghkale_seo_fix_secret', 'ghkale_rules_channel_key', 'ghkale_license_shared_key');
}

function ghkale_secret_key($auth_key = null, $secure_auth_key = null) {
    $a = $auth_key !== null ? $auth_key : (defined('AUTH_KEY') ? AUTH_KEY : '');
    $s = $secure_auth_key !== null ? $secure_auth_key : (defined('SECURE_AUTH_KEY') ? SECURE_AUTH_KEY : '');
    return hash('sha256', 'kale-secrets|' . $a . '|' . $s, true);
}

function ghkale_secret_encrypt($plain, $key = null) {
    $key = $key !== null ? $key : ghkale_secret_key();
    $iv = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt((string) $plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $ct === false ? false : GHKALE_SECRET_PREFIX . base64_encode($iv . $tag . $ct);
}

/** Çözülemezse null. */
function ghkale_secret_decrypt($stored, $key = null) {
    $key = $key !== null ? $key : ghkale_secret_key();
    $raw = base64_decode(substr((string) $stored, strlen(GHKALE_SECRET_PREFIX)), true);
    if ($raw === false || strlen($raw) < 29) {
        return null;
    }
    $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
    return $plain === false ? null : $plain;
}

/**
 * Sırrı okur. Eski düz metin değer ilk okumada şifrelenip yeniden yazılır.
 * Çözülemeyen değer için '' döner (bağlı değil gibi davranılır).
 */
function ghkale_secret_get($option) {
    $v = get_option($option, '');
    if (!is_string($v) || $v === '') {
        return '';
    }
    if (strpos($v, GHKALE_SECRET_PREFIX) !== 0) {
        ghkale_secret_set($option, $v);
        return $v;
    }
    $plain = ghkale_secret_decrypt($v);
    return $plain === null ? '' : $plain;
}

function ghkale_secret_set($option, $plain) {
    $enc = ghkale_secret_encrypt($plain);
    if ($enc === false) {
        return update_option($option, (string) $plain, false); // openssl yoksa eski davranış
    }
    return update_option($option, $enc, false);
}

/** Değer var ama bu salt'larla çözülemiyor mu (site taşınıp wp-config değişmiş). */
function ghkale_secret_broken($option) {
    $v = get_option($option, '');
    return is_string($v) && strpos($v, GHKALE_SECRET_PREFIX) === 0 && ghkale_secret_decrypt($v) === null;
}

/**
 * Salt yenilemesinden ÖNCE çağrılır: bütün sırların düz hâlini döner
 * (Cloudflare token'ı dahil). Yenileme bitince ghkale_secrets_reencrypt()'e verilir.
 */
function ghkale_secrets_snapshot() {
    $out = array();
    foreach (ghkale_secret_options() as $o) {
        $plain = ghkale_secret_get($o);
        if ($plain !== '') {
            $out[$o] = $plain;
        }
    }
    if (function_exists('ghkale_cf_get_token')) {
        $t = ghkale_cf_get_token();
        if (is_string($t) && $t !== '') {
            $out['__cf_token'] = $t;
        }
    }
    return $out;
}

/** Yeni AUTH_KEY / SECURE_AUTH_KEY değerleriyle sırları yeniden şifreler. */
function ghkale_secrets_reencrypt($snapshot, $new_auth_key, $new_secure_auth_key) {
    $key = ghkale_secret_key($new_auth_key, $new_secure_auth_key);
    foreach ($snapshot as $o => $plain) {
        if ($o === '__cf_token') {
            if (function_exists('ghkale_cf_encrypt')) {
                $enc = ghkale_cf_encrypt($plain, hash('sha256', $new_auth_key . $new_secure_auth_key, true));
                if ($enc !== false) {
                    update_option('ghkale_cf_token_encrypted', $enc, false);
                }
            }
            continue;
        }
        $enc = ghkale_secret_encrypt($plain, $key);
        if ($enc !== false) {
            update_option($o, $enc, false);
        }
    }
}

/** Taşıma sonrası çözülemeyen bağlantılar için yönetici uyarısı. */
add_action('admin_notices', function () {
    if (!current_user_can('manage_options')) {
        return;
    }
    $labels = array(
        'ghkale_panel_site_token' => 'panel.sitehizi.com bağlantısı',
        'ghkale_bridge_secret' => 'Analiz aracı bağlantısı',
        'ghkale_seo_fix_secret' => 'SEO Onarım bağlantısı',
        'ghkale_rules_channel_key' => 'Kural kanalı',
    );
    $broken = array();
    foreach ($labels as $o => $l) {
        if (ghkale_secret_broken($o)) {
            $broken[] = $l;
        }
    }
    if ($broken) {
        printf('<div class="notice notice-error"><p><strong>SiteHızı Kale:</strong> %s</p><p>%s</p></div>',
            esc_html('wp-config.php\'deki güvenlik anahtarları değiştiği için şu bağlantıların kayıtlı bilgisi açılamıyor: ' . implode(', ', $broken) . '.'),
            esc_html('Bu genelde site taşınınca olur. İlgili bağlantıyı SiteHızı Kale → Bağlantı ekranından yeniden kurun.'));
    }
});
