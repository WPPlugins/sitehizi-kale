<?php
/**
 * Faz 3 (Koruma) paylaşılan altyapı: her sertleştirme önlemi kendi
 * `ghkale_hardening_<key>` seçeneğiyle AÇIK/KAPALI olur, idempotent (aynı anahtar
 * iki kez etkinleştirilebilir, hata vermez) ve tek fonksiyonla geri
 * alınabilir. Mimari doküman: "Sertleştirme anahtarları idempotent
 * tasarlanır: aynı anahtar iki kez uygulanabilir, ölçümlü aktifleşir ve tek
 * tıkla geri alınır."
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_hardening_option_name($key) {
    return 'ghkale_hardening_' . $key;
}

function ghkale_hardening_is_enabled($key) {
    return (bool) get_option(ghkale_hardening_option_name($key), false);
}

/**
 * Güvenli mod (0.9.95): wp-config.php'ye
 *     define('KALE_GUVENLI_MOD', true);
 * eklenince siteye girişi engelleyebilecek korumalar duraklar. Panele
 * giremeyen, kurtarma kodu da olmayan ya da IP'si engellenen site sahibi
 * için hosting dosya yöneticisinden yapılabilen son çare. Ayarlar silinmez;
 * satır kaldırılınca her şey eski haline döner.
 */
function ghkale_safe_mode() {
    return defined('KALE_GUVENLI_MOD') && KALE_GUVENLI_MOD;
}

/** Güvenli modda duraklayan anahtarlar (2FA ve Turnstile girişi kendi dosyalarında). */
function ghkale_safe_mode_paused_keys() {
    return array('bruteforce', 'ip_blacklist', 'hidden_login', 'session_guard', 'require_admin_2fa', 'early_gate');
}

/**
 * Koruma şu an UYGULANIYOR mu? Ayar ekranları ghkale_hardening_is_enabled()
 * okur (anahtar açık görünmeye devam eder); engelleyen kod bunu okur.
 */
function ghkale_hardening_is_active($key) {
    if (ghkale_safe_mode() && in_array($key, ghkale_safe_mode_paused_keys(), true)) {
        return false;
    }
    return ghkale_hardening_is_enabled($key);
}

add_action('admin_notices', function () {
    if (!ghkale_safe_mode() || !current_user_can('manage_options')) {
        return;
    }
    echo '<div class="notice notice-error"><p><strong>SiteHızı Kale güvenli modda.</strong> Giriş kilidi, IP engelleri, tarama botu freni, gizli giriş adresi, iki adımlı doğrulama, giriş ekranındaki bot doğrulaması ve yönetici oturumu koruması şu an çalışmıyor. Sorunu çözünce <code>wp-config.php</code> dosyasındaki <code>define(\'KALE_GUVENLI_MOD\', true);</code> satırını silin.</p></div>';
});

/** Güvenli mod açık kaldığı sürece günde bir uyarı: unutulmasın, habersiz açılmışsa fark edilsin. */
add_action('init', function () {
    if (!ghkale_safe_mode() || !function_exists('ghkale_notify')) {
        return;
    }
    if (get_transient('ghkale_safe_mode_mailed')) {
        return;
    }
    set_transient('ghkale_safe_mode_mailed', 1, DAY_IN_SECONDS);
    ghkale_notify('[ÖNEMLİ] SiteHızı Kale: Güvenli mod açık, giriş korumaları duraklatıldı', array(
        'Sitenizin wp-config.php dosyasında KALE_GUVENLI_MOD satırı var. Bu satır varken giriş kilidi, IP engelleri, gizli giriş adresi, iki adımlı doğrulama, giriş ekranındaki bot doğrulaması ve yönetici oturumu koruması çalışmaz.',
        '',
        'Bu satırı siz ya da hosting firmanız panele girebilmek için eklediyse, girişi düzelttikten sonra silin.',
        'Siz eklemediyseniz sitenizin dosyalarına başkası erişmiş olabilir: satırı silin, hosting ve yönetici parolalarını değiştirin, SiteHızı Kale → Tarama ile tam tarama başlatın.',
        '',
        'Site: ' . home_url(),
    ), array('window' => 0));
});

/**
 * Anahtar geçmişi: kim, ne zaman, aç/kapat. Garanti kaydının parçası ve
 * "bu neden kapandı" sorusunun cevabı (29.10.2026: seomentum'da HSTS'in
 * ne zaman kapandığı bilinemedi). Son 60 kayıt.
 */
function ghkale_hardening_log($key, $on) {
    if ((bool) get_option(ghkale_hardening_option_name($key), false) === $on) {
        return; // değişiklik yok
    }
    $uid = get_current_user_id();
    $who = $uid ? (get_userdata($uid)->user_login ?? ('#' . $uid)) : (wp_doing_cron() ? 'Kale (zamanlanmış kontrol)' : ((defined('WP_CLI') && WP_CLI) ? 'komut satırı' : 'Kale (otomatik)'));
    $log = get_option('ghkale_hardening_log', array());
    $log = is_array($log) ? $log : array();
    $log[] = array('t' => time(), 'key' => $key, 'on' => $on, 'who' => $who);
    update_option('ghkale_hardening_log', array_slice($log, -60), false);
}

function ghkale_hardening_enable($key) {
    ghkale_hardening_log($key, true);
    update_option(ghkale_hardening_option_name($key), true, false);
    return array('ok' => true, 'key' => $key, 'enabled' => true);
}

/** $undo_callback: o anahtara özgü geri alma işini yapan, argümansız bir callable (ör. transient/htaccess temizliği). */
function ghkale_hardening_disable($key, $undo_callback = null) {
    ghkale_hardening_log($key, false);
    update_option(ghkale_hardening_option_name($key), false, false);
    if (is_callable($undo_callback)) {
        call_user_func($undo_callback);
    }
    return array('ok' => true, 'key' => $key, 'enabled' => false);
}

/** Sağlık/admin arayüzünde listelenecek 7 anahtarın kayıt defteri -- her modül kendi anahtarını burada tanımlar. */
function ghkale_hardening_register($key, $label, $description) {
    if (!isset($GLOBALS['ghkale_hardening_registry'])) {
        $GLOBALS['ghkale_hardening_registry'] = array();
    }
    $GLOBALS['ghkale_hardening_registry'][$key] = array('label' => $label, 'description' => $description);
}

function ghkale_hardening_all_registered() {
    return isset($GLOBALS['ghkale_hardening_registry']) ? $GLOBALS['ghkale_hardening_registry'] : array();
}
