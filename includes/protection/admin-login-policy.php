<?php
/**
 * Yönetici girişi politikası (korunma garantisi koşulu, 29.10.2026):
 *
 * 1) Kaba Kuvvet Kilidi varsayılan açık: ayar hiç yazılmamışsa açılır
 *    (kullanıcı kapattıysa dokunulmaz). İstisna: istek yerel/özel bir
 *    adresten geliyorsa (aynı makinedeki vekil sunucu, ör. Plesk nginx ->
 *    Apache) herkes aynı IP'yle görünür; kilit herkesi kilitler -- orada
 *    kendiliğinden açılmaz.
 *
 * 2) Yöneticilere 2FA zorunlu (anahtar, varsayılan kapalı): açılınca 7 gün
 *    süre tanınır, panelde kalan gün uyarısı çıkar. Süre dolunca 2FA'sı
 *    olmayan yönetici panelde yalnız kurulum ekranına (Koruma -> Kimlik
 *    Doğrulama) yönlendirilir. Giriş engellenmez, kurulum ekranı ve çıkış
 *    her zaman açık; son çare Kurtarma Kapısı.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_ADMIN_2FA_GRACE_DAYS', 7);

ghkale_hardening_register('require_admin_2fa', 'Yöneticilere 2FA Zorunlu', 'Yönetici hesaplarının giriş için telefondaki doğrulama uygulamasından (Google Authenticator vb.) kod girmesini zorunlu kılar. Parolası çalınan hesaba başkası giremez. Açınca her yöneticiye kurulum için ' . GHKALE_ADMIN_2FA_GRACE_DAYS . ' gün süre tanınır; süre dolunca 2FA kurmayan yönetici panelde yalnız kurulum ekranını görür.');

add_action('admin_init', function () {
    if (get_option(ghkale_hardening_option_name('bruteforce'), null) !== null) {
        return;
    }
    $remote = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
    if ($remote === '' || !filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return; // yerel vekil sunucu arkasında olabilir; elle açılsın
    }
    ghkale_hardening_enable('bruteforce');
}, 5);

function ghkale_hardening_try_enable_require_admin_2fa() {
    if (!function_exists('ghkale_totp_is_enabled_for_user')) {
        return array('ok' => false, 'error' => '2FA modülü yüklenemedi.');
    }
    update_option('ghkale_admin_2fa_deadline', time() + GHKALE_ADMIN_2FA_GRACE_DAYS * DAY_IN_SECONDS, false);
    ghkale_hardening_enable('require_admin_2fa');
    $missing = ghkale_admin_2fa_missing();
    return $missing
        ? array('ok' => true, 'warning' => sprintf('%d yöneticide 2FA kurulu değil (%s). %d gün içinde kurmaları gerekiyor; panelde uyarı görecekler.', count($missing), implode(', ', wp_list_pluck($missing, 'user_login')), GHKALE_ADMIN_2FA_GRACE_DAYS))
        : array('ok' => true);
}

function ghkale_hardening_undo_require_admin_2fa() {
    delete_option('ghkale_admin_2fa_deadline');
}

/** 2FA'sı olmayan yöneticiler. */
function ghkale_admin_2fa_missing() {
    if (!function_exists('ghkale_totp_is_enabled_for_user')) {
        return array();
    }
    return array_values(array_filter(get_users(array('role' => 'administrator', 'fields' => array('ID', 'user_login'))), function ($u) {
        return !ghkale_totp_is_enabled_for_user($u->ID);
    }));
}

function ghkale_admin_2fa_setup_url() {
    return admin_url('admin.php?page=guvenhizi-protection&tab=kimlik#gh-totp');
}

function ghkale_admin_2fa_applies_to_current_user() {
    return ghkale_hardening_is_active('require_admin_2fa')
        && current_user_can('administrator')
        && function_exists('ghkale_totp_is_enabled_for_user')
        && !ghkale_totp_is_enabled_for_user(get_current_user_id());
}

add_action('admin_notices', function () {
    if (!ghkale_admin_2fa_applies_to_current_user()) {
        return;
    }
    $left = (int) ceil(((int) get_option('ghkale_admin_2fa_deadline', 0) - time()) / DAY_IN_SECONDS);
    $text = $left > 0
        ? sprintf('Bu sitede yöneticiler için iki adımlı doğrulama (2FA) zorunlu. Kurmak için %d gün kaldı; süre dolunca panelde yalnız kurulum ekranını görebilirsiniz.', $left)
        : 'Bu sitede yöneticiler için iki adımlı doğrulama (2FA) zorunlu. Devam etmek için kurun (2 dakika sürer).';
    printf('<div class="notice notice-warning"><p>%s <a class="button button-primary" href="%s">2FA\'yı şimdi kur</a></p></div>', esc_html($text), esc_url(ghkale_admin_2fa_setup_url()));
});

// Süre dolduysa: panelde yalnız kurulum ekranı, 2FA işlemleri, profil ve çıkış açık.
/** Süre dolmuş ve 2FA kurmamış yönetici: panelde yalnız kurulum ekranı. */
function ghkale_admin_2fa_locked() {
    return ghkale_admin_2fa_applies_to_current_user()
        && time() >= (int) get_option('ghkale_admin_2fa_deadline', 0);
}

/*
 * 0.9.108: zorunluluk yalnız panel sayfalarını değil, aynı oturumun
 * kullanabileceği yan kapıları da kapsar. Öncesinde parolayı ele geçiren biri
 * admin-ajax, REST (/wp/v2) ya da profil sayfasındaki uygulama parolasıyla
 * 2FA'sız tam yetki alabiliyordu.
 */

// Uygulama parolası: 2FA kurmamış ve süresi dolmuş yönetici ne oluşturabilir
// ne de var olanla giriş yapabilir (kontrol giriş anında kullanıcıya göre).
add_filter('wp_is_application_passwords_available_for_user', function ($available, $user) {
    if (!$available || !($user instanceof WP_User) || !ghkale_hardening_is_active('require_admin_2fa')) {
        return $available;
    }
    if (!user_can($user, 'administrator') || !function_exists('ghkale_totp_is_enabled_for_user') || ghkale_totp_is_enabled_for_user($user->ID)) {
        return $available;
    }
    return time() < (int) get_option('ghkale_admin_2fa_deadline', 0);
}, 10, 2);

// admin-ajax: yalnız oturum nabzı (heartbeat) açık.
add_action('admin_init', function () {
    if (!wp_doing_ajax() || !ghkale_admin_2fa_locked()) {
        return;
    }
    $action = isset($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only routing check, no state change
    if ($action === 'heartbeat') {
        return;
    }
    wp_die('-1', 403);
}, 1);

// REST: çekirdeğin yönetim uçları (/wp/v2, site sağlığı, blok düzenleyici
// yardımcıları) kapalı. Mağaza vitrini gibi ön yüz uçlarına dokunulmaz.
add_filter('rest_pre_dispatch', function ($result, $server, $request) {
    if ($result !== null || !is_user_logged_in() || !ghkale_admin_2fa_locked()) {
        return $result;
    }
    $route = (string) $request->get_route();
    if (preg_match('#^/(wp/v2|wp-site-health/v1|wp-block-editor/v1)(/|$)#', $route)) {
        return new WP_Error('ghkale_admin_2fa_required', 'Bu sitede yöneticiler için iki adımlı doğrulama zorunlu. Önce panelden 2FA kurun.', array('status' => 403));
    }
    return $result;
}, 10, 3);

add_action('admin_init', function () {
    if (wp_doing_ajax() || (defined('WP_CLI') && WP_CLI) || !ghkale_admin_2fa_applies_to_current_user()) {
        return;
    }
    if (time() < (int) get_option('ghkale_admin_2fa_deadline', 0)) {
        return;
    }
    global $pagenow;
    $page = isset($_GET['page']) ? sanitize_key($_GET['page']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only routing check, no state change
    $tab = isset($_GET['tab']) ? sanitize_key($_GET['tab']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only routing check, no state change
    $action = isset($_REQUEST['action']) ? sanitize_key($_REQUEST['action']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only routing check, no state change
    if ($page === 'guvenhizi-protection' && $tab === 'kimlik') {
        return;
    }
    if ($pagenow === 'admin-post.php' && strpos($action, 'ghkale_totp_') === 0) {
        return;
    }
    // profile.php artık açık değil (0.9.108): oradan uygulama parolası,
    // e-posta ve parola değiştirilebiliyordu. Çıkış wp-login.php'den yapılır.
    wp_safe_redirect(ghkale_admin_2fa_setup_url());
    exit;
}, 1);
