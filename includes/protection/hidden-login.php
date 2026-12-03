<?php
/**
 * Faz 3, önlem 3/7: Gizli giriş adresi. "?gh-key= eşleşmesi yoksa 404; IP
 * beyaz listesi + kurtarma: wp-config.php'de KALE_GUVENLI_MOD sabiti (tüm giriş
 * korumalarını duraklatır, hardening-core.php); eski panel kurulumlarında kökteki
 * kurtarma dosyası da geçer."
 *
 * TASARIM SAPMASI (bilinçli): mimari doküman bunu ".htaccess geri yazımı"
 * ile öngörüyordu (Apache mod_rewrite seviyesinde engelleme). Bunun yerine
 * WordPress hook seviyesinde (plugins_loaded) uygulandı çünkü: (1) bu site
 * LiteSpeed üzerinde çalışıyor, Apache .htaccess kuralları LiteSpeed'de
 * öngörülemez davranabiliyor, (2) elle yazılmış bir .htaccess kuralı
 * sözdizimi hatasıyla TÜM siteyi (500 Internal Server Error) kilitleyebilir
 * -- bu riski tamamen ortadan kaldırıyor, (3) PHP seviyesi zaten
 * ghkale_hardening_disable() ile tek satırlık, güvenli bir geri alma sağlıyor.
 *
 * Güvenlik notu: bu araç sadece WP-CLI/SSH erişimi OLMAYAN bir saldırganı
 * yavaşlatır -- ben (Claude) bu oturumda HER ZAMAN WP-CLI üzerinden
 * doğrudan `wp option update ghkale_hardening_hidden_login 0` ile anahtarı
 * kapatabilirim, HTTP seviyesindeki kapı ne durumda olursa olsun. Bu yüzden
 * bu özelliği canlıda test etmek "kendi kendimi kilitleme" riski taşımıyor.
 */

if (!defined('ABSPATH')) {
    exit;
}

ghkale_hardening_register('hidden_login', 'Gizli Giriş Adresi', 'Oturum açık değilse wp-login.php ve wp-admin, doğru anahtar (?gh-key=...) verilmeden 404 döner. IP beyaz listesiyle ya da kilitlenirseniz wp-config.php\'ye eklenen define(\'KALE_GUVENLI_MOD\', true); satırıyla atlanabilir.');

function ghkale_hidden_login_key() {
    $key = get_option('ghkale_hidden_login_key');
    if (!$key) {
        $key = wp_generate_password(24, false, false);
        update_option('ghkale_hidden_login_key', $key, false);
    }
    return $key;
}

function ghkale_hidden_login_regenerate_key() {
    $key = wp_generate_password(24, false, false);
    update_option('ghkale_hidden_login_key', $key, false);
    return $key;
}

function ghkale_hidden_login_url() {
    return add_query_arg('gh-key', ghkale_hidden_login_key(), wp_login_url());
}

function ghkale_hidden_login_ip_whitelist() {
    return get_option('ghkale_hidden_login_ip_whitelist', array());
}

function ghkale_hidden_login_add_ip($ip) {
    $ip = sanitize_text_field($ip);
    $list = ghkale_hidden_login_ip_whitelist();
    if ($ip && !in_array($ip, $list, true)) {
        $list[] = $ip;
        update_option('ghkale_hidden_login_ip_whitelist', $list, false);
    }
    return $list;
}

function ghkale_hidden_login_remove_ip($ip) {
    $list = array_values(array_diff(ghkale_hidden_login_ip_whitelist(), array($ip)));
    update_option('ghkale_hidden_login_ip_whitelist', $list, false);
    return $list;
}

/**
 * Kurtarma: wp-config.php'ye define('KALE_GUVENLI_MOD', true); yazılınca kapı
 * devre dışı kalır (ghkale_hardening_is_active() güvenli modda false döner;
 * burada da ayrıca bakılır). wp-config'i düzenleyebilen biri eklentiyi de
 * kapatabilir, bu yüzden ek bir risk değil, bilinçli bir kurtarma yolu.
 */
function ghkale_hidden_login_escape_active() {
    if (defined('KALE_GUVENLI_MOD') && KALE_GUVENLI_MOD) {
        return true;
    }
    return false;
}

function ghkale_hidden_login_current_ip() {
    return ghkale_shield_client_ip();
}

function ghkale_hidden_login_request_allowed() {
    if (is_user_logged_in()) {
        return true;
    }
    if (ghkale_hidden_login_escape_active()) {
        return true;
    }
    if (in_array(ghkale_hidden_login_current_ip(), ghkale_hidden_login_ip_whitelist(), true)) {
        return true;
    }
    $submitted = '';
    if (isset($_GET['gh-key'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- pre-login hidden-login key, compared with hash_equals; no session exists to bind a nonce to
        $submitted = sanitize_text_field(wp_unslash($_GET['gh-key'])); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- pre-login hidden-login key, compared with hash_equals; no session exists to bind a nonce to
    } elseif (isset($_POST['gh-key'])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- pre-login hidden-login key, compared with hash_equals; no session exists to bind a nonce to
        $submitted = sanitize_text_field(wp_unslash($_POST['gh-key'])); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- pre-login hidden-login key, compared with hash_equals; no session exists to bind a nonce to
    }
    if ($submitted !== '' && hash_equals(ghkale_hidden_login_key(), $submitted)) {
        return true;
    }
    return false;
}

function ghkale_hidden_login_serve_404() {
    status_header(404);
    nocache_headers();
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>';
    exit;
}

add_action('plugins_loaded', function () {
    if (!ghkale_hardening_is_active('hidden_login')) {
        return;
    }
    $uri = isset($_SERVER['REQUEST_URI']) ? wp_unslash($_SERVER['REQUEST_URI']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- raw path for substring checks only; sanitize_text_field returns '' on invalid UTF-8, which would skip the gate
    // 0.9.119: yalnız yol kısmına bakılır ve muafiyet gerçekten çalışan
    // dosyayla ($pagenow) doğrulanır. Öncesinde sorgu dizesine
    // "admin-ajax.php" yazmak (/wp-admin/?admin-ajax.php) kapıdan geçiriyordu.
    $path = rawurldecode((string) wp_parse_url($uri, PHP_URL_PATH));
    $script = isset($GLOBALS['pagenow']) ? (string) $GLOBALS['pagenow'] : '';
    $exempt = in_array($script, array('admin-ajax.php', 'admin-post.php'), true)
        && basename($path) === $script;
    $is_login = (strpos($path, 'wp-login.php') !== false) || $script === 'wp-login.php';
    $is_admin = (strpos($path, '/wp-admin') !== false) && !$exempt;
    if (!$is_login && !$is_admin) {
        return;
    }
    if (!ghkale_hidden_login_request_allowed()) {
        ghkale_hidden_login_serve_404();
    }
}, 20);

/** Geri alma: ghkale_hardening_disable() çağrısı bu callback'i geçirir -- kapatınca gate hemen devre dışı kalır, ek bir dosya/DB temizliği gerekmez. */
function ghkale_hardening_undo_hidden_login() {
    // Kasıtlı olarak boş: kapatmak zaten yeterli, anahtar/IP listesi silinmiyor
    // (tekrar açılırsa aynı anahtar/liste geçerli olsun diye).
}
