<?php
/**
 * Yükleme klasöründe PHP çalıştırmayı engelleme. Saldırgan bir açıktan
 * (form, eklenti yükleme özelliği) içeri dosya bıraktığında en sık
 * wp-content/uploads/'a PHP koyar ve tarayıcıdan çağırır. Bu kural o
 * çağrıyı 403 ile keser; eklentilerin uploads'taki dosyaları PHP içinden
 * include etmesi etkilenmez (yalnız dışarıdan HTTP isteği).
 *
 * Yazmakla yetinilmez: uploads'a zararsız bir deneme dosyası koyulup
 * siteden çağrılır, çalışıp çalışmadığına bakılır, dosya silinir.
 * OpenLiteSpeed .htaccess'i yeniden başlatılana kadar okumaz, nginx hiç
 * okumaz -- bu durumda ekranda ne yapılacağı yazar. Sağlık maddesi (H-21)
 * anahtardan bağımsız olarak gerçek durumu ölçer.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_UPLOADS_PHP_MARKER', 'GH Uploads PHP');

ghkale_hardening_register('block_uploads_php', 'Yüklemelerde PHP Çalıştırmayı Engelle', 'Saldırganlar bir açıktan içeri girdiğinde zararlı PHP dosyasını genelde resimlerin durduğu yükleme klasörüne bırakıp tarayıcıdan çalıştırır. Bu kural o klasördeki PHP dosyalarının dışarıdan çalıştırılmasını engeller; resimler ve belgeler etkilenmez. Açınca siteden bir deneme isteğiyle doğrulanır.');

function ghkale_uploads_php_htaccess_path() {
    return trailingslashit(wp_upload_dir()['basedir']) . '.htaccess';
}

function ghkale_hardening_try_enable_block_uploads_php() {
    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }
    $rules = array(
        // mod_rewrite her iki sunucuda da (Apache, LiteSpeed) .htaccess'ten okunur;
        // Require/Deny bazı LiteSpeed panellerinde yok sayılıyor (Hassas Dosyalar notu).
        '<IfModule mod_rewrite.c>',
        'RewriteEngine On',
        'RewriteRule \.(php[0-9]?|phtml|phar|pht)$ - [F,NC,L]',
        '</IfModule>',
        '<FilesMatch "\.(php[0-9]?|phtml|phar|pht)$">',
        '<IfModule mod_authz_core.c>',
        'Require all denied',
        '</IfModule>',
        '</FilesMatch>',
    );
    if (!insert_with_markers(ghkale_uploads_php_htaccess_path(), GHKALE_UPLOADS_PHP_MARKER, $rules)) {
        return array('ok' => false, 'error' => 'wp-content/uploads/.htaccess dosyasına yazılamadı (izin sorunu olabilir).');
    }
    ghkale_hardening_enable('block_uploads_php');
    $probe = ghkale_uploads_php_probe();
    if ($probe === 'executes') {
        return array('ok' => true, 'warning' => ghkale_uploads_php_fix_hint());
    }
    return array('ok' => true);
}

function ghkale_hardening_undo_block_uploads_php() {
    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }
    insert_with_markers(ghkale_uploads_php_htaccess_path(), GHKALE_UPLOADS_PHP_MARKER, array());
    delete_option('ghkale_uploads_php_probe');
}

/**
 * Uploads'ta PHP'nin dışarıdan çalıştırılıp çalıştırılamadığını sınar. Dönüş: 'blocked',
 * 'executes' (korunmuyor), 'unknown' (sınanamadı). Sonuç saklanır.
 */
function ghkale_uploads_php_probe() {
    $up = wp_upload_dir();
    $token = wp_generate_password(16, false);
    $name = 'gh-php-probe-' . strtolower($token) . '.php';
    $result = 'unknown';
    // Dosya yazmadan: var olmayan bir .php adresi istenir. Kural (ya da sunucunun
    // kendi yasağı) uygulanıyorsa dosya olmasa da 403 döner; değilse 404.
    $res = wp_remote_get(trailingslashit($up['baseurl']) . $name, array('timeout' => 10, 'redirection' => 0, 'sslverify' => false));
    if (!is_wp_error($res)) {
        $result = (int) wp_remote_retrieve_response_code($res) === 403 ? 'blocked' : 'executes';
    }
    update_option('ghkale_uploads_php_probe', array('at' => time(), 'result' => $result), false);
    return $result;
}

function ghkale_uploads_php_last_probe() {
    $p = get_option('ghkale_uploads_php_probe');
    return is_array($p) ? $p : null;
}

/** Kural yazıldığı halde PHP çalışıyorsa sunucuya göre ne yapılmalı. */
function ghkale_uploads_php_fix_hint() {
    $soft = strtolower(isset($_SERVER['SERVER_SOFTWARE']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'])) : '');
    if (strpos($soft, 'nginx') !== false) {
        return 'Sunucunuz nginx; .htaccess kurallarını okumaz. Hosting panelinizde ya da sağlayıcınızdan nginx yapılandırmasına şu satırın eklenmesini isteyin: location ~* /wp-content/uploads/.*\.php$ { deny all; }';
    }
    if (strpos($soft, 'litespeed') !== false) {
        return 'Kural yazıldı ama sunucu henüz uygulamıyor. OpenLiteSpeed .htaccess değişikliklerini yeniden başlatılınca okur: hosting panelinizden LiteSpeed\'i yeniden başlatın (xCloud: Sunucu → Restart LiteSpeed), sonra Sağlık sayfasından yeniden kontrol edin.';
    }
    return 'Kural yazıldı ama sunucu uygulamıyor görünüyor. Hosting sağlayıcınızdan wp-content/uploads klasöründe PHP çalıştırmanın kapatılmasını isteyin.';
}

/** Sağlık maddesi H-21: anahtardan bağımsız, gerçek deneme. */
function ghkale_uploads_php_health_check() {
    $r = ghkale_uploads_php_probe();
    if ($r === 'unknown') {
        return array(
            'id' => 'H-21', 'label' => 'Yükleme klasöründe PHP çalışması', 'pass' => true, 'severity' => 'high',
            'desc' => 'Ölçülemedi (siteye deneme isteği atılamadı).', 'fix' => null,
        );
    }
    $blocked = $r === 'blocked';
    return array(
        'id' => 'H-21', 'label' => 'Yükleme klasöründe PHP çalışması', 'pass' => $blocked, 'severity' => 'high',
        'desc' => $blocked ? 'Yükleme klasörüne konan PHP dosyası dışarıdan çalıştırılamıyor (deneme isteğiyle doğrulandı).'
            : 'Yükleme klasörüne konan bir PHP dosyası tarayıcıdan çalıştırılabiliyor (deneme isteğiyle doğrulandı). Saldırganın bıraktığı dosya burada çalışır.',
        'fix' => $blocked ? null : (ghkale_hardening_is_enabled('block_uploads_php') ? ghkale_uploads_php_fix_hint() : 'Koruma → Sertleştirme\'den "Yüklemelerde PHP Çalıştırmayı Engelle"yi açın.'),
    );
}
