<?php
/**
 * Faz 3, önlem 7/7: .htaccess/wp-config anahtarları paketi. "7 ölçümlü
 * anahtar, her biri ayrı toggle -- per-anahtar geri alma."
 *
 * Faz 1'in Sağlık modülünün salt-okuma tespit ettiği bazı zayıflıkların
 * (H-05 XML-RPC, H-08 DISALLOW_FILE_EDIT, H-19 sürüm meta etiketi) DÜZELTME
 * karşılığı burada -- Sağlık sayfası bir kontrolü FAIL gösteriyorsa, bu
 * sayfadan ilgili anahtarı açmak onu PASS'e çevirir.
 *
 * Dosya düzenleme / eklenti kurulumu anahtarları (disable_file_edit,
 * disable_file_mods) yetki filtresiyle (map_meta_cap) çalışır. .htaccess'e yazan
 * iki anahtar (disable_directory_listing, protect_sensitive_files)
 * WordPress'in KENDİ insert_with_markers() mekanizmasını kullanır --
 * gizli-giriş/https-yönlendirme'de elle .htaccess yazmaktan kaçınma
 * kararının aksine, bu güvenli çünkü: (1) sadece adlandırılmış bir işaret
 * bloğunu değiştiriyor, dosyanın geri kalanına dokunmuyor, (2) WordPress
 * çekirdeğinin kendi permalink/HTTPS yönetiminde kullandığı, kanıtlanmış
 * bir API, (3) yazdığı kurallar (Options -Indexes, <Files> deny) rewrite
 * mantığı içermiyor, sözdizimi hatası riski çok düşük.
 */

if (!defined('ABSPATH')) {
    exit;
}

ghkale_hardening_register('disable_file_edit', 'Dosya Düzenlemeyi Kapat', 'Yönetici panelinden tema/eklenti kodu düzenlemeyi kapatır — ele geçirilmiş bir admin hesabının siteye kod enjekte etmesinin en kolay yolu.');
ghkale_hardening_register('disable_file_mods', 'Eklenti/Tema Kurulumunu Kapat', 'Yönetici panelinden eklenti/tema kurma-güncelleme-silme işlemlerini kapatır. Güncelleme yapacağınız zaman geçici olarak kapatın.');
ghkale_hardening_register('hide_wp_version', 'Sürüm Bilgisini Gizle', '<head>\'deki WordPress sürüm etiketini kaldırır; ziyaretçiye giden CSS/JS adreslerindeki sürüm numarasını okunmaz hale getirir (güncellemeden sonra eski dosya kalmaz).');
ghkale_hardening_register('disable_xmlrpc', 'XML-RPC\'yi Kapat', 'xmlrpc.php üzerinden giriş denemelerini ve pingback isteklerini kapatır. İkisi de bilinen saldırı yolları; pingback ayrıca Cloudflare arkasındaki sunucunun gerçek IP adresini açığa çıkarabilir.');
ghkale_hardening_register('disable_directory_listing', 'Dizin Listelemeyi Kapat', 'Index dosyası olmayan dizinlerin tarayıcıda listelenmesini engeller (.htaccess, WordPress\'in insert_with_markers() mekanizmasıyla).');
$ghkale_psf_desc = 'wp-config.php, .env, .git dosyalarına ve WordPress sürümünü ele veren readme.html, license.txt, wp-config-sample.php dosyalarına doğrudan erişimi engeller (.htaccess).';
ghkale_hardening_register('protect_sensitive_files', 'Hassas Dosyaları Koru', $ghkale_psf_desc);
unset($ghkale_psf_desc);
ghkale_hardening_register('hide_user_list', 'Kullanıcı Listesini Gizle', 'Giriş yapmamış ziyaretçilere kullanıcı adlarınızı göstermez: REST API kullanıcı listesi (/wp-json/wp/v2/users), ?author= ile kullanıcı adı bulma ve WordPress site haritasındaki kullanıcı listesi kapanır. Kaba kuvvet saldırısı önce kullanıcı adını buradan öğrenir. Yazar sayfaları ve editördeki yazar seçimi çalışmaya devam eder; ancak yazar sayfanızın adresi kullanıcı adınızla aynıysa (ör. /author/admin/) kullanıcı adınız orada görünmeye devam eder.');
ghkale_hardening_register('security_headers', 'Güvenlik Başlıkları', 'X-Content-Type-Options, X-Frame-Options, Referrer-Policy HTTP başlıklarını ekler.');

/* --- 1/7 ve 2/7: Dosya düzenleme / eklenti-tema kurulumu ---
 * Yetki filtresiyle (map_meta_cap) uygulanır: wp-config.php'ye dokunmadan aynı sonuç.
 * Panel sürümü ayrıca wp-config sabitini de yazar (eski kurulumlarla uyum). */
function ghkale_hardening_file_caps() {
    return array(
        'disable_file_edit' => array('edit_files', 'edit_plugins', 'edit_themes'),
        'disable_file_mods' => array('edit_files', 'edit_plugins', 'edit_themes', 'install_plugins', 'upload_plugins', 'update_plugins', 'delete_plugins',
            'install_themes', 'upload_themes', 'update_themes', 'delete_themes', 'update_core', 'install_languages', 'update_languages'),
    );
}
add_filter('map_meta_cap', function ($caps, $cap) {
    foreach (ghkale_hardening_file_caps() as $key => $list) {
        if (in_array($cap, $list, true) && ghkale_hardening_is_enabled($key)) {
            $caps[] = 'do_not_allow';
            break;
        }
    }
    return $caps;
}, 10, 2);

function ghkale_hardening_try_enable_disable_file_edit() {
    ghkale_hardening_enable('disable_file_edit');
    return array('ok' => true);
}
function ghkale_hardening_undo_disable_file_edit() {
}

function ghkale_hardening_try_enable_disable_file_mods() {
    ghkale_hardening_enable('disable_file_mods');
    return array('ok' => true);
}
function ghkale_hardening_undo_disable_file_mods() {
}

/* --- 3/7: Sürüm bilgisini gizle --- */
add_action('init', function () {
    if (!ghkale_hardening_is_enabled('hide_wp_version')) {
        return;
    }
    remove_action('wp_head', 'wp_generator');
    add_filter('the_generator', '__return_empty_string');
    add_filter('style_loader_src', 'ghkale_hardening_strip_version_query', 9999);
    add_filter('script_loader_src', 'ghkale_hardening_strip_version_query', 9999);
});
/**
 * 0.9.122: ?ver= silinmez, gizlenir. Eskiden tamamen siliniyordu; eklenti/tema/WordPress güncellemesinden sonra
 * adres aynı kaldığı için Cloudflare ve tarayıcı eski CSS/JS'i vermeye devam ediyordu (yönetim paneli dahil).
 * Şimdi sürüm, siteye özel anahtarla kısa bir özete çevrilir: sürüm okunmaz, dosya güncellenince adres yine değişir.
 * Yönetim paneline dokunulmaz (ziyaretçi görmez).
 */
function ghkale_hardening_strip_version_query($src) {
    if (!$src || is_admin() || strpos($src, 'ver=') === false) {
        return $src;
    }
    $q = wp_parse_url($src, PHP_URL_QUERY);
    if (!$q) {
        return $src;
    }
    parse_str($q, $args);
    if (!isset($args['ver']) || $args['ver'] === '') {
        return $src;
    }
    $salt = defined('AUTH_SALT') ? AUTH_SALT : (defined('AUTH_KEY') ? AUTH_KEY : 'ghkale');
    return add_query_arg('ver', substr(md5('ghkale-ver|' . $salt . '|' . $args['ver']), 0, 8), $src);
}

/* Güvenlik başlıkları: önbellekteki başlıksız kopyalar temizlensin (HSTS ile aynı gerekçe). */
function ghkale_hardening_try_enable_security_headers() {
    // Sunucu (ör. xCloud, Cloudflare) bazılarını zaten gönderiyorsa çift başlık olmasın:
    // açmadan önce önbelleği atlayan bir istekle bakılır, mevcut olanlar atlanır.
    $present = array();
    $res = wp_remote_get(add_query_arg('ghkale_hdr', wp_generate_password(6, false), home_url('/')), array('timeout' => 10, 'redirection' => 2));
    if (!is_wp_error($res)) {
        foreach (array('x-content-type-options', 'x-frame-options', 'referrer-policy') as $h) {
            if (wp_remote_retrieve_header($res, $h) !== '') {
                $present[] = $h;
            }
        }
    }
    update_option('ghkale_sec_headers_present', $present, false);
    ghkale_hardening_enable('security_headers');
    if (function_exists('ghkale_purge_page_caches')) {
        ghkale_purge_page_caches();
    }
    return array('ok' => true);
}

/* --- 4/7: XML-RPC'yi kapat --- */
add_filter('xmlrpc_enabled', function ($enabled) {
    return ghkale_hardening_is_enabled('disable_xmlrpc') ? false : $enabled;
});

/*
 * xmlrpc_enabled yalnız kimlik doğrulamalı metotları kapatır; pingback.ping
 * açık kalır. Pingback'te sunucu, isteği gönderenin verdiği adrese kendisi
 * bağlanır -- Cloudflare arkasındaki gerçek IP böyle öğrenilir, aynı yol
 * yansıtmalı saldırıda da kullanılır. Anahtar açıkken pingback metotları
 * listeden çıkarılır ve X-Pingback başlığı gönderilmez.
 */
add_filter('xmlrpc_methods', function ($methods) {
    if (ghkale_hardening_is_enabled('disable_xmlrpc') && is_array($methods)) {
        unset($methods['pingback.ping'], $methods['pingback.extensions.getPingbacks']);
    }
    return $methods;
});
add_filter('wp_headers', function ($headers) {
    if (ghkale_hardening_is_enabled('disable_xmlrpc') && is_array($headers)) {
        unset($headers['X-Pingback']);
    }
    return $headers;
});

/* --- 5/7: Dizin listelemeyi kapat (.htaccess, insert_with_markers) --- */
function ghkale_hardening_try_enable_disable_directory_listing() {
    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }
    $ok = insert_with_markers(ghkale_root_htaccess_path(), 'GH Directory Listing', array('Options -Indexes'));
    if (!$ok) {
        return array('ok' => false, 'error' => '.htaccess dosyasına yazılamadı (izin sorunu olabilir).');
    }
    ghkale_hardening_enable('disable_directory_listing');
    return array('ok' => true);
}
function ghkale_hardening_undo_disable_directory_listing() {
    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }
    insert_with_markers(ghkale_root_htaccess_path(), 'GH Directory Listing', array());
}

/* --- 6/7: Hassas dosyaları koru (.htaccess, insert_with_markers) --- */
function ghkale_hardening_try_enable_protect_sensitive_files() {
    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }
    // Apache 2.4+ (bu sunucudaki gibi) "Order/Deny" (2.2 sözdizimi) yönergelerini
    // mod_access_compat yüklü değilse SESSİZCE YOK SAYAR -- canlı testte bizzat
    // yakalandı (wp-config.php eski sözdizimiyle hâlâ HTTP 200 dönüyordu).
    // Her iki sürümü de <IfModule> ile kapsayan standart taşınabilir kalıp kullanıldı.
    $rules = array(
        '<Files wp-config.php>',
        '<IfModule mod_authz_core.c>',
        'Require all denied',
        '</IfModule>',
        '<IfModule !mod_authz_core.c>',
        'Order allow,deny',
        'Deny from all',
        '</IfModule>',
        '</Files>',
        '<FilesMatch "^\.(env|git)">',
        '<IfModule mod_authz_core.c>',
        'Require all denied',
        '</IfModule>',
        '<IfModule !mod_authz_core.c>',
        'Order allow,deny',
        'Deny from all',
        '</IfModule>',
        '</FilesMatch>',
        // Sürüm ifşa eden dosyalar: RewriteRule ile (403). Require/Deny bazı
        // LiteSpeed panellerinde AllowOverride yüzünden yok sayılıyor (aşağıdaki
        // not), mod_rewrite ise kalıcı bağlantılar için zaten açık olmak zorunda.
        // WordPress bloğu bu dosyalara dokunmaz (RewriteCond !-f), sıra güvenli.
        '<IfModule mod_rewrite.c>',
        'RewriteEngine On',
        'RewriteRule ^(readme\.html|license\.txt|wp-config-sample\.php)$ - [F,L]',
        '</IfModule>',
    );
    $ok = insert_with_markers(ghkale_root_htaccess_path(), 'GH Sensitive Files', $rules);
    if (!$ok) {
        return array('ok' => false, 'error' => '.htaccess dosyasına yazılamadı (izin sorunu olabilir).');
    }
    ghkale_hardening_enable('protect_sensitive_files');

    // Yazmakla yetinme -- gerçekten işe yarayıp yaramadığını doğrula. Canlı
    // testte bizzat keşfedildi: bazı barındırma panellerinde (bu site dahil,
    // LiteSpeed) .htaccess için AllowOverride kapsamı Limit/AuthConfig
    // yönergelerini (Require/Order/Deny) İÇERMEYEBİLİYOR -- kural sözdizimi
    // olarak doğru yazılır ama sunucu tarafından hiç uygulanmaz, wp-config.php
    // yine HTTP 200 ile erişilebilir kalır. Bu sessizce "başarılı" sayılırsa
    // admin yanlış bir güvenlik hissine kapılır.
    update_option('ghkale_psf_rules_version', 2, false);
    // wp-config.php WordPress kurulum klasöründedir (ABSPATH → site_url), ön yüz
    // adresi (home_url) farklı olabilir. Dosya bir üst klasöre taşınmışsa web
    // kökünün dışındadır; o zaman doğrulama yapılamaz, sonuç belirsiz sayılır.
    if (!file_exists(ABSPATH . 'wp-config.php')) {
        return array('ok' => true);
    }
    $check = wp_remote_get(site_url('/wp-config.php'), array('timeout' => 10, 'redirection' => 0));
    $code = is_wp_error($check) ? null : wp_remote_retrieve_response_code($check);
    if ($code === 200) {
        return array(
            'ok' => true,
            'warning' => '.htaccess kuralı yazıldı ama doğrulama isteğinde wp-config.php hâlâ erişilebilir görünüyor — barındırma sağlayıcınızın AllowOverride ayarı bu tür kuralları yok sayıyor olabilir. Hosting sağlayıcınızla teyit edin.',
        );
    }
    return array('ok' => true);
}
/**
 * Sürüm ifşa eden çekirdek dosyalarını siler. .htaccess kuralı tek başına
 * yetmiyor: OpenLiteSpeed .htaccess'i yalnız sunucu yeniden başlayınca okur,
 * nginx hiç okumaz (canlı testte iki LiteSpeed sitede de 200 kaldı). Bu üç
 * dosyanın sitede işlevi yok; çekirdek güncellemesi geri getirdiğinde
 * (_core_updated_successfully) yeniden silinir. Çekirdek taraması yalnız var
 * olan dosyaları karşılaştırdığı için eksiklikleri bulgu sayılmaz.
 */

/** Önceki sürümle açılmış korumaya readme/license kuralını bir kez ekle (kural kümesi değişti). */
add_action('admin_init', function () {
    if (ghkale_hardening_is_enabled('protect_sensitive_files') && (int) get_option('ghkale_psf_rules_version', 1) < 2 && current_user_can('manage_options')) {
        ghkale_hardening_try_enable_protect_sensitive_files();
        update_option('ghkale_psf_rules_version', 2, false);
    }
});

/* --- Kullanıcı listesini gizle (yalnız girişsiz ziyaretçiler) --- */
add_filter('rest_endpoints', function ($endpoints) {
    if (!ghkale_hardening_is_enabled('hide_user_list') || is_user_logged_in()) {
        return $endpoints;
    }
    foreach (array_keys($endpoints) as $route) {
        if (strpos($route, '/wp/v2/users') === 0) {
            unset($endpoints[$route]);
        }
    }
    return $endpoints;
});
// ?author=1 → /author/kullanici-adi/ yönlendirmesi kullanıcı adını ele verir;
// redirect_canonical'dan (öncelik 10) önce ana sayfaya çevrilir.
add_action('template_redirect', function () {
    if (ghkale_hardening_is_enabled('hide_user_list') && !is_user_logged_in() && isset($_GET['author']) && is_numeric($_GET['author'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only check of a public query parameter, only triggers a redirect
        wp_safe_redirect(home_url('/'), 301);
        exit;
    }
}, 1);
add_filter('wp_sitemaps_add_provider', function ($provider, $name) {
    return ($name === 'users' && ghkale_hardening_is_enabled('hide_user_list')) ? false : $provider;
}, 10, 2);

function ghkale_hardening_undo_protect_sensitive_files() {
    if (!function_exists('insert_with_markers')) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
    }
    insert_with_markers(ghkale_root_htaccess_path(), 'GH Sensitive Files', array());
}

/* --- 7/7: Güvenlik başlıkları --- */
add_action('send_headers', function () {
    if (!ghkale_hardening_is_enabled('security_headers')) {
        return;
    }
    $present = (array) get_option('ghkale_sec_headers_present', array());
    $headers = array(
        'x-content-type-options' => 'X-Content-Type-Options: nosniff',
        'x-frame-options' => 'X-Frame-Options: SAMEORIGIN',
        'referrer-policy' => 'Referrer-Policy: strict-origin-when-cross-origin',
    );
    foreach ($headers as $name => $line) {
        if (!in_array($name, $present, true)) {
            header($line);
        }
    }
});
