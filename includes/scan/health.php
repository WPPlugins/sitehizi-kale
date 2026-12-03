<?php
/**
 * Faz 1 health diagnostics: 19 checks, mirroring (and going deeper than)
 * the external FAIL checks analiz.sitehizi.com already runs from outside —
 * from inside the site we can read wp-config.php constants, actual file
 * permissions, and the real DB table prefix directly instead of guessing
 * from HTTP responses. A handful of checks (directory listing, readme.html
 * reachability, .git exposure) still self-request the site's own URL,
 * since that's the only way to confirm what an outside visitor actually
 * sees the webserver serve, independent of file presence.
 *
 * Each check returns ['id','label','pass'(bool),'severity','desc','fix'].
 * Overall score = percentage passed, weighted so a failed 'critical' check
 * costs more than a failed 'low' one (a site that fails one critical check
 * and passes everything else should not read as "94% healthy").
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_HEALTH_SEVERITY_WEIGHT', array('critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1));

function ghkale_health_run() {
    $checks = array_merge(
        ghkale_health_version_checks(),
        ghkale_health_config_checks(),
        ghkale_health_http_checks(),
        ghkale_health_cve_checks()
    );

    $total_weight = 0;
    $earned_weight = 0;
    foreach ($checks as $c) {
        $w = GHKALE_HEALTH_SEVERITY_WEIGHT[$c['severity']] ?? 1;
        $total_weight += $w;
        if ($c['pass']) $earned_weight += $w;
    }
    $score = $total_weight > 0 ? (int) round(100 * $earned_weight / $total_weight) : 100;

    global $wpdb;
    $wpdb->insert(ghkale_health_table_name(), array(
        'score' => $score,
        'detail_json' => wp_json_encode($checks),
        'created_at' => current_time('mysql'),
    ));

    $failed_critical = array_filter($checks, function ($c) { return !$c['pass'] && in_array($c['severity'], array('critical', 'high'), true); });
    if ($failed_critical) {
        ghkale_bridge_report('health-score', array('score' => $score, 'failed_critical_count' => count($failed_critical)));
    }

    return array('score' => $score, 'checks' => $checks);
}

// --- 1-3: Sürüm/güncellik ---
function ghkale_health_version_checks() {
    $checks = array();

    $php_version = PHP_VERSION;
    $php_supported = version_compare($php_version, '8.1', '>=');
    $checks[] = array(
        'id' => 'H-01', 'label' => 'PHP sürümü', 'pass' => $php_supported, 'severity' => 'high',
        'desc' => "Çalışan PHP sürümü: {$php_version}." . (!$php_supported ? ' 8.1 altındaki sürümler güvenlik güncellemesi almıyor.' : ''),
        'fix' => $php_supported ? null : 'Hosting sağlayıcınızdan PHP sürümünü 8.1 veya üzerine yükseltmesini isteyin.',
    );

    if (!function_exists('get_core_updates')) require_once ABSPATH . 'wp-admin/includes/update.php';
    $core_updates = get_core_updates();
    $core_current = !$core_updates || (is_array($core_updates) && isset($core_updates[0]) && ($core_updates[0]->response ?? '') === 'latest');
    $checks[] = array(
        'id' => 'H-02', 'label' => 'WordPress çekirdek güncelliği', 'pass' => $core_current, 'severity' => 'high',
        'desc' => $core_current ? 'WordPress güncel sürümde.' : 'Yeni bir WordPress sürümü mevcut.',
        'fix' => $core_current ? null : 'WordPress admin panelinden çekirdeği güncelleyin.',
    );

    $auto_update_core = defined('WP_AUTO_UPDATE_CORE') ? WP_AUTO_UPDATE_CORE : true; // WP core default: minor updates on
    $checks[] = array(
        'id' => 'H-03', 'label' => 'Otomatik çekirdek güncellemeleri', 'pass' => (bool) $auto_update_core, 'severity' => 'medium',
        'desc' => $auto_update_core ? 'En azından güvenlik/minor güncellemeleri otomatik uygulanıyor.' : 'Otomatik güncellemeler kapatılmış (WP_AUTO_UPDATE_CORE=false).',
        'fix' => $auto_update_core ? null : 'wp-config.php\'den WP_AUTO_UPDATE_CORE tanımını kaldırın veya true yapın.',
    );

    return $checks;
}

/**
 * "admin" hesabı için önlem var mı: giriş adresi gizli (Kale, Perfmatters,
 * WPS Hide Login) ya da hesapta iki adımlı doğrulama. Varsa okunur açıklama,
 * yoksa null.
 */
function ghkale_health_admin_mitigation($user) {
    $why = array();
    if (function_exists('ghkale_hardening_is_enabled') && ghkale_hardening_is_enabled('hidden_login')) {
        $why[] = 'giriş adresi Kale ile gizli';
    }
    $pm = get_option('perfmatters_options');
    if (is_array($pm) && !empty($pm['login_url']) && ghkale_plugin_installed('perfmatters')) {
        $why[] = 'giriş adresi Perfmatters ile değiştirilmiş (/' . sanitize_title($pm['login_url']) . ')';
    }
    if (get_option('whl_page') && ghkale_plugin_installed('wps-hide-login')) {
        $why[] = 'giriş adresi WPS Hide Login ile değiştirilmiş';
    }
    if (function_exists('ghkale_totp_is_enabled_for_user') && ghkale_totp_is_enabled_for_user($user->ID)) {
        $why[] = 'hesapta iki adımlı doğrulama açık';
    }
    return $why ? implode(', ', $why) : null;
}

// --- 4-13: Yapılandırma/dosya sistemi (dış istek gerektirmeyen) ---
function ghkale_health_config_checks() {
    $checks = array();

    $admin_user = get_user_by('login', 'admin');
    $has_admin_user = (bool) $admin_user;
    // "admin" adı tek başına sorun değil, saldırganın giriş formuna ulaşıp bu
    // adı denemesi sorun. Giriş adresi gizliyse ya da hesapta iki adımlı
    // doğrulama açıksa risk düşük: geçti sayılır, not düşülür (kalibre iddia).
    $admin_mitigation = $has_admin_user ? ghkale_health_admin_mitigation($admin_user) : null;
    $checks[] = array(
        'id' => 'H-04', 'label' => '"admin" kullanıcı adı', 'pass' => !$has_admin_user || $admin_mitigation, 'severity' => 'medium',
        'desc' => !$has_admin_user ? '"admin" adında bir hesap yok.'
            : ($admin_mitigation
                ? '"admin" adında bir hesap var, ama ' . $admin_mitigation . ' — saldırganın bu adı denemesi zorlaşıyor, risk düşük. İsterseniz yine de kendi adınızla yeni bir yönetici açıp bu hesabı silebilirsiniz.'
                : 'Sitenizde kullanıcı adı tam olarak "admin" olan bir hesap var — en çok denenen kullanıcı adı.'),
        'fix' => $has_admin_user && !$admin_mitigation ? 'Farklı bir kullanıcı adıyla yeni bir yönetici oluşturup bunu kaldırın (silerken içeriği yeni hesaba aktarın). Bunu yapamıyorsanız giriş adresini gizleyin (Koruma → Gizli Giriş Adresi) ya da bu hesapta iki adımlı doğrulamayı açın.' : null,
    );

    $xmlrpc_enabled = apply_filters('xmlrpc_enabled', true);
    // xmlrpc_enabled pingback'i kapatmaz -- açık mı diye ayrıca bakılır.
    $xmlrpc_methods = apply_filters('xmlrpc_methods', array('pingback.ping' => 'this:pingback_ping'));
    $pingback_on = is_array($xmlrpc_methods) && isset($xmlrpc_methods['pingback.ping']);
    $xmlrpc_pass = !$xmlrpc_enabled && !$pingback_on;
    if ($xmlrpc_pass) {
        $xmlrpc_desc = 'XML-RPC devre dışı, pingback kapalı.';
    } elseif (!$xmlrpc_enabled) {
        $xmlrpc_desc = 'XML-RPC üzerinden giriş kapalı ama pingback hâlâ açık. Sitenize pingback gönderen biri sunucunuzun kendi adresine bağlanmasını sağlayıp gerçek IP adresini öğrenebilir; Cloudflare kullanıyorsanız korumayı atlatmanın bilinen yolu budur.';
    } else {
        $xmlrpc_desc = 'XML-RPC etkin: kaba kuvvet denemelerinde kullanılabilir, pingback de sunucunuzun gerçek IP adresini açığa çıkarabilir.';
    }
    $checks[] = array(
        'id' => 'H-05', 'label' => 'XML-RPC ve pingback', 'pass' => $xmlrpc_pass, 'severity' => 'low',
        'desc' => $xmlrpc_desc,
        'fix' => $xmlrpc_pass ? null : 'Mobil uygulama ya da Jetpack gibi XML-RPC kullanan bir bağlantınız yoksa Koruma sayfasındaki "XML-RPC\'yi Kapat" anahtarını açın; giriş denemeleri ve pingback birlikte kapanır.',
    );

    $debug_display_on = defined('WP_DEBUG') && WP_DEBUG && (!defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY);
    $checks[] = array(
        'id' => 'H-07', 'label' => 'Hata görüntüleme (WP_DEBUG_DISPLAY)', 'pass' => !$debug_display_on, 'severity' => 'high',
        'desc' => $debug_display_on ? 'WP_DEBUG açık ve hatalar ekrana basılıyor — dosya yolu/sürüm bilgisi sızdırabilir.' : 'Hata görüntüleme kapalı.',
        'fix' => $debug_display_on ? 'wp-config.php\'de WP_DEBUG_DISPLAY\'i false yapın (loglamak istiyorsanız WP_DEBUG_LOG\'u kullanın).' : null,
    );

    $file_edit_disallowed = (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT)
        || (function_exists('ghkale_hardening_is_enabled') && (ghkale_hardening_is_enabled('disable_file_edit') || ghkale_hardening_is_enabled('disable_file_mods')));
    $checks[] = array(
        'id' => 'H-08', 'label' => 'wp-admin dosya düzenleyicisi', 'pass' => $file_edit_disallowed, 'severity' => 'medium',
        'desc' => $file_edit_disallowed ? 'Tema/eklenti dosya düzenleyicisi kapalı.' : 'Yönetici paneli üzerinden tema/eklenti dosyaları düzenlenebiliyor — hesap ele geçirilirse doğrudan kod çalıştırma imkânı verir.',
        'fix' => $file_edit_disallowed ? null : 'Koruma → Sertleştirme bölümünden "Dosya Düzenlemeyi Kapat" anahtarını açın.',
    );

    $config_path = defined('ABSPATH') ? (file_exists(ABSPATH . 'wp-config.php') ? ABSPATH . 'wp-config.php' : dirname(ABSPATH) . '/wp-config.php') : null;
    $perms_ok = null;
    if ($config_path && file_exists($config_path)) {
        $perms = substr(sprintf('%o', fileperms($config_path)), -3);
        $perms_ok = in_array($perms, array('600', '640', '644'), true);
    }
    $checks[] = array(
        'id' => 'H-09', 'label' => 'wp-config.php dosya izinleri', 'pass' => $perms_ok === null ? true : $perms_ok, 'severity' => 'high',
        'desc' => $perms_ok === null ? 'wp-config.php bulunamadı, kontrol edilemedi.' : ($perms_ok ? "İzinler güvenli ({$perms})." : "İzinler gevşek ({$perms}) — başkaları tarafından yazılabilir/okunabilir olabilir."),
        'fix' => $perms_ok === false ? 'Dosya izinlerini 600 veya 644 olarak ayarlayın (hosting panelinden veya chmod ile).' : null,
    );

    $default_keys = array('put your unique phrase here', 'YOUR SECRET KEY');
    $salts_default = false;
    foreach (array('AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY') as $const) {
        if (defined($const) && (constant($const) === '' || in_array(constant($const), $default_keys, true))) {
            $salts_default = true;
            break;
        }
    }
    $checks[] = array(
        'id' => 'H-13', 'label' => 'Güvenlik anahtarları (salt)', 'pass' => !$salts_default, 'severity' => 'critical',
        'desc' => $salts_default ? 'wp-config.php\'deki güvenlik anahtarlarından biri boş veya varsayılan değerde — oturum/çerez sahteciliğini kolaylaştırır.' : 'Güvenlik anahtarları benzersiz görünüyor.',
        'fix' => $salts_default ? 'api.wordpress.org/secret-key/1.1/salt/ adresinden yeni anahtarlar üretip wp-config.php\'ye yapıştırın.' : null,
    );

    global $wpdb;
    $default_prefix = $wpdb->prefix === 'wp_';
    $checks[] = array(
        'id' => 'H-15', 'label' => 'Veritabanı tablo öneki', 'pass' => !$default_prefix, 'severity' => 'low',
        'desc' => $default_prefix ? 'Tablo öneki varsayılan "wp_" — küçük bir sertleştirme fırsatı (otomatik SQL enjeksiyon araçları bunu varsayar).' : 'Tablo öneki özelleştirilmiş.',
        'fix' => $default_prefix ? 'Yeni kurulumlarda özel bir önek seçin; mevcut sitede değiştirmek riskli bir işlemdir, öncelik düşük.' : null,
    );

    $backup_plugin_slugs = array('updraftplus', 'backwpup', 'duplicator', 'all-in-one-wp-migration', 'wp-time-capsule', 'blogvault-real-time-backup');
    $active_plugins = (array) get_option('active_plugins', array());
    $has_backup_plugin = false;
    foreach ($active_plugins as $p) {
        foreach ($backup_plugin_slugs as $slug) {
            if (strpos($p, $slug) === 0) { $has_backup_plugin = true; break 2; }
        }
    }
    // Hosting yedeği (xCloud, cPanel JetBackup…) siteden görülemez; kullanıcı
    // beyanı kabul edilir, yılda bir yeniden sorulur.
    $host_ack = (int) get_option('ghkale_backup_host_ack', 0);
    $host_ack_valid = $host_ack && $host_ack > time() - YEAR_IN_SECONDS;
    $checks[] = array(
        'id' => 'H-16', 'label' => 'Yedekleme aracı', 'pass' => $has_backup_plugin || $host_ack_valid, 'severity' => 'medium',
        'desc' => $has_backup_plugin ? 'Bilinen bir yedekleme eklentisi aktif tespit edildi.'
            : ($host_ack_valid ? 'Hosting yedeği var (' . wp_date('d.m.Y', $host_ack) . ' tarihinde siz işaretlediniz; yılda bir yeniden sorulur).'
                : 'Bilinen bir yedekleme eklentisi tespit edilemedi. Hosting panelinizdeki yedek (xCloud, cPanel JetBackup vb.) buradan görülemez.'),
        'fix' => $has_backup_plugin || $host_ack_valid ? null : 'Hostinginizde düzenli yedek açıksa "Hostingimde yedek var" ile işaretleyin; yoksa UpdraftPlus gibi bir eklenti kurun ya da hosting yedeğini açın.',
        'action' => !$has_backup_plugin && !$host_ack_valid ? 'backup_ack' : null,
    );

    // Google itibar kontrolü: yalnız panelden kesin sonuç geldiyse puana girer.
    $rep = function_exists('ghkale_reputation_get') ? ghkale_reputation_get() : null;
    if ($rep && in_array($rep['status'], array('clean', 'flagged'), true)) {
        $flagged = $rep['status'] === 'flagged';
        $checks[] = array(
            'id' => 'H-20', 'label' => 'Google tehlikeli site listesi', 'pass' => !$flagged, 'severity' => 'critical',
            'desc' => $flagged ? 'Google bu siteyi tehlikeli olarak listeliyor; tarayıcılar ziyaretçiye uyarı gösteriyor.' : 'Google Web Risk listesinde değil (' . wp_date('d.m.Y', $rep['checked_at']) . ').',
            'fix' => $flagged ? 'Sayfanın üstündeki Google kartındaki adımları izleyin.' : null,
        );
    }

    return $checks;
}

// --- 6, 10-12, 14, 17-19: sitenin kendi URL'sine öz-istek gerektiren kontroller ---
function ghkale_health_http_checks() {
    $checks = array();
    $base = home_url();

    $rest_users = wp_remote_get($base . '/wp-json/wp/v2/users', array('timeout' => 8));
    $rest_exposes_users = !is_wp_error($rest_users) && wp_remote_retrieve_response_code($rest_users) === 200
        && is_array(json_decode(wp_remote_retrieve_body($rest_users), true));
    $checks[] = array(
        'id' => 'H-06', 'label' => 'REST API kullanıcı listesi', 'pass' => !$rest_exposes_users, 'severity' => 'medium',
        'desc' => $rest_exposes_users ? '/wp-json/wp/v2/users herkese açık kullanıcı adı listesi veriyor — kaba kuvvet saldırıları için hedef listesi sağlar.' : 'Kullanıcı listesi herkese açık değil.',
        'fix' => $rest_exposes_users ? "Bir güvenlik eklentisiyle veya add_filter('rest_endpoints', ...) ile bu uç noktayı kısıtlayın." : null,
    );

    $uploads = wp_upload_dir(null, false);
    $index_resp = wp_remote_get(trailingslashit($uploads['baseurl']), array('timeout' => 8));
    $index_body = is_wp_error($index_resp) ? '' : wp_remote_retrieve_body($index_resp);
    $listing_open = (bool) preg_match('/Index of \/|<title>Index of/i', $index_body);
    $checks[] = array(
        'id' => 'H-10', 'label' => 'Dizin listeleme (uploads/)', 'pass' => !$listing_open, 'severity' => 'medium',
        'desc' => $listing_open ? 'uploads/ dizini tarayıcıdan doğrudan listelenebiliyor.' : 'Dizin listeleme kapalı.',
        'fix' => $listing_open ? '.htaccess\'e "Options -Indexes" ekleyin.' : null,
    );

    // Çekirdek dosyalar WordPress adresinde (site_url), debug.log içerik klasöründe (content_url).
    $exposed_files = array();
    foreach (array('readme.html', 'license.txt', 'wp-config.php.bak', 'wp-config.php.old', 'wp-config.old.php', '.git/HEAD', '.env') as $f) {
        $exposed_files[$f] = site_url('/' . $f);
    }
    $exposed_files['wp-content/debug.log'] = content_url('/debug.log');
    $found_exposed = array();
    foreach ($exposed_files as $path => $url) {
        $resp = wp_remote_get($url, array('timeout' => 6));
        if (!is_wp_error($resp) && wp_remote_retrieve_response_code($resp) === 200) {
            $found_exposed[] = $path;
        }
    }
    $version_files_found = array_intersect($found_exposed, array('readme.html', 'license.txt'));
    $backup_files_found = array_intersect($found_exposed, array('wp-config.php.bak', 'wp-config.php.old', 'wp-config.old.php'));
    $source_env_found = array_intersect($found_exposed, array('.git/HEAD', 'wp-content/debug.log', '.env'));

    $checks[] = array(
        'id' => 'H-11', 'label' => 'Sürüm ifşa eden dosyalar (readme.html/license.txt)', 'pass' => !$version_files_found, 'severity' => 'low',
        'desc' => $version_files_found ? ('Erişilebilir: ' . implode(', ', $version_files_found) . ' — WordPress sürümünü ifşa edebilir.') : 'Bulunamadı.',
        'fix' => $version_files_found ? 'Bu dosyaları silin veya .htaccess ile erişimi engelleyin.' : null,
    );
    $checks[] = array(
        'id' => 'H-17', 'label' => 'Erişilebilir yedek/eski yapılandırma dosyaları', 'pass' => !$backup_files_found, 'severity' => 'critical',
        'desc' => $backup_files_found ? ('Herkese açık erişilebilir: ' . implode(', ', $backup_files_found) . ' — genelde veritabanı şifresi dahil ham yapılandırma içerir.') : 'Bilinen yedek dosya adları herkese açık bulunamadı.',
        'fix' => $backup_files_found ? 'Bu dosyaları webroot dışına taşıyın veya derhal silin.' : null,
    );
    $checks[] = array(
        'id' => 'H-18', 'label' => 'Kaynak kontrolü/log/ortam dosyası ifşası', 'pass' => !$source_env_found, 'severity' => 'critical',
        'desc' => $source_env_found ? ('Herkese açık erişilebilir: ' . implode(', ', $source_env_found)) : '.git, debug.log ve .env bilinen yollarda herkese açık bulunamadı.',
        'fix' => $source_env_found ? 'debug.log\'u webroot dışına taşıyın (WP_DEBUG_LOG bir yol belirtebilir), .git dizinini sunucudan kaldırın, .env dosyasını webroot dışına alın.' : null,
    );

    $home_url_https = strpos($base, 'https://') === 0;
    $checks[] = array(
        'id' => 'H-12', 'label' => 'HTTPS zorunluluğu', 'pass' => $home_url_https, 'severity' => 'high',
        'desc' => $home_url_https ? 'Site URL\'si HTTPS.' : 'Site URL\'si HTTPS değil.',
        'fix' => $home_url_https ? null : 'SSL sertifikası kurup Ayarlar > Genel\'den site/ana sayfa URL\'lerini https:// olarak güncelleyin.',
    );

    // H-14 eskiden uploads/ yanıtının başlıklarına bakıyordu -- nginx statik
    // dizinlere PHP sayfalarından farklı başlık gönderebildiği için yanlış
    // sonuç verebiliyordu. Artık ziyaretçinin gördüğü ana sayfa yanıtı
    // (aynı istek H-19 için de kullanılıyor).
    $generator_resp = wp_remote_get($base . '/', array('timeout' => 8));
    $home_hsts = is_wp_error($generator_resp) ? '' : wp_remote_retrieve_header($generator_resp, 'strict-transport-security');
    if (is_array($home_hsts)) {
        $home_hsts = implode(', ', $home_hsts);
    }
    $hsts_present = $home_hsts !== '';
    $checks[] = array(
        'id' => 'H-14', 'label' => 'HSTS başlığı', 'pass' => $hsts_present, 'severity' => 'medium',
        'desc' => $hsts_present ? ('Strict-Transport-Security başlığı gönderiliyor: ' . $home_hsts) : 'Ana sayfa yanıtında HSTS başlığı bulunamadı.',
        'fix' => $hsts_present ? null : 'Koruma > Sertleştirme sekmesinden HSTS\'yi açın (açık olduğu halde bu uyarı çıkıyorsa sayfa önbelleğini temizleyin).',
    );

    $generator_body = is_wp_error($generator_resp) ? '' : wp_remote_retrieve_body($generator_resp);
    $generator_exposed = (bool) preg_match('/name=["\']generator["\'][^>]*WordPress\s+[\d.]+/i', $generator_body);
    $checks[] = array(
        'id' => 'H-19', 'label' => 'WordPress sürüm meta etiketi', 'pass' => !$generator_exposed, 'severity' => 'low',
        'desc' => $generator_exposed ? 'Sayfa kaynağında WordPress sürüm numarası açık.' : 'Sürüm meta etiketi gizli.',
        'fix' => $generator_exposed ? "functions.php'ye ekleyin: remove_action('wp_head', 'wp_generator');" : null,
    );

    if (function_exists('ghkale_uploads_php_health_check')) {
        $checks[] = ghkale_uploads_php_health_check();
    }
    if (function_exists('ghkale_aw_health_check')) {
        $checks[] = ghkale_aw_health_check();
    }
    if (function_exists('ghkale_lw_health_check')) {
        $checks[] = ghkale_lw_health_check();
    }
    if (function_exists('ghkale_sl_health_check')) {
        $checks[] = ghkale_sl_health_check();
    }
    if (function_exists('ghkale_ap_health_check')) {
        $checks[] = ghkale_ap_health_check();
    }
    if (function_exists('ghkale_pw_health_check')) {
        $checks[] = ghkale_pw_health_check();
    }
    if (function_exists('ghkale_vw_health_check')) {
        $checks[] = ghkale_vw_health_check();
    }
    if (function_exists('ghkale_ssg_health_check')) {
        $checks[] = ghkale_ssg_health_check();
    }
    if (function_exists('ghkale_ub_health_check')) {
        $checks[] = ghkale_ub_health_check();
    }
    if (function_exists('ghkale_nw_health_check')) {
        $checks[] = ghkale_nw_health_check();
    }
    if (function_exists('ghkale_ow_health_check')) {
        $checks[] = ghkale_ow_health_check();
    }
    if (function_exists('ghkale_pa_health_check') && ($pa = ghkale_pa_health_check())) {
        $checks[] = $pa;
    }
    if (function_exists('ghkale_sx_health_check') && ($sx = ghkale_sx_health_check())) {
        $checks[] = $sx;
    }

    return $checks;
}
