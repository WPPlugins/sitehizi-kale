<?php
/**
 * Bilinen zararsız üçüncü-parti desenleri -- gerçek bir taramada (2026-09-18,
 * seomentum.com) 12 bulgudan neredeyse tamamı bu desenlere ait çıktı (Imunify
 * WAF kural dosyası, phpseclib kütüphanesi, Perfmatters'in kendi snippet
 * depolama dizini). Kural motoru bunları İÇERİK olarak GERÇEKTEN eşleştiriyor
 * (yanlış değil) ama BAĞLAM eksik -- bilmeyen bir kullanıcı ne yapacağını
 * bilemiyor. Bu modül o bağlamı ekliyor. Bulguyu GİZLEMİYOR (kötü amaçlı bir
 * dosya aynı yolu taklit edebilir), sadece açıklama + görsel önceliği
 * düzeltiyor -- ham önem derecesi/aksiyon butonları hâlâ orada.
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * $relative_path için bilinen bir desen eşleşiyorsa açıklama dizisini
 * ({'key','title','note'}) döner, eşleşmiyorsa null.
 */
function ghkale_scan_known_source_note($relative_path) {
    static $patterns = null;
    if ($patterns === null) {
        $patterns = array(
            array(
                'key' => 'imunify',
                'title' => 'Imunify güvenlik aracı dosyaları',
                'match' => '#^(?!wp-content/uploads/)(.*/)?imunify-security/#', // uploads altı sayılmaz (0.9.108)
                'note' => 'Imunify360/ImunifyAV (cPanel host güvenlik aracı) tarafından bırakılan bir kural/imza veritabanı dosyası — kendi WAF imzalarını (CVE referansları, saldırı kalıpları) içerdiği için tarama kurallarını doğal olarak tetikliyor. Genellikle zararsız, host değişince/temizlenince kalıntı olarak kalabilir.',
            ),
            array(
                'key' => 'phpseclib',
                'title' => 'phpseclib şifreleme kütüphanesi',
                'match' => '#^wp-content/(plugins|themes|mu-plugins)/[^/]+/(.+/)?vendor/phpseclib/#', // yalnız eklenti/tema içinde (0.9.108)
                'note' => 'phpseclib — yaygın kullanılan açık kaynak PHP kripto/SSH kütüphanesi (başka bir eklentinin bağımlılığı). SSH/anahtar ile ilgili metinleri kütüphanenin normal işlevi gereği içeriyor.',
            ),
            array(
                'key' => 'perfmatters',
                'title' => 'Perfmatters kod parçacıkları',
                'match' => '#^wp-content/uploads/perfmatters/code-snippets/#',
                'verify' => 'ghkale_scan_known_source_is_perfmatters_active',
                'note' => 'Perfmatters eklentisinin "Kod Snippet Yöneticisi" özelliğinin kendi dosya deposu — bu dizinde PHP dosyası bulunması, Perfmatters aktifse beklenen/dokümante edilmiş davranış.',
            ),
            // xCloud sunucu paneli site köküne file-manager-<rastgele harfler>.php adıyla
            // Tiny File Manager bırakıyor (2026-10-29, kullanıcı teyidi). Yalnız ada
            // bakmak taklide açık olduğu için dosyanın başında Tiny File Manager
            // imzası da aranıyor.
            array(
                'key' => 'xcloud-fm',
                'title' => 'xCloud dosya yöneticisi',
                'match' => '#^file-manager-[a-z0-9]{10,24}\\.php$#',
                'verify' => 'ghkale_scan_known_source_is_tiny_fm',
                'no_bulk' => true, // tek tıkla toplu yoksayılmaz (0.9.114)
                'note' => 'xCloud sunucu panelinin site köküne koyduğu dosya yöneticisi (Tiny File Manager). Tarayıcıdan dosya düzenlemeye izin verdiği için kurallara takılıyor. xCloud kullanıyorsanız beklenen dosya; kullanmıyorsanız ya da siz koymadıysanız karantinaya alın.',
            ),
            // 2026-11-16 (sitehizi.com): Novamira (yapay zekâ ile WordPress yönetimi) WP-CLI/PHP çalıştıran
            // yeteneklerinde komut adları (whoami, cmd.exe) geçiyor -> GH-041 bileşik kuralı doğru eşleşiyor
            // ama bağlam eksik. Eklentinin ana dosyasındaki başlık imzasıyla doğrulanır.
            array(
                'key' => 'novamira',
                'title' => 'Novamira (yapay zekâ ile WordPress yönetimi)',
                'match' => '#^wp-content/plugins/novamira/#',
                'verify' => 'ghkale_scan_known_source_is_novamira',
                'note' => 'Novamira, yapay zekâ asistanının WordPress\'te komut ve kod çalıştırmasını sağlayan bir eklenti. Bu yeteneği sağlayan dosyalar komut adları içerdiği için kurallara takılıyor. Novamira\'yı siz kurduysanız ve kullanıyorsanız beklenen durum. Kullanmıyorsanız eklentiyi silin: etkin değilken de dosyaları sunucuda durur.',
            ),
            // 2026-11-16 (sitehizi.com): Code Snippets parçacıkları eval ile çalışır; parçacıkla kurulan her
            // zamanlanmış görev GH-DB-CRON "eval ile üretilmiş kod" nedenine takılıyordu. Görevin TÜM kodu
            // Code Snippets'ten geliyor ve görev adı etkin bir parçacıkta geçiyorsa bilinen kaynak sayılır.
            array(
                'key' => 'code-snippets-cron',
                'title' => 'Code Snippets parçacığıyla kurulan zamanlanmış görevler',
                'match' => '/^cron#.+/',
                'verify' => 'ghkale_scan_known_source_is_snippet_cron',
                'note' => 'Bu zamanlanmış görevler Code Snippets eklentisindeki etkin parçacıklardan çalışıyor. Code Snippets parçacıkları her zaman bu biçimde (eval ile) çalıştığı için kurala takılıyor. Parçacıkları siz ya da siteyi yöneten kişi eklediyse sorun yok. Tanımadığınız bir parçacık varsa Code Snippets ekranında devre dışı bırakın.',
            ),
        );
    }
    foreach ($patterns as $p) {
        if (preg_match($p['match'], ghkale_canon_rel($relative_path)) && (empty($p['verify']) || call_user_func($p['verify'], $relative_path))) {
            return $p;
        }
    }
    return null;
}

/** Novamira eklentisinin ana dosyası gerçekten Novamira mı (başlık imzası). */
function ghkale_scan_known_source_is_novamira($relative_path) {
    if (!in_array('novamira/novamira.php', (array) get_option('active_plugins', array()), true)) {
        return false;
    }
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $d = get_plugins()['novamira/novamira.php'] ?? null;
    return is_array($d) && ($d['Name'] ?? '') === 'Novamira' && strpos(($d['PluginURI'] ?? '') . ' ' . ($d['AuthorURI'] ?? ''), 'novamira.ai') !== false;
}

/**
 * cron#<hook>: görevin bütün kodu Code Snippets'in eval'inden mi geliyor ve görev adı etkin bir parçacıkta geçiyor mu.
 * Tek bir kod parçası bile başka yerden (eval dışı ya da başka eklentiden) geliyorsa false -- bulgu incelemede kalır.
 */
function ghkale_scan_known_source_is_snippet_cron($relative_path) {
    global $wp_filter, $wpdb;
    $hook = substr($relative_path, 5);
    if ($hook === '' || empty($wp_filter[$hook]) || !is_object($wp_filter[$hook]) || !function_exists('ghkale_dbscan_callback_file')) {
        return false;
    }
    $any = false;
    foreach ($wp_filter[$hook]->callbacks as $callbacks) {
        foreach ($callbacks as $cb) {
            $file = (string) ghkale_dbscan_callback_file($cb['function']);
            if (strpos($file, "eval()'d code") === false || strpos(wp_normalize_path($file), '/code-snippets/') === false) {
                return false;
            }
            $any = true;
        }
    }
    if (!$any) {
        return false;
    }
    $table = $wpdb->prefix . 'snippets';
    if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) !== $table) {
        return false;
    }
    $n = (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i WHERE active = 1 AND code LIKE %s', $table, '%' . $wpdb->esc_like($hook) . '%'));
    return $n > 0;
}

/** Perfmatters etkin değilse uploads/perfmatters altındaki PHP bilinen kaynak sayılmaz. */
function ghkale_scan_known_source_is_perfmatters_active($relative_path) {
    return in_array('perfmatters/perfmatters.php', (array) get_option('active_plugins', array()), true);
}

/**
 * Dosyanın ilk 2 KB'ında Tiny File Manager imzası var mı ve site gerçekten
 * xCloud'da mı (xCloud'un kendi mu-plugin'i: xcloud-auto-login.php). 0.9.114:
 * xCloud olmayan sitede aynı adlı dosya saldırganın bıraktığı dosya
 * yöneticisi olabilir -- bilinen sayılmaz, inceleme listesinde kalır.
 */
function ghkale_scan_known_source_is_tiny_fm($relative_path) {
    if (!is_file(ghkale_mu_dir() . '/xcloud-auto-login.php')) {
        return false;
    }
    $head = @file_get_contents(ghkale_abs_path($relative_path), false, null, 0, 2048);
    return is_string($head) && strpos($head, 'Tiny File Manager') !== false;
}
