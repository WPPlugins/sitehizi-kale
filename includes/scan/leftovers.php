<?php
/**
 * Taşınma ve kurulum kalıntıları: önceki sunucunun/hostingin araçlarından
 * ya da kaldırılmış eklentilerden kalan, bu sunucuda hiçbir işe yaramayan
 * dosyalar. Zararlı değiller ama (1) her taramada güvenlik kurallarına
 * takılıp gerçek bulguları gölgeliyorlar, (2) bazıları (bakım sayfası,
 * önbellek drop-in'i) WordPress tarafından hâlâ yükleniyor. Kullanıcıya
 * "zararsız ama silin" diye, nedeniyle birlikte gösterilir.
 *
 * Her algılayıcı yalnız SOMUT bir kanıtla çalışır (araç bu sunucuda yok,
 * dosyadaki yol bu sunucuda yok, sahibi eklenti kurulu değil, dosya aylardır
 * güncellenmemiş). Emin olunamayan durumda kalıntı denmez.
 *
 * Temizlik silmez: her dosya karantinaya (şifreli, geri yüklenebilir)
 * alınır, boşalan klasörler kaldırılır.
 */

if (!defined('ABSPATH')) {
    exit;
}

/** Klasördeki en yeni dosyanın değişme zamanı (alt klasörler dahil, en fazla 2000 dosya). */
function ghkale_leftovers_newest_mtime($abs_dir) {
    $newest = 0;
    $n = 0;
    try {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($abs_dir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            $newest = max($newest, $f->getMTime());
            if (++$n > 2000) {
                break;
            }
        }
    } catch (\Throwable $e) {
        return 0;
    }
    return $newest;
}

/** Bir göreli yolun altındaki tüm dosyalar (göreli). Dosyaysa kendisi. */
function ghkale_leftovers_files($relative) {
    $abs = ghkale_abs_path($relative);
    if (is_file($abs)) {
        return array($relative);
    }
    $out = array();
    if (!is_dir($abs)) {
        return $out;
    }
    try {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($abs, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if ($f->isFile()) {
                $out[] = ghkale_rel_path($f->getPathname());
            }
        }
    } catch (\Throwable $e) {
        return $out;
    }
    return $out;
}

/** Eklenti klasörü kurulu mu (etkin olması gerekmez). */
function ghkale_leftovers_plugin_installed($slug) {
    return ghkale_plugin_installed($slug);
}

/**
 * Algılanan kalıntılar: array(key => array(title, why, paths[], clean_ok, note)).
 * clean_ok=false ise Temizle düğmesi yok, 'note' elle ne yapılacağını söyler.
 */
function ghkale_leftovers_detect() {
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $c = ghkale_content_rel(); // içerik klasörü taşınmış olabilir; yollar ghkale_abs_path() ile gerçek klasöre çözülür
    $items = array();

    // 1) Imunify (cPanel/CloudLinux): kural dosyasını sunucu sürekli
    // yeniler. 30 günden eski ve Imunify ikilileri bu sunucuda yoksa kalıntı.
    $imu = $c . '/imunify-security';
    if (is_dir(ghkale_abs_path($imu))) {
        $newest = ghkale_leftovers_newest_mtime(ghkale_abs_path($imu));
        $agent = @file_exists('/usr/bin/imunify360-agent') || @file_exists('/usr/bin/imunify-antivirus') || @is_dir('/var/imunify360');
        if ($newest && $newest < time() - 30 * DAY_IN_SECONDS && !$agent) {
            $items['imunify'] = array(
                'title' => 'Önceki sunucudan kalan Imunify dosyaları',
                'why' => 'Imunify, cPanel sunucularındaki bir güvenlik aracı. Bu klasör eski sunucunuzda oluşturulmuş; dosyalar ' . wp_date('d.m.Y', $newest) . ' tarihinden beri hiç güncellenmemiş ve Imunify bu sunucuda çalışmıyor. Zararlı değil, ama artık hiçbir işe yaramıyor ve içindeki saldırı imzaları yüzünden her taramada güvenlik kurallarına takılıyor.',
                'paths' => array($imu),
                'clean_ok' => true,
            );
        }
    }

    // 2) WP Toolkit (cPanel/Plesk) bakım sayfası: dosya kendi şablonunun
    // mutlak yolunu içeriyor; o yol bu sunucuda yoksa önceki hostingden kalmış.
    $mp = $c . '/maintenance.php';
    if (is_file(ghkale_abs_path($mp))) {
        $head = (string) @file_get_contents(ghkale_abs_path($mp), false, null, 0, 2048);
        if (stripos($head, 'GENERATED AUTOMATICALLY') !== false && preg_match('~(/[^\s\'"]+/maintenance/template\.phtml)~', $head, $m) && !@file_exists($m[1])) {
            $paths = array($mp);
            if (is_dir(ghkale_abs_path($c . '/maintenance'))) {
                $paths[] = $c . '/maintenance';
            }
            $items['wptoolkit-maintenance'] = array(
                'title' => 'Önceki hostingin bakım sayfası (WP Toolkit)',
                'why' => 'Eski hostinginizin WP Toolkit aracının oluşturduğu bakım ekranı. İçinde bu sunucuda olmayan bir yol geçiyor (' . $m[1] . '). WordPress güncelleme sırasında kısa süre bakım moduna girdiğinde bu dosyayı kullanır; silinince kendi standart bakım mesajını gösterir.',
                'paths' => $paths,
                'clean_ok' => true,
            );
        }
    }

    // 3) Taşıma/yedekleme araçlarının yazma izni testinden kalan boş dosyalar.
    $tw = glob(ghkale_abs_path($c . '/temp-write-test-*')) ?: array();
    $tw = array_values(array_filter($tw, function ($p) { return is_file($p) && filesize($p) === 0; }));
    if ($tw) {
        $items['temp-write-test'] = array(
            'title' => 'Yazma izni testinden kalan boş dosyalar',
            'why' => 'Taşıma ya da yedekleme aracının "bu klasöre yazabiliyor muyum" denemesi için oluşturduğu, içi boş (0 bayt) dosyalar. Silinmeleri gerekirdi, kalmışlar.',
            'paths' => array_map('ghkale_rel_path', $tw),
            'clean_ok' => true,
        );
    }

    // 4) Wordfence kaldırılmış ama güvenlik duvarı dosyaları kalmış. Önyükleme
    // (auto_prepend_file) hâlâ bu dosyayı gösteriyorsa dosyayı silmek siteyi
    // çökertir -- o durumda yalnız ne yapılacağı anlatılır.
    if (!ghkale_leftovers_plugin_installed('wordfence')) {
        $paths = array();
        foreach (array('wordfence-waf.php', $c . '/wflogs') as $p) {
            if (file_exists(ghkale_abs_path($p))) {
                $paths[] = $p;
            }
        }
        if ($paths) {
            $prepend = false;
            foreach (array('.user.ini', '.htaccess', 'php.ini') as $cfg) {
                if (is_readable(ghkale_abs_path($cfg)) && stripos((string) @file_get_contents(ghkale_abs_path($cfg)), 'wordfence-waf.php') !== false) {
                    $prepend = $cfg;
                    break;
                }
            }
            $items['wordfence'] = array(
                'title' => 'Kaldırılmış Wordfence\'in güvenlik duvarı dosyaları',
                'why' => 'Wordfence eklentisi kurulu değil, ama güvenlik duvarı dosyaları kalmış. Hiçbir koruma sağlamıyorlar.',
                'paths' => $paths,
                'clean_ok' => $prepend === false,
                'note' => $prepend ? "Önce {$prepend} dosyasındaki wordfence-waf.php satırını (auto_prepend_file) kaldırın; o satır dururken dosyayı silmek siteyi açılmaz hale getirir. Sonra burada Temizle düğmesi görünür." : '',
            );
        }
    }

    // 5) Önbellek drop-in'leri: sahibi eklenti kaldırılmışsa WordPress yine de
    // her istekte yükler. Sahibi dosyanın başlığından okunur.
    $owners = array(
        'LiteSpeed' => 'litespeed-cache', 'Redis Object Cache' => 'redis-cache', 'W3 Total Cache' => 'w3-total-cache',
        'WP Rocket' => 'wp-rocket', 'WP Super Cache' => 'wp-super-cache', 'WP Fastest Cache' => 'wp-fastest-cache',
        'SiteGround' => 'sg-cachepress', 'Breeze' => 'breeze', 'Hummingbird' => 'hummingbird-performance', 'Swift Performance' => 'swift-performance-lite',
    );
    foreach (array('advanced-cache.php', 'object-cache.php') as $dropin) {
        $p = $c . '/' . $dropin;
        if (!is_file(ghkale_abs_path($p))) {
            continue;
        }
        $head = (string) @file_get_contents(ghkale_abs_path($p), false, null, 0, 4096);
        foreach ($owners as $needle => $slug) {
            if (stripos($head, $needle) !== false) {
                if (!ghkale_leftovers_plugin_installed($slug) && !($slug === 'swift-performance-lite' && ghkale_leftovers_plugin_installed('swift-performance'))) {
                    $items['dropin-' . basename($dropin, '.php')] = array(
                        'title' => "Kaldırılmış {$needle} eklentisinin {$dropin} dosyası",
                        'why' => "Bu dosyayı {$needle} oluşturmuş, ama eklenti artık kurulu değil. WordPress dosyayı her sayfa açılışında yine de yüklüyor; işe yaramıyor, sorun da çıkarabilir. Silinince WordPress kendi varsayılanına döner.",
                        'paths' => array($p),
                        'clean_ok' => true,
                    );
                }
                break;
            }
        }
    }

    $cache = $items;
    return $cache;
}

/** Bulgunun dosyası bir kalıntının içinde mi; öyleyse kalıntı anahtarı. */
function ghkale_leftovers_owner_of($relative_path) {
    foreach (ghkale_leftovers_detect() as $key => $item) {
        foreach ($item['paths'] as $p) {
            if ($relative_path === $p || strpos($relative_path, rtrim($p, '/') . '/') === 0) {
                return $key;
            }
        }
    }
    return null;
}

