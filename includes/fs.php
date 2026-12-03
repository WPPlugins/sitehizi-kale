<?php
/**
 * Dosya sistemi yardımcıları (0.9.115): rmdir/chmod/taşıma işlemleri
 * WordPress'in kendi WP_Filesystem_Direct sınıfıyla yapılır. Kale bu
 * işlemleri kendi dosyaları ve tarama/karantina sırasında, kimlik bilgisi
 * soran bir FTP katmanı olmadan, doğrudan diskte yapmak zorunda.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_fs() {
    static $fs = null;
    if ($fs === null) {
        require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
        $fs = new WP_Filesystem_Direct(null);
    }
    return $fs;
}

function ghkale_fs_rmdir($dir) {
    return ghkale_fs()->rmdir($dir);
}

function ghkale_fs_chmod($path, $mode) {
    return ghkale_fs()->chmod($path, $mode);
}

/** Hedef yokken taşır (üzerine yazmaz). */
function ghkale_fs_move($from, $to) {
    return ghkale_fs()->move($from, $to, false);
}

/** Siler ve gerçekten silindi mi döner (wp_delete_file 6.7 öncesi değer döndürmez). */
function ghkale_fs_delete($path) {
    wp_delete_file($path);
    clearstatcache(true, $path);
    return !file_exists($path);
}

/*
 * Site yolları (0.9.123). Bulgular dosyayı WordPress köküne göre göreli yolla
 * tutar ("wp-content/plugins/x/y.php"). İçerik, eklenti, mu-plugins ve uploads
 * klasörleri kökün dışına taşınmış olabilir; her biri burada göreli bir öneke
 * eşlenir, böylece her göreli yol gerçek dosyaya geri çözülür. Eklentinin
 * hiçbir yerinde mutlak yol elle kurulmaz: ghkale_abs_path() / ghkale_rel_path().
 *
 * Kaynaklar: içerik WP_CONTENT_DIR, eklentiler bu eklentinin bulunduğu klasörün
 * üstü (plugin_dir_path), mu-plugins WPMU_PLUGIN_DIR, uploads wp_upload_dir().
 * Çekirdek dosyalar (wp-admin, wp-includes, wp-config.php, kök index.php)
 * yalnız WordPress kurulum kökünde olabilir; kökün tek kaynağı ghkale_core_root().
 */

/** WordPress kurulum kökü (çekirdek dosyaların klasörü), normalize, sonda "/" ile. */
function ghkale_core_root() {
    static $r = null;
    return $r !== null ? $r : ($r = trailingslashit(wp_normalize_path(ABSPATH)));
}

/** Eklentiler klasörü: bu eklentinin klasörünün bir üstü. */
function ghkale_plugins_dir() {
    static $r = null;
    return $r !== null ? $r : ($r = untrailingslashit(wp_normalize_path(dirname(plugin_dir_path(GHKALE_SHIELD_PLUGIN_FILE)))));
}

/** Bu eklentinin kendi klasörü (sonda "/" yok). */
function ghkale_self_dir() {
    static $r = null;
    return $r !== null ? $r : ($r = untrailingslashit(wp_normalize_path(plugin_dir_path(GHKALE_SHIELD_PLUGIN_FILE))));
}

/** Kökten göreli ad; klasör kökün dışındaysa varsayılan ad (ghkale_abs_path bu adı gerçek klasöre çözer). */
function ghkale_rel_dir($abs_dir, $fallback) {
    $root = ghkale_core_root();
    $dir = untrailingslashit(wp_normalize_path((string) $abs_dir));
    return ($dir !== '' && strpos($dir . '/', $root) === 0) ? substr($dir, strlen($root)) : $fallback;
}

/**
 * Göreli önek => mutlak klasör (sonda "/" yok). En uzun önek önce gelir;
 * '' öneki çekirdek kökü.
 */
function ghkale_dir_map() {
    static $map = null;
    if ($map !== null) {
        return $map;
    }
    $content = ghkale_content_dir();
    $content_rel = ghkale_rel_dir($content, 'wp-content');
    $up = wp_upload_dir(null, false);
    $dirs = array(
        array(ghkale_plugins_dir(), $content_rel . '/plugins'),
        array(ghkale_mu_dir(), $content_rel . '/mu-plugins'),
        array(untrailingslashit(wp_normalize_path((string) ($up['basedir'] ?? ''))), $content_rel . '/uploads'),
        array($content, 'wp-content'),
    );
    $map = array();
    foreach ($dirs as $d) {
        if ($d[0] === '') {
            continue;
        }
        $rel = ghkale_rel_dir($d[0], $d[1]);
        if (!isset($map[$rel])) {
            $map[$rel] = $d[0];
        }
    }
    uksort($map, function ($a, $b) {
        return strlen($b) - strlen($a);
    });
    $map[''] = untrailingslashit(ghkale_core_root());
    return $map;
}

/** Göreli yol → gerçek mutlak yol (taşınmış klasörler dahil). */
function ghkale_abs_path($relative) {
    $rel = ltrim(wp_normalize_path((string) $relative), '/');
    foreach (ghkale_dir_map() as $prefix => $dir) {
        if ($prefix === '' || $rel === $prefix || strpos($rel, $prefix . '/') === 0) {
            $rest = ltrim(substr($rel, strlen($prefix)), '/');
            return $rest === '' ? $dir : $dir . '/' . $rest;
        }
    }
    return ghkale_core_root() . $rel;
}

/** Mutlak yol → göreli yol (ghkale_abs_path'in tersi). Bilinen klasörlerin dışındaysa normalize mutlak yol döner. */
function ghkale_rel_path($abs) {
    $abs = wp_normalize_path((string) $abs);
    static $by_dir = null;
    if ($by_dir === null) {
        $by_dir = array_flip(ghkale_dir_map());
        uksort($by_dir, function ($a, $b) {
            return strlen($b) - strlen($a);
        });
    }
    foreach ($by_dir as $dir => $prefix) {
        if ($abs === $dir || strpos($abs, $dir . '/') === 0) {
            return ltrim($prefix . '/' . ltrim(substr($abs, strlen($dir)), '/'), '/');
        }
    }
    return $abs;
}

/** Taranacak kök klasörler: çekirdek kökü + kökün dışında kalan içerik/eklenti/uploads klasörleri. */
function ghkale_scan_roots() {
    $roots = array();
    $dirs = array_values(ghkale_dir_map());
    usort($dirs, function ($a, $b) {
        return strlen($a) - strlen($b);
    });
    foreach ($dirs as $d) {
        foreach ($roots as $r) {
            if ($d === $r || strpos($d . '/', $r . '/') === 0) {
                continue 2;
            }
        }
        if (is_dir($d)) {
            $roots[] = $d;
        }
    }
    return $roots;
}

/** İçerik klasörü (WP_CONTENT_DIR; kökün dışında olabilir). Sonda "/" yok. */
function ghkale_content_dir() {
    return untrailingslashit(wp_normalize_path(WP_CONTENT_DIR));
}

/** mu-plugins klasörü (WPMU_PLUGIN_DIR). Sonda "/" yok. */
function ghkale_mu_dir() {
    return untrailingslashit(wp_normalize_path(WPMU_PLUGIN_DIR));
}

/** Sitenin ana adresinin karşılığı olan klasör (get_home_path()); kök .htaccess ve doğrulama dosyaları burada. Sonda "/" var. */
function ghkale_home_dir() {
    if (!function_exists('get_home_path')) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }
    return trailingslashit(wp_normalize_path(get_home_path()));
}

/** Gerçek (realpath) yol sitenin taranan klasörlerinden birinin içinde mi; dosya silen/yazan araçların sınır kontrolü. */
function ghkale_path_inside_site($real_abs) {
    if (!$real_abs) {
        return false;
    }
    $real_abs = wp_normalize_path($real_abs);
    foreach (ghkale_scan_roots() as $root) {
        $r = realpath($root);
        if ($r && strpos($real_abs . '/', trailingslashit(wp_normalize_path($r))) === 0) {
            return true;
        }
    }
    return false;
}

/** Kök .htaccess (WordPress'in kendi yazdığı yer: get_home_path()). */
function ghkale_root_htaccess_path() {
    return ghkale_home_dir() . '.htaccess';
}

function ghkale_content_rel() {
    static $r = null;
    return $r !== null ? $r : ($r = ghkale_rel_dir(ghkale_content_dir(), 'wp-content'));
}

function ghkale_plugins_rel() {
    static $r = null;
    return $r !== null ? $r : ($r = ghkale_rel_dir(ghkale_plugins_dir(), ghkale_content_rel() . '/plugins'));
}

function ghkale_mu_rel() {
    static $r = null;
    return $r !== null ? $r : ($r = ghkale_rel_dir(ghkale_mu_dir(), ghkale_content_rel() . '/mu-plugins'));
}

function ghkale_uploads_rel() {
    static $r = null;
    if ($r === null) {
        $up = wp_upload_dir(null, false);
        $r = ghkale_rel_dir($up['basedir'] ?? '', ghkale_content_rel() . '/uploads');
    }
    return $r;
}

/** Eklenti (klasör adıyla) kurulu mu — get_plugins() listesinden. */
function ghkale_plugin_installed($slug) {
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    foreach (array_keys(get_plugins()) as $file) {
        if (strpos($file, $slug . '/') === 0) {
            return true;
        }
    }
    return false;
}

/**
 * Göreli yolu desen karşılaştırması için standart biçime çevirir: taşınmış
 * eklenti/mu-plugins/uploads/içerik klasörü "wp-content/..." olarak yazılır.
 * Diskte yol kurmak için KULLANILMAZ; yalnız eşleştirme içindir.
 */
function ghkale_canon_rel($relative) {
    static $map = null;
    if ($map === null) {
        $map = array();
        foreach (array(
            ghkale_plugins_rel() => 'wp-content/plugins',
            ghkale_mu_rel() => 'wp-content/mu-plugins',
            ghkale_uploads_rel() => 'wp-content/uploads',
            ghkale_content_rel() => 'wp-content',
        ) as $real => $canon) {
            if ($real !== $canon) {
                $map[$real] = $canon;
            }
        }
    }
    foreach ($map as $real => $canon) {
        if ($relative === $real || strpos((string) $relative, $real . '/') === 0) {
            return $canon . substr($relative, strlen($real));
        }
    }
    return $relative;
}
