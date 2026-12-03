<?php
/**
 * Ücretli eklentiler ve temalar için "Kale'nin kaydettiği hal". Bunların
 * wordpress.org özeti yok (GH-PLUGIN kontrolü çalışmaz); bu yüzden ilk
 * taramada PHP/JS dosyalarının parmak izi kaydedilir, aynı sürüm kaldıkça
 * sonraki taramalarda her değişiklik (GH-BASE) ve yeni PHP dosyası
 * (GH-BASE-EXTRA) işaretlenir. Sürüm değişince (güncelleme) kayıt yenilenir.
 *
 * Sınır: Kale kurulmadan önce değişmiş dosyayı göremez -- kayıt o anki
 * hali "bilinen iyi" kabul eder. Bilerek yapılan değişiklikte bulgu
 * Yoksay'la kabul edilir; eşleşen parçada dosyanın özeti olduğu için dosya
 * yeniden değişene kadar sorulmaz.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_BASELINE_MAX_FILES', 5000);

/** Bu dosya bir kayıt bileşenine mi ait: array(anahtar, iç yol, ad, sürüm) ya da null. */
function ghkale_baseline_component($relative) {
    if (!preg_match('~^wp-content/(plugins|themes)/([^/]+)/(.+)$~', ghkale_canon_rel($relative), $m)) {
        return null;
    }
    if (!preg_match('~\.(php\d?|phtml|phar|js)$|(^|/)\.htaccess$~i', $m[3])) {
        return null;
    }
    static $cache = array();
    $key = $m[1] . ':' . $m[2];
    if (!array_key_exists($key, $cache)) {
        $cache[$key] = null;
        if ($m[1] === 'plugins') {
            $versions = ghkale_plugin_checksums_versions();
            if (isset($versions[$m[2]])) {
                $v = $versions[$m[2]];
                $map = ghkale_plugin_checksums_get($m[2], $v['version']);
                // wordpress.org özeti varsa GH-PLUGIN zaten bakıyor; geçici hatada (null) bu tur atlanır.
                if ($map === false) {
                    $cache[$key] = array('name' => $v['name'], 'version' => $v['version']);
                }
            }
        } else {
            $t = wp_get_theme($m[2]);
            if ($t->exists()) {
                $cache[$key] = array('name' => $t->get('Name'), 'version' => (string) $t->get('Version'));
            }
        }
    }
    return $cache[$key] ? array($key, $m[3], $cache[$key]['name'], $cache[$key]['version']) : null;
}

/** Tarama döngüsünden. */
function ghkale_baseline_collect($abs_path, $relative, &$state) {
    $c = ghkale_baseline_component($relative);
    if (!$c) {
        return;
    }
    list($key, $inner, $name, $version) = $c;
    if (!isset($state[$key])) {
        $state[$key] = array('name' => $name, 'version' => $version, 'files' => array(), 'abs' => array());
    }
    if (count($state[$key]['files']) < GHKALE_BASELINE_MAX_FILES) {
        $state[$key]['files'][$inner] = (string) @md5_file($abs_path);
        $state[$key]['abs'][$inner] = $abs_path;
    }
}

function ghkale_baseline_option($key) {
    return 'ghkale_bl_' . md5($key);
}

/** Döngüden sonra: kaydı oluştur/yenile ya da karşılaştırıp bulgu yaz. Yazılan bulgu sayısını döner. */
function ghkale_baseline_finish($scan_id, $state) {
    $count = 0;
    $summary = array();
    foreach ($state as $key => $s) {
        $opt = ghkale_baseline_option($key);
        $stored = get_option($opt);
        if (!is_array($stored) || ($stored['version'] ?? null) !== $s['version']) {
            update_option($opt, array('key' => $key, 'version' => $s['version'], 'at' => time(), 'files' => $s['files']), false);
            $summary[$key] = array('name' => $s['name'], 'version' => $s['version'], 'state' => is_array($stored) ? 'renewed' : 'created', 'files' => count($s['files']), 'at' => time());
            continue;
        }
        $changed = 0;
        foreach ($s['files'] as $inner => $md5) {
            $rule = null;
            if (!isset($stored['files'][$inner])) {
                if (preg_match('~\.(php\d?|phtml|phar)$~i', $inner)) {
                    $rule = array('id' => 'GH-BASE-EXTRA', 'severity' => 'high', 'label' => sprintf('"%s" %s içinde, Kale\'in %s tarihinde kaydettiği halinde olmayan yeni PHP dosyası (sürüm değişmeden eklenmiş)', $s['name'], $s['version'], wp_date('d.m.Y', $stored['at'])));
                }
            } elseif ($stored['files'][$inner] !== $md5) {
                $rule = array('id' => 'GH-BASE', 'severity' => 'high', 'label' => sprintf('"%s" %s dosyası, Kale\'in %s tarihinde kaydettiği halinden farklı (sürüm değişmeden değiştirilmiş). Siz ya da geliştiriciniz düzenlediyseniz Yoksay deyin.', $s['name'], $s['version'], wp_date('d.m.Y', $stored['at'])));
            } else {
                continue;
            }
            if (empty($rule)) {
                continue;
            }
            ghkale_scan_record_finding($scan_id, 'baseline', $rule, $s['abs'][$inner], null, $key . ' ' . $s['version'] . ' md5:' . $md5);
            $count++;
            $changed++;
        }
        $summary[$key] = array('name' => $s['name'], 'version' => $s['version'], 'state' => 'compared', 'files' => count($s['files']), 'changed' => $changed, 'at' => (int) $stored['at']);
    }
    update_option('ghkale_baseline_summary', $summary, false);
    return $count;
}
