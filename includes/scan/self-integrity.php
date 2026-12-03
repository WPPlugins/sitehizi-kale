<?php
/**
 * Kale'nin kendi klasörünün bütünlüğü (0.9.118).
 *
 * Kural dosyaları aradığı zararlı kalıpları metin olarak içerdiği için Kale
 * kendi klasörünü kural taramasından geçiremez. Eskiden klasör tamamen
 * atlanıyordu; saldırganın Kale klasörüne koyduğu bir dosya görünmüyordu.
 *
 * Artık paket üretilirken her dosyanın md5'i kale-manifest.php'ye yazılır
 * (tools/build-wporg.sh, ~/bin/shield-yayinla.sh). Tarama:
 *  - listedeki ve özeti tutan dosyayı atlar (güvenilir),
 *  - özeti tutmayan dosyayı "değiştirilmiş" diye yüksek önemde raporlar
 *    (kural taramasına sokmaz: değiştirilmiş kural dosyası binlerce sahte
 *    eşleşme üretir; tek bulgu yeter),
 *  - listede olmayan dosyayı raporlar VE normal kural taramasından geçirir.
 * Liste yoksa ya da başka sürüme aitse (depodan elle kurulmuş geliştirme
 * kopyası) eski davranış: klasör atlanır.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_self_dir_relative() {
    static $rel = null;
    if ($rel === null) {
        $rel = trim(ghkale_rel_path(ghkale_self_dir()), '/');
    }
    return $rel;
}

/** array('version' => ..., 'files' => array(göreli yol => md5)) ya da null. */
function ghkale_self_manifest() {
    static $m = false;
    if ($m === false) {
        $m = null;
        $f = plugin_dir_path(GHKALE_SHIELD_PLUGIN_FILE) . 'kale-manifest.php';
        if (is_readable($f)) {
            $data = include $f;
            if (is_array($data) && isset($data['files']) && is_array($data['files'])
                && isset($data['version']) && $data['version'] === GHKALE_SHIELD_VERSION) {
                $m = $data;
            }
        }
    }
    return $m;
}

/**
 * Tarama döngüsü için: Kale klasöründeki dosyanın durumu.
 * 'not_self' | 'verified' | 'modified' | 'unexpected'
 */
function ghkale_self_check($abs_path, $relative) {
    $dir = ghkale_self_dir_relative();
    if ($dir === '' || strpos($relative, $dir . '/') !== 0) {
        return 'not_self';
    }
    $m = ghkale_self_manifest();
    if ($m === null) {
        return 'verified'; // liste yok: eski davranış (klasör güvenilir sayılır)
    }
    $inner = substr($relative, strlen($dir) + 1);
    if ($inner === 'kale-manifest.php') {
        return 'verified';
    }
    if (!isset($m['files'][$inner])) {
        return 'unexpected';
    }
    return hash_equals((string) $m['files'][$inner], (string) @md5_file($abs_path)) ? 'verified' : 'modified';
}
