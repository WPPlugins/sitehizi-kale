<?php
/**
 * Layer-1 whitelist: WordPress core files that match the official
 * wordpress.org checksum for the running version are skipped entirely
 * (zero cost, zero false-positive risk) before any rule ever runs against
 * them. A core file that DOESN'T match is a strong signal on its own —
 * see ghkale_scan_core_deviation_severity() — and is reported without also
 * running the (slower, noisier) rule engine over it.
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Wraps WordPress's own get_core_checksums() (wp-admin/includes/update.php)
 * with a 12h transient cache so a scan doesn't hit api.wordpress.org every
 * run. Returns array of 'relative/path.php' => 'md5hash', or empty array on
 * fetch failure (caller must treat that as "whitelist unavailable", not as
 * "no core files exist").
 */
function ghkale_scan_get_core_checksums() {
    $version = get_bloginfo('version');
    $locale = get_locale();
    $cache_key = 'ghkale_core_checksums_' . md5($version . '_' . $locale);

    $cached = get_transient($cache_key);
    if (is_array($cached)) {
        return $cached;
    }

    if (!function_exists('get_core_checksums')) {
        require_once ABSPATH . 'wp-admin/includes/update.php';
    }

    $checksums = get_core_checksums($version, $locale);
    if (!is_array($checksums) && $locale !== 'en_US') {
        // Canlida bulundu (2026-09-18, seomentum.com): api.wordpress.org
        // henuz-yayinlanmis bir surum icin site'in kendi locale'ine (ornek:
        // tr_TR) ozel checksum yayinlamamis olabiliyor ({"checksums":false}
        // donuyor) AMA en_US istekte gercek veri var. Cekirdek PHP kaynagi
        // dile gore degismiyor (ceviriler ayri .mo dosyalarinda, bu
        // taramanin hic dokunmadigi dosyalar) -- bu yuzden en_US'e geri
        // donmek guvenli. DIKKAT: get_core_checksums($version, '') İŞE
        // YARAMAZ -- API bos ama VAR OLAN bir locale parametresini de
        // (locale=) "bilinmiyor" sayip false donuyor, parametrenin TAMAMEN
        // YOK olmasini istiyor; get_core_checksums() ise compact() ile
        // locale'i her zaman query string'e ekliyor (bos olsa bile). Bu
        // yuzden bos string degil, gercekten var olan 'en_US' kullanilmali.
        // Bu fallback olmadan whitelist sessizce BOS kaliyor, TUM cekirdek
        // dosyalari (class-core-upgrader.php, update-core.php gibi WP'nin
        // kendi guncelleme mekanizmasi) rule taramasindan gecip
        // yanlis-pozitif "dropper" bulgusu uretiyordu.
        $checksums = get_core_checksums($version, 'en_US');
    }
    if (!is_array($checksums)) {
        // Fetch failed (offline site, API down) — don't cache the failure,
        // so the next scan retries instead of silently treating a temporary
        // network hiccup as "whitelist is just empty" for 12h.
        return array();
    }

    set_transient($cache_key, $checksums, 12 * HOUR_IN_SECONDS);
    return $checksums;
}

/**
 * True if $relative_path (e.g. "wp-includes/version.php") is a path
 * wordpress.org core ships and its on-disk MD5 matches the official
 * checksum for the running version+locale.
 */
function ghkale_scan_core_file_matches($relative_path, $checksums) {
    if (!isset($checksums[$relative_path])) {
        return false;
    }
    $full_path = ghkale_abs_path($relative_path);
    if (!is_readable($full_path)) {
        return false;
    }
    $md5 = md5_file($full_path);
    if ($md5 === $checksums[$relative_path]) {
        return true;
    }
    // Yerelleştirilmiş sitede (tr_TR) çekirdek güncellemesi İngilizce paketten
    // gelebiliyor: readme.html, wp-config-sample.php ve wp-includes/version.php
    // dile göre farklı, gerisi aynı. 2026-10-29 test sitesinde 7.1.3 → 7.1.4
    // otomatik güncellemesinden sonra bu 3 dosya en_US ile birebir eşleşip tr_TR
    // ile eşleşmedi (wp core verify-checksums temiz). Resmi en_US dosyası da
    // değiştirilmemiş çekirdek dosyasıdır.
    $alt = ghkale_scan_get_core_checksums_en_us();
    return isset($alt[$relative_path]) && $md5 === $alt[$relative_path];
}

/** Site yerel dildeyse aynı sürümün en_US checksum'ları (önbellekli); en_US sitede boş dizi. */
function ghkale_scan_get_core_checksums_en_us() {
    static $mem = null;
    if ($mem !== null) {
        return $mem;
    }
    if (get_locale() === 'en_US') {
        return $mem = array();
    }
    $version = get_bloginfo('version');
    $cache_key = 'ghkale_core_checksums_' . md5($version . '_en_US');
    $cached = get_transient($cache_key);
    if (is_array($cached)) {
        return $mem = $cached;
    }
    if (!function_exists('get_core_checksums')) {
        require_once ABSPATH . 'wp-admin/includes/update.php';
    }
    $checksums = get_core_checksums($version, 'en_US');
    if (!is_array($checksums)) {
        return $mem = array(); // hata önbelleğe alınmaz, sonraki tarama yeniden dener
    }
    set_transient($cache_key, $checksums, 12 * HOUR_IN_SECONDS);
    return $mem = $checksums;
}
