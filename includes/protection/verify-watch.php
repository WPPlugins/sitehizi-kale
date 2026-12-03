<?php
/**
 * Arama motoru doğrulama gözcüsü.
 *
 * Hacklink yapan saldırgan siteye girdikten sonra çoğu zaman siteyi kendi
 * Google Search Console hesabına ekler: kök klasöre googleXXXX.html bırakır ya
 * da sayfa başına google-site-verification etiketi koyar. Doğrulanan hesap
 * site sahibi gibi site haritası gönderebilir, adres değişikliği bildirebilir,
 * sayfaları arama sonuçlarından kaldırabilir. Aynı yol Bing ve Yandex için de
 * kullanılır.
 *
 * Kontrol günde iki kez: kök klasördeki doğrulama dosyaları + ana sayfadaki
 * doğrulama etiketleri (normal tarayıcı ve Googlebot kimliğiyle; yalnız
 * Google'a gösterilen etiket de yakalanır). İlk çalışmada mevcut durum
 * sessizce kaydedilir; e-posta yalnız YENİ doğrulama belirdiğinde gider.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_VW_SNAPSHOT', 'ghkale_verify_watch_snapshot');
define('GHKALE_VW_LOG', 'ghkale_verify_watch_log');

function ghkale_vw_engine_of($key) {
    if (strpos($key, 'google') !== false) {
        return 'Google';
    }
    if (stripos($key, 'bing') !== false || strpos($key, 'msvalidate') !== false) {
        return 'Bing';
    }
    if (strpos($key, 'yandex') !== false) {
        return 'Yandex';
    }
    return '';
}

/** Kök klasördeki doğrulama dosyaları: ['file:googleabc.html' => 'googleabc.html', …] */
function ghkale_vw_files() {
    $out = array();
    $home = ghkale_home_dir(); // dosyalar sitenin ana adresinde yayımlanır
    foreach ((array) @scandir($home) as $f) {
        if (preg_match('/^(google[0-9a-f]{12,32}\.html|BingSiteAuth\.xml|yandex_[0-9a-f]{12,32}\.html)$/i', $f) && is_file($home . $f)) {
            $out['file:' . strtolower($f)] = $f;
        }
    }
    return $out;
}

/** Ana sayfadaki doğrulama etiketleri. null = sayfa alınamadı (bu tur etiketlere dokunulmaz). */
function ghkale_vw_meta() {
    $agents = array(
        'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    );
    $out = array();
    $ok = false;
    foreach ($agents as $ua) {
        // Sunucu önbelleği tarayıcı kimliğine bakmadan aynı sayfayı verir; önbelleği atla.
        $r = wp_remote_get(add_query_arg('ghkale_vw', wp_generate_password(8, false), home_url('/')), array('timeout' => 12, 'redirection' => 3, 'sslverify' => false, 'user-agent' => $ua, 'headers' => array('Cache-Control' => 'no-cache')));
        if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
            continue;
        }
        $ok = true;
        $html = substr((string) wp_remote_retrieve_body($r), 0, 400000);
        if (!preg_match_all('/<meta\b[^>]*>/i', $html, $m)) {
            continue;
        }
        foreach ($m[0] as $tag) {
            if (!preg_match('/\bname\s*=\s*["\']?(google-site-verification|msvalidate\.01|yandex-verification)["\'\s>]/i', $tag, $n)) {
                continue;
            }
            if (!preg_match('/\bcontent\s*=\s*["\']([^"\']{6,120})["\']/i', $tag, $c)) {
                continue;
            }
            $name = strtolower($n[1]);
            $out['meta:' . $name . ':' . $c[1]] = $name . ' = ' . $c[1];
        }
    }
    return $ok ? $out : null;
}

function ghkale_vw_reconcile() {
    $snap = get_option(GHKALE_VW_SNAPSHOT, null);
    $files = ghkale_vw_files();
    $meta = ghkale_vw_meta();
    if (!is_array($snap)) {
        update_option(GHKALE_VW_SNAPSHOT, array('file' => $files, 'meta' => is_array($meta) ? $meta : array(), 'meta_ok' => is_array($meta)), false);
        return array();
    }
    $found = array();
    foreach (array_diff_key($files, (array) $snap['file']) as $k => $label) {
        $found[] = array('kind' => 'file', 'item' => $label, 'engine' => ghkale_vw_engine_of(strtolower($label)), 'at' => time());
    }
    if (is_array($meta)) {
        // İlk tur etiketler okunamadıysa şimdiki etiketler taban olur, uyarı üretmez.
        if (!empty($snap['meta_ok'])) {
            foreach (array_diff_key($meta, (array) $snap['meta']) as $k => $label) {
                $found[] = array('kind' => 'meta', 'item' => $label, 'engine' => ghkale_vw_engine_of($k), 'at' => time());
            }
        }
        $snap['meta'] = $meta;
        $snap['meta_ok'] = true;
    }
    $snap['file'] = $files;
    update_option(GHKALE_VW_SNAPSHOT, $snap, false);
    if ($found) {
        $log = get_option(GHKALE_VW_LOG, array());
        $log = array_slice(array_merge($found, is_array($log) ? $log : array()), 0, 20);
        update_option(GHKALE_VW_LOG, $log, false);
        ghkale_vw_notify($found);
    }
    return $found;
}

function ghkale_vw_notify($found) {
    $google = (bool) array_filter($found, function ($e) { return $e['engine'] === 'Google'; });
    $lines = array('Sitenize yeni bir arama motoru doğrulaması eklendi:', '');
    foreach ($found as $e) {
        $lines[] = '- ' . ($e['engine'] !== '' ? $e['engine'] . ', ' : '') . ($e['kind'] === 'file' ? 'kök klasörde doğrulama dosyası: ' : 'ana sayfada doğrulama etiketi: ') . $e['item'];
    }
    $lines[] = '';
    $lines[] = 'Site: ' . home_url();
    $lines[] = 'Bulunma zamanı: ' . wp_date('d.m.Y H:i');
    $lines[] = '';
    $lines[] = 'Bu doğrulamayla bir hesap sitenizin sahibi gibi işlem yapabilir: site haritası gönderebilir, sayfaları arama sonuçlarından kaldırabilir, adres değişikliği bildirebilir. Gizli link (hacklink) yerleştirenler siteyi çoğu zaman kendi Search Console hesaplarına da ekler.';
    $lines[] = '';
    $lines[] = 'Bunu siz, ajansınız ya da bir SEO eklentisi eklediyse sorun yok.';
    $lines[] = 'Tanımıyorsanız:';
    if ($google) {
        $lines[] = '1. Google Search Console\'da sitenizi açın: Ayarlar → Kullanıcılar ve izinler. Tanımadığınız sahibi kaldırın.';
        $lines[] = '2. Doğrulama dosyasını ya da etiketini silin. Yalnız silmek yetmez; Google sahipliği hemen düşürmez, 1. adım şart.';
    } else {
        $lines[] = '1. İlgili arama motorunun site yönetim aracında (Bing Webmaster Tools, Yandex Webmaster) tanımadığınız kullanıcıyı kaldırın.';
        $lines[] = '2. Doğrulama dosyasını ya da etiketini silin.';
    }
    $lines[] = '3. SiteHızı Kale → Tarama ile tam tarama başlatın ve yönetici parolalarını değiştirin.';
    ghkale_notify(($google ? '[ÖNEMLİ] ' : '') . 'SiteHızı Kale: Yeni arama motoru doğrulaması', $lines);
}

add_action('ghkale_verify_watch_cron', 'ghkale_vw_reconcile');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_verify_watch_cron')) {
        wp_schedule_event(time() + 40 * MINUTE_IN_SECONDS, 'twicedaily', 'ghkale_verify_watch_cron');
    }
});

/** Sağlık maddesi H-27: arama motoru doğrulamaları. */
function ghkale_vw_health_check() {
    $base = array('id' => 'H-27', 'label' => 'Arama motoru doğrulamaları');
    $snap = get_option(GHKALE_VW_SNAPSHOT, null);
    $files = ghkale_vw_files();
    $meta = is_array($snap) ? (array) $snap['meta'] : array();
    $all = array_merge(array_values($files), array_values($meta));
    $info = $all ? 'Şu an: ' . implode('; ', array_slice($all, 0, 8)) . '.' : 'Doğrulama dosyası ya da etiketi yok.';
    $recent = array_filter((array) get_option(GHKALE_VW_LOG, array()), function ($e) { return time() - (int) ($e['at'] ?? 0) < 7 * DAY_IN_SECONDS; });
    if ($recent) {
        $g = (bool) array_filter($recent, function ($e) { return $e['engine'] === 'Google'; });
        $parts = array_map(function ($e) { return $e['item'] . ' (' . wp_date('d.m.Y H:i', $e['at']) . ')'; }, $recent);
        return $base + array('pass' => false, 'severity' => $g ? 'high' : 'medium',
            'desc' => 'Son 7 günde yeni doğrulama eklendi: ' . implode('; ', $parts) . '. ' . $info . ' Siz ya da ajansınız eklediyse sorun yok; uyarı 7 gün sonra kalkar.',
            'fix' => 'Tanımıyorsanız Search Console → Ayarlar → Kullanıcılar ve izinler\'den bilmediğiniz sahibi kaldırın, sonra dosyayı/etiketi silin.');
    }
    return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null,
        'desc' => $info . ($all ? ' Hepsini siz ya da ajansınız eklediyse sorun yok; yeni biri eklenirse e-posta gelir.' : ''));
}
