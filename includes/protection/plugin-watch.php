<?php
/**
 * Gizli eklenti ve arka kapı yerleri gözcüsü.
 *
 * İçeri giren saldırganın kalıcı olmak için kullandığı yerler:
 *  - Eklentiler listesinden kendini gizleyen eklenti ('all_plugins' filtresi).
 *  - Etkin eklentiler listesine yazılmış ama geçerli eklenti başlığı olmayan
 *    dosya (listede hiç görünmez, yine de her istekte çalışır).
 *  - Yönetim panelinden kurulmadan diske bırakılan eklenti klasörü.
 *  - mu-plugins (her istekte çalışır, kapatılamaz, listede ayrı sekmede).
 *  - Sürücü dosyaları (object-cache.php, db.php, advanced-cache.php …).
 *
 * Saatlik kontrol; ilk çalışmada mevcut durum sessizce kaydedilir. E-posta
 * yalnız YENİ bir şey belirdiğinde gider. Sürücü dosyası içerik değişikliği
 * (önbellek eklentileri bunları yeniden yazar) e-posta üretmez.
 * Panelden ya da WP-CLI'den kurulan eklentiler (upgrader kancası) normal sayılır.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_PW_SNAPSHOT', 'ghkale_plugin_watch_snapshot');
define('GHKALE_PW_LOG', 'ghkale_plugin_watch_log');
define('GHKALE_PW_TRUSTED', 'ghkale_plugin_watch_trusted');

function ghkale_pw_dropin_names() {
    $names = array_keys(_get_dropins());
    return array_values(array_unique(array_merge($names, array('advanced-cache.php', 'object-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'php-error.php', 'fatal-error-handler.php', 'sunrise.php'))));
}

/** Şu anki durum. */
function ghkale_pw_inventory() {
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    wp_cache_delete('plugins', 'plugins');
    $all = get_plugins();
    // Gizleme filtresi: eklentiler ekranının gördüğü liste. Filtreyi ekleyen
    // kod yalnız yönetim ekranında çalışıyorsa burada da çalışmayabilir; o
    // durumu "kayıtsız etkin" ve "yeni klasör" kontrolleri yakalar.
    $shown = apply_filters('all_plugins', $all);
    $hidden = array_values(array_diff(array_keys($all), array_keys((array) $shown)));

    $active = (array) get_option('active_plugins', array());
    $unlisted = array();
    foreach ($active as $file) {
        if (!isset($all[$file])) {
            $unlisted[] = (string) $file;
        }
    }

    $dirs = array();
    foreach ((array) @scandir(ghkale_plugins_dir()) as $d) {
        if ($d === '.' || $d === '..' || $d === 'index.php') {
            continue;
        }
        $dirs[] = $d;
    }

    $mu = array();
    if (is_dir(ghkale_mu_dir())) {
        foreach ((array) glob(ghkale_mu_dir() . '/*.php') as $f) {
            $mu[basename($f)] = md5_file($f);
        }
    }

    $dropins = array();
    foreach (ghkale_pw_dropin_names() as $n) {
        $f = ghkale_content_dir() . '/' . $n;
        if (is_file($f)) {
            $dropins[$n] = md5_file($f);
        }
    }
    sort($dirs);
    ksort($mu);
    ksort($dropins);
    return array('hidden' => $hidden, 'unlisted' => $unlisted, 'dirs' => $dirs, 'mu' => $mu, 'dropins' => $dropins);
}

/** Panelden/CLI'den kurulan ya da güncellenen eklenti klasörleri güvenilir sayılır. */
add_action('upgrader_process_complete', function ($upgrader, $extra) {
    if (($extra['type'] ?? '') !== 'plugin') {
        return;
    }
    $slugs = array();
    foreach ((array) ($extra['plugins'] ?? array()) as $p) {
        $slugs[] = dirname($p) === '.' ? $p : dirname($p);
    }
    if (!empty($upgrader->result['destination_name'])) {
        $slugs[] = $upgrader->result['destination_name'];
    }
    $t = (array) get_option(GHKALE_PW_TRUSTED, array());
    foreach ($slugs as $s) {
        $t[$s] = time();
    }
    update_option(GHKALE_PW_TRUSTED, $t, false);
}, 10, 2);

function ghkale_pw_record($kind, $item, $detail = '') {
    $entry = array('kind' => $kind, 'item' => $item, 'detail' => $detail, 'at' => time());
    $log = get_option(GHKALE_PW_LOG, array());
    $log = is_array($log) ? $log : array();
    array_unshift($log, $entry);
    update_option(GHKALE_PW_LOG, array_slice($log, 0, 30), false);
    return $entry;
}

function ghkale_pw_kind_label($kind) {
    $l = array(
        'hidden' => 'Eklentiler listesinden kendini gizleyen eklenti',
        'unlisted' => 'Etkin eklentiler arasında kayıtlı ama eklenti olarak görünmeyen dosya',
        'dir' => 'Yönetim paneli kullanılmadan eklenti klasörü eklendi',
        'mu' => 'mu-plugins klasörüne yeni dosya eklendi (her istekte çalışır, kapatılamaz)',
        'dropin' => 'Yeni sürücü dosyası (drop-in) eklendi',
    );
    return $l[$kind] ?? $kind;
}

function ghkale_pw_reconcile() {
    $snap = get_option(GHKALE_PW_SNAPSHOT, null);
    $now = ghkale_pw_inventory();
    if (!is_array($snap)) {
        update_option(GHKALE_PW_SNAPSHOT, $now, false);
        return array();
    }
    $found = array();
    foreach (array_diff($now['hidden'], (array) $snap['hidden']) as $p) {
        $found[] = ghkale_pw_record('hidden', $p);
    }
    foreach (array_diff($now['unlisted'], (array) $snap['unlisted']) as $p) {
        $found[] = ghkale_pw_record('unlisted', $p);
    }
    $trusted = (array) get_option(GHKALE_PW_TRUSTED, array());
    foreach (array_diff($now['dirs'], (array) $snap['dirs']) as $d) {
        if (empty($trusted[$d])) {
            $found[] = ghkale_pw_record('dir', $d);
        }
    }
    foreach (array_diff_key($now['mu'], (array) $snap['mu']) as $f => $md5) {
        $found[] = ghkale_pw_record('mu', $f);
    }
    foreach (array_diff_key($now['dropins'], (array) $snap['dropins']) as $f => $md5) {
        $found[] = ghkale_pw_record('dropin', $f);
    }
    update_option(GHKALE_PW_SNAPSHOT, $now, false);
    update_option(GHKALE_PW_TRUSTED, array_filter($trusted, function ($t) { return time() - $t < 7 * DAY_IN_SECONDS; }), false);
    if ($found) {
        ghkale_pw_notify($found);
    }
    return $found;
}

function ghkale_pw_notify($found) {
    $crit = (bool) array_filter($found, function ($e) { return in_array($e['kind'], array('hidden', 'unlisted'), true); });
    $lines = array('Sitenizde saldırganların kalıcı olmak için kullandığı yerlerde değişiklik bulundu:', '');
    foreach ($found as $e) {
        $lines[] = '- ' . ghkale_pw_kind_label($e['kind']) . ': ' . $e['item'];
    }
    $lines[] = '';
    $lines[] = 'Site: ' . home_url();
    $lines[] = 'Bulunma zamanı: ' . wp_date('d.m.Y H:i');
    $lines[] = '';
    if ($crit) {
        $lines[] = 'Kendini gizleyen ya da listede görünmeyen bir eklenti, meşru eklentilerin yapmadığı bir şeydir. Dosyayı silmeden önce SiteHızı Kale → Tarama ile tam tarama başlatın ve yönetici parolalarını değiştirin.';
    } else {
        $lines[] = 'Bunu siz, hosting firmanız ya da kurduğunuz bir eklenti eklediyse (ör. önbellek eklentisinin sürücü dosyası, hosting panelinin mu-plugin\'i) sorun yok. Tanımıyorsanız dosyayı açıp bakın ya da SiteHızı Kale → Tarama ile tam tarama başlatın.';
    }
    ghkale_notify(($crit ? '[ÖNEMLİ] ' : '') . 'SiteHızı Kale: Eklenti ve sistem klasörlerinde yeni dosya', $lines);
}

add_action('ghkale_plugin_watch_cron', 'ghkale_pw_reconcile');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_plugin_watch_cron')) {
        wp_schedule_event(time() + 30 * MINUTE_IN_SECONDS, 'hourly', 'ghkale_plugin_watch_cron');
    }
});

/** Sağlık maddesi H-26: gizli eklenti ve arka kapı yerleri (canlı ölçüm). */
function ghkale_pw_health_check() {
    $inv = ghkale_pw_inventory();
    $base = array('id' => 'H-26', 'label' => 'Gizli eklenti ve arka kapı yerleri');
    if ($inv['hidden'] || $inv['unlisted']) {
        $items = array_merge($inv['hidden'], $inv['unlisted']);
        return $base + array('pass' => false, 'severity' => 'critical',
            'desc' => trim(($inv['hidden'] ? 'Eklentiler listesinden kendini gizleyen eklenti: ' . implode(', ', array_slice($inv['hidden'], 0, 5)) . '. ' : '')
                . ($inv['unlisted'] ? 'Etkin ama eklenti olarak görünmeyen dosya: ' . implode(', ', array_slice($inv['unlisted'], 0, 5)) . '. ' : '')) . ' Meşru eklentiler bunu yapmaz.',
            'fix' => 'Dosyayı silmeden önce tam tarama başlatın, yönetici parolalarını değiştirin; emin değilseniz uzman desteği alın.');
    }
    $recent = array_filter((array) get_option(GHKALE_PW_LOG, array()), function ($e) { return time() - (int) ($e['at'] ?? 0) < 7 * DAY_IN_SECONDS; });
    $info = 'mu-plugins: ' . ($inv['mu'] ? implode(', ', array_keys($inv['mu'])) : 'yok') . '; sürücü dosyaları: ' . ($inv['dropins'] ? implode(', ', array_keys($inv['dropins'])) : 'yok') . '.';
    if ($recent) {
        $parts = array_map(function ($e) { return ghkale_pw_kind_label($e['kind']) . ' (' . $e['item'] . ', ' . wp_date('d.m.Y H:i', $e['at']) . ')'; }, $recent);
        return $base + array('pass' => false, 'severity' => 'medium',
            'desc' => 'Son 7 günde: ' . implode('; ', $parts) . '. ' . $info . ' Siz ya da hosting firmanız eklediyse sorun yok; uyarı 7 gün sonra kalkar.',
            'fix' => 'Tanımadığınız dosyayı açıp bakın ya da tam tarama başlatın.');
    }
    return $base + array('pass' => true, 'severity' => 'high', 'fix' => null,
        'desc' => 'Gizli ya da kayıtsız eklenti yok. ' . $info);
}
