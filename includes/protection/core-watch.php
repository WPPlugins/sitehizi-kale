<?php
/**
 * Faz 3, önlem 5/7: Çekirdek koruması. "Saatlik bütünlük kontrolü; ısrarla
 * bozulan dosya işaretlenir."
 *
 * Faz 1'in checksum altyapısını (checksums.php) doğrudan yeniden kullanır --
 * ayrı bir kontrol mekanizması icat edilmedi. Tek yeni fikir: BİR SEFERLİK
 * bir uyuşmazlık bir bulgu AÇMAZ -- bu oturumda [[project_guvenhizi_scan_engine_spec]]
 * içinde bizzat öğrenilen bir ders: version.php gibi dosyalar wordpress.org'un
 * kendi paketleme farkından dolayı tek seferlik yanlış-pozitif verebiliyordu.
 * Bir dosya ART ARDA N saatlik kontrolde uyuşmazsa (varsayılan 3) o zaman
 * gerçek bir bulgu açılır; eşleşen her kontrolde sayaç sıfırlanır.
 *
 * KAPSAM SINIRLAMASI (canlı testte bizzat keşfedilen kritik bulgu):
 * ghkale_scan_get_core_checksums() sadece wp-admin/wp-includes/kök dosyaları
 * değil, wp-content/themes/ altındaki VARSAYILAN temaları (twentytwenty*),
 * wp-content/plugins/ altındaki gömülü eklentileri (akismet, hello.php) ve
 * wp-content/languages/ altındaki dil dosyalarını da checksums haritasına
 * dahil ediyor -- çünkü bunlar orijinal çekirdek ZIP paketinin bir parçası.
 * AMA bu dosyalar kendi normal eklenti/tema/çeviri güncelleme yollarıyla
 * BAĞIMSIZ güncellenir; bir kez güncellendiler mi checksums'la KALICI
 * olarak uyuşmaz kalırlar (asla "düzelmezler", sürekli ısrarcı görünürler).
 * Bu sitede test sırasında GERÇEKTEN 418 böyle dosya bulundu (twentytwentytwo/
 * three/four temaları + akismet + hello.php + tüm tr_TR dil dosyaları) --
 * hepsi meşru şekilde güncel, hiçbiri tehdit değil. Bunları kapsam dışı
 * bırakmazsak saatlik izleme YÜZLERCE sahte "ısrarlı sapma" bulgusu açardı.
 * Bu yüzden sadece wp-content/ DIŞINDAKİ yollar (gerçek çekirdek motoru)
 * izlenir -- wp-content/ altındakiler zaten Zorla Yenileme/Tarama
 * araçlarının kapsamında.
 */

if (!defined('ABSPATH')) {
    exit;
}

ghkale_hardening_register('core_watch', 'Çekirdek Koruması', 'WordPress çekirdek dosyalarını saatte bir wordpress.org checksum ile karşılaştırır. Tek seferlik bir uyuşmazlık göz ardı edilir (paketleme farkı olabilir) — bir dosya art arda 3 kontrolde uyuşmazsa bulgu açılır.');

define('GHKALE_CORE_WATCH_PERSIST_THRESHOLD', 3);

/**
 * Sitede işlevi olmayan, silinmesi önerilen çekirdek dosyaları. "Hassas
 * Dosyaları Koru" bunları bilerek siler (ghkale_hardening_remove_version_files);
 * yoklukları sapma sayılırsa Kale kendi önleminin geri alınmasını
 * önerir ("Orijinalinden onar"). Varsa yine karşılaştırılır.
 */
function ghkale_core_watch_optional_files() {
    return array('readme.html', 'license.txt', 'wp-config-sample.php');
}

/** Bu dosyalar silindiği için açılmış GH-CORE bulgularını kapatır (0.9.66 hatası). */
function ghkale_core_watch_close_missing_optional() {
    global $wpdb;
    $closed = 0;
    foreach (ghkale_core_watch_optional_files() as $f) {
        if (file_exists(ghkale_abs_path($f))) {
            continue;
        }
        $closed += (int) $wpdb->update(ghkale_findings_table_name(), array('status' => 'resolved', 'resolved_at' => current_time('mysql')),
            array('rule_id' => 'GH-CORE', 'file_path' => $f, 'status' => 'open'));
    }
    return $closed;
}

function ghkale_core_watch_state() {
    return get_option('ghkale_core_watch_state', array());
}

/**
 * Sayaç mantığının test edilebilir çekirdeği: verilen $checksums haritasına
 * göre her dosyayı kontrol eder, durumu günceller, eşiği YENİ aşan
 * dosyaların relative path listesini döner (zaten flag'li olanları tekrar
 * döndürmez). Gerçek cron bunu ghkale_scan_get_core_checksums()'ın gerçek
 * sonucuyla çağırır; testler sahte/bozuk bir $checksums haritasıyla
 * çağırarak gerçek dosyalara dokunmadan ısrarlı-uyuşmazlık senaryosunu
 * simüle edebilir.
 */
function ghkale_core_watch_process($checksums) {
    if (!$checksums) {
        return array(); // API erişilemedi — yanlış pozitif üretme, sessizce atla
    }

    $state = ghkale_core_watch_state();
    $newly_flagged = array();

    foreach ($checksums as $relative_path => $expected_md5) {
        if (strpos($relative_path, 'wp-content/') === 0) {
            continue; // bağımsız güncellenen tema/eklenti/dil dosyaları — kapsam dışı, yukarıdaki not
        }
        if (in_array($relative_path, ghkale_core_watch_optional_files(), true) && !file_exists(ghkale_abs_path($relative_path))) {
            unset($state[$relative_path]);
            continue; // bilerek silinmiş olabilir; yokluk tehdit değil
        }
        $matches = ghkale_scan_core_file_matches($relative_path, $checksums);
        if ($matches) {
            unset($state[$relative_path]);
            continue;
        }
        $count = isset($state[$relative_path]) ? $state[$relative_path] + 1 : 1;
        $state[$relative_path] = $count;
        if ($count === GHKALE_CORE_WATCH_PERSIST_THRESHOLD) {
            $newly_flagged[] = $relative_path;
        }
    }

    update_option('ghkale_core_watch_state', $state, false);
    return $newly_flagged;
}

add_action('ghkale_core_watch_cron_check', function () {
    if (!ghkale_hardening_is_enabled('core_watch')) {
        return;
    }
    ghkale_core_watch_close_missing_optional();
    $flagged = ghkale_core_watch_process(ghkale_scan_get_core_checksums());
    if ($flagged) {
        ghkale_core_watch_open_findings($flagged);
    }
});

function ghkale_core_watch_open_findings($relative_paths) {
    global $wpdb;
    $scan_id = ghkale_core_watch_ensure_scan_row();
    $opened = 0;
    foreach ($relative_paths as $relative_path) {
        $existing = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM %i WHERE rule_id = 'GH-CORE' AND file_path = %s AND status = 'open'", ghkale_findings_table_name(),
            $relative_path
        ));
        if ($existing || ghkale_scan_ignore_is_ignored('GH-CORE', $relative_path, ghkale_scan_fingerprint('core-deviation', $relative_path, ''))) {
            continue;
        }
        ghkale_scan_record_finding($scan_id, 'core-deviation', array(
            'id' => 'GH-CORE',
            'severity' => 'high',
            'label' => 'Çekirdek dosyası ' . GHKALE_CORE_WATCH_PERSIST_THRESHOLD . '+ saattir wordpress.org checksum ile eşleşmiyor (ısrarlı sapma — tek seferlik paketleme farkı olasılığı düşük)',
        ), ghkale_abs_path($relative_path), null, $relative_path);
        $opened++;
    }
    $wpdb->update(ghkale_scans_table_name(), array(
        'findings_count' => $opened,
        'status' => 'completed',
        'finished_at' => current_time('mysql'),
    ), array('id' => $scan_id));
    return $scan_id;
}

function ghkale_core_watch_ensure_scan_row() {
    global $wpdb;
    $wpdb->insert(ghkale_scans_table_name(), array(
        'scope' => 'core-watch',
        'status' => 'running',
        'files_scanned' => 0,
        'files_skipped_whitelist' => 0,
        'findings_count' => 0,
        'started_at' => current_time('mysql'),
    ));
    return (int) $wpdb->insert_id;
}

function ghkale_hardening_try_enable_core_watch() {
    ghkale_hardening_enable('core_watch');
    if (!wp_next_scheduled('ghkale_core_watch_cron_check')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'ghkale_core_watch_cron_check');
    }
    return array('ok' => true);
}

/** Geri alma: cron silme (mimariyle birebir) + sayaç durumunu temizle. */
function ghkale_hardening_undo_core_watch() {
    $timestamp = wp_next_scheduled('ghkale_core_watch_cron_check');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'ghkale_core_watch_cron_check');
    }
    delete_option('ghkale_core_watch_state');
}

// 0.9.66'da açılmış yanlış bulguları güncellemeden sonra bir kez kapat.
add_action('admin_init', function () {
    if (get_option('ghkale_core_watch_optional_fix') !== '1') {
        ghkale_core_watch_close_missing_optional();
        update_option('ghkale_core_watch_optional_fix', '1', false);
    }
});
