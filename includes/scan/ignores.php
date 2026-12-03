<?php
/**
 * Kalıcı yoksay listesi (2026-10-29). Eskiden "Yoksay" yalnız o taramanın
 * satırını kapatıyordu; her yeni tarama bulguları yeniden 'open' yazdığı
 * için yoksayılanlar geri geliyordu.
 *
 * Kayıt = kural + konum + içerik parmak izi. Tarama aynı kural/konumu bulup
 * parmak izi de aynıysa satırı 'ignored' yazar (geçmiş kalır, listede
 * görünmez). Dosya değiştiyse parmak izi tutmaz ve bulgu yeniden açılır --
 * yoksayılmış bir eklenti dosyasına sonradan kod eklenirse gözden kaçmasın.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SCAN_IGNORES_OPTION', 'ghkale_scan_ignores');

function ghkale_scan_ignore_key($rule_id, $location) {
    return md5($rule_id . '|' . $location);
}

/**
 * Dosya bulgusunda dosyanın sha1'i; dosya olmayan konumlarda (DB satırı,
 * yönetici hesabı) eşleşen metnin md5'i. Dosya okunamıyorsa boş döner ve
 * hiçbir kayıtla eşleşmez -- emin olunamayan durumda bulgu açık kalır.
 */
function ghkale_scan_fingerprint($source, $location, $matched_json) {
    if (strpos($source, 'db') === 0) {
        return 'm:' . md5((string) $matched_json);
    }
    $abs = ghkale_abs_path($location);
    $sha = is_file($abs) ? @sha1_file($abs) : false;
    return $sha ? 'f:' . $sha : '';
}

function ghkale_scan_ignores_all() {
    $list = get_option(GHKALE_SCAN_IGNORES_OPTION, array());
    return is_array($list) ? $list : array();
}

function ghkale_scan_ignore_is_ignored($rule_id, $location, $fingerprint) {
    if ($fingerprint === '') {
        return false;
    }
    $list = ghkale_scan_ignores_all();
    $key = ghkale_scan_ignore_key($rule_id, $location);
    return isset($list[$key]) && hash_equals($list[$key]['fp'], $fingerprint);
}

/** Bir bulgu satırını ($wpdb ARRAY_A) kalıcı listeye ekler ve satırı kapatır. */
function ghkale_scan_ignore_finding($finding) {
    global $wpdb;
    $fp = ghkale_scan_fingerprint($finding['source'], $finding['file_path'], $finding['matched']);
    if ($fp !== '') {
        $list = ghkale_scan_ignores_all();
        $list[ghkale_scan_ignore_key($finding['rule_id'], $finding['file_path'])] = array(
            'rule_id' => $finding['rule_id'],
            'path'    => $finding['file_path'],
            'fp'      => $fp,
            'label'   => (json_decode($finding['matched'], true) ?: array())['label'] ?? '',
            'at'      => current_time('mysql'),
            'by'      => get_current_user_id(),
        );
        update_option(GHKALE_SCAN_IGNORES_OPTION, $list, false);
    }
    $wpdb->update(
        ghkale_findings_table_name(),
        array('status' => 'ignored', 'resolved_at' => current_time('mysql')),
        array('id' => (int) $finding['id'], 'status' => 'open')
    );
}

/** Kaydı listeden çıkarır; son taramadaki eşleşen satırı yeniden açar (yeni tarama beklemeden görünsün). */
function ghkale_scan_unignore($key) {
    global $wpdb;
    $list = ghkale_scan_ignores_all();
    if (!isset($list[$key])) {
        return;
    }
    $entry = $list[$key];
    unset($list[$key]);
    update_option(GHKALE_SCAN_IGNORES_OPTION, $list, false);

    $last_scan_id = (int) $wpdb->get_var($wpdb->prepare("SELECT id FROM %i WHERE scope <> 'core-watch' ORDER BY id DESC LIMIT 1", ghkale_scans_table_name()));
    if ($last_scan_id) {
        $wpdb->update(
            ghkale_findings_table_name(),
            array('status' => 'open', 'resolved_at' => null),
            array('scan_id' => $last_scan_id, 'rule_id' => $entry['rule_id'], 'file_path' => $entry['path'], 'status' => 'ignored')
        );
    }
}
