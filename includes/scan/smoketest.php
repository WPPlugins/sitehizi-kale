<?php
/**
 * Duman testi (smoke test) — 6 fast, cheap "is the site fundamentally
 * alive" checks. Deliberately NOT persisted to a table like scans/health:
 * this is meant to be run on demand, especially before/after a future
 * remediation action (Faz 2) to prove a repair didn't break the site —
 * a history of past smoke tests isn't useful the way scan/health history
 * is. CLI-only for now, same reasoning as the original scanner slice: the
 * lowest-effect surface first, admin UI later if it earns its place.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_smoketest_run() {
    $checks = array();
    $base = home_url();

    // 1) Ana sayfa ayakta mı
    $home_resp = wp_remote_get($base, array('timeout' => 10));
    $home_code = is_wp_error($home_resp) ? 0 : wp_remote_retrieve_response_code($home_resp);
    $home_body = is_wp_error($home_resp) ? '' : wp_remote_retrieve_body($home_resp);
    $checks[] = array(
        'id' => 'S-01', 'label' => 'Ana sayfa erişilebilir', 'pass' => $home_code === 200,
        'desc' => is_wp_error($home_resp) ? ('İstek başarısız: ' . $home_resp->get_error_message()) : "HTTP {$home_code}",
    );

    // 2) Sayfada PHP hata sızıntısı var mı (white screen / partial fatal)
    $error_leak = (bool) preg_match('/Fatal error|Parse error|Warning:\s*(include|require)|Uncaught (Error|Exception)/i', $home_body);
    $checks[] = array(
        'id' => 'S-02', 'label' => 'Ana sayfada PHP hata sızıntısı yok', 'pass' => !$error_leak,
        'desc' => $error_leak ? 'Sayfa kaynağında bir PHP hata mesajı görünüyor.' : 'Hata sızıntısı bulunamadı.',
    );

    // 3) Veritabanı bağlantısı sağlıklı mı
    global $wpdb;
    $db_ok = (bool) $wpdb->get_var('SELECT 1');
    $checks[] = array(
        'id' => 'S-03', 'label' => 'Veritabanı bağlantısı', 'pass' => $db_ok,
        'desc' => $db_ok ? 'SELECT 1 sorgusu başarılı.' : 'Veritabanına basit bir sorgu bile çalıştırılamadı: ' . $wpdb->last_error,
    );

    // 4) wp-login.php erişilebilir mi (admin paneline giriş kapısı)
    $login_resp = wp_remote_get(wp_login_url(), array('timeout' => 10));
    $login_code = is_wp_error($login_resp) ? 0 : wp_remote_retrieve_response_code($login_resp);
    $login_body = is_wp_error($login_resp) ? '' : wp_remote_retrieve_body($login_resp);
    $login_form_present = (bool) preg_match('/id=["\']loginform["\']/i', $login_body);
    $checks[] = array(
        'id' => 'S-04', 'label' => 'Yönetici girişi (wp-login.php) erişilebilir', 'pass' => $login_code === 200 && $login_form_present,
        'desc' => ($login_code === 200 && $login_form_present) ? 'Giriş formu doğru render ediliyor.' : "HTTP {$login_code}, giriş formu " . ($login_form_present ? 'bulundu' : 'bulunamadı') . '.',
    );

    // 5) wp-cron çalışıyor mu — en eski zamanlanmış görev, gecikmesi makul mü
    $cron_array = _get_cron_array();
    $oldest_due = null;
    if (is_array($cron_array)) {
        $timestamps = array_keys($cron_array);
        if ($timestamps) $oldest_due = min($timestamps);
    }
    $cron_disabled = defined('DISABLE_WP_CRON') && DISABLE_WP_CRON;
    $cron_delay_minutes = $oldest_due ? round((time() - $oldest_due) / 60) : 0;
    $cron_healthy = $cron_disabled ? true : ($oldest_due === null || $cron_delay_minutes < 60);
    $checks[] = array(
        'id' => 'S-05', 'label' => 'wp-cron', 'pass' => $cron_healthy,
        'desc' => $cron_disabled
            ? 'DISABLE_WP_CRON tanımlı — gerçek sunucu cron\'unun ayrıca kurulu olduğunu doğrulayın, buradan görülemiyor.'
            : ($oldest_due === null ? 'Bekleyen zamanlanmış görev yok.' : ($cron_healthy ? 'Zamanlanmış görevler gecikmeden işleniyor.' : "En eski görev {$cron_delay_minutes} dakikadır gecikmiş — wp-cron tetiklenmiyor olabilir.")),
    );

    // 6) REST API kök uç noktası çalışıyor mu
    $rest_resp = wp_remote_get(rest_url(), array('timeout' => 10));
    $rest_code = is_wp_error($rest_resp) ? 0 : wp_remote_retrieve_response_code($rest_resp);
    $rest_json_ok = false;
    if ($rest_code === 200) {
        $decoded = json_decode(wp_remote_retrieve_body($rest_resp), true);
        $rest_json_ok = is_array($decoded) && isset($decoded['name']);
    }
    $checks[] = array(
        'id' => 'S-06', 'label' => 'REST API', 'pass' => $rest_json_ok,
        'desc' => $rest_json_ok ? 'REST API kök uç noktası geçerli JSON döndürüyor.' : "HTTP {$rest_code}, beklenen JSON yapısı yok.",
    );

    $all_pass = !in_array(false, array_column($checks, 'pass'), true);

    if (!$all_pass) {
        ghkale_bridge_report('health-score', array(
            'smoke_test' => true,
            'failed' => array_values(array_column(array_filter($checks, function ($c) { return !$c['pass']; }), 'id')),
        ));
    }

    return array('healthy' => $all_pass, 'checks' => $checks);
}
