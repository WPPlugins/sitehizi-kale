<?php
/**
 * panel.sitehizi.com bağlantısı -- panel sürümünde otomatik güncelleme
 * + periyodik checkin.
 *
 * Eşleştirme yönü "Analiz Aracı Bağlantısı"nın (bridge.php) TERSİ: orada
 * eklenti kendi secret'ını üretir, site sahibi bunu analiz.sitehizi.com'a
 * yapıştırır. Burada panel.sitehizi.com admin'i site_token'ı üretir
 * (bkz. panel.sitehizi.com/admin/sites), site sahibi BURAYA yapıştırır.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_PANEL_PLUGIN_SLUG', 'sitehizi-shield');
define('GHKALE_PANEL_METADATA_URL', 'https://panel.sitehizi.com/api/v1/updates/' . GHKALE_PANEL_PLUGIN_SLUG);
define('GHKALE_PANEL_CHECKIN_URL', 'https://panel.sitehizi.com/api/v1/checkin');

function ghkale_panel_site_token() {
    return ghkale_secret_get('ghkale_panel_site_token');
}

function ghkale_panel_connected() {
    return (bool) ghkale_panel_site_token();
}

function ghkale_panel_last_checkin() {
    return get_option('ghkale_panel_last_checkin', '');
}

function ghkale_panel_configure_site_token($token) {
    ghkale_secret_set('ghkale_panel_site_token', sanitize_text_field($token));
    if (!wp_next_scheduled('ghkale_panel_checkin_cron')) {
        wp_schedule_event(time() + 5 * MINUTE_IN_SECONDS, 'daily', 'ghkale_panel_checkin_cron');
    }
}

function ghkale_panel_disconnect() {
    delete_option('ghkale_panel_site_token');
    delete_option('ghkale_panel_last_checkin');
    $timestamp = wp_next_scheduled('ghkale_panel_checkin_cron');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'ghkale_panel_checkin_cron');
    }
}


/**
 * Panele "buradayım, şu sürümü çalıştırıyorum" bildirir. Panel admin
 * "Şimdi Kontrol Et" demişse yanıt force_check:true döner -- bu durumda
 * WP'nin güncelleme önbelleği hemen temizlenir ki bir sonraki wp-admin
 * ziyaretinde otomatik olarak yeni sürüm görünsün (12 saatlik PUC
 * döngüsü beklenmez).
 */
function ghkale_panel_checkin() {
    $token = ghkale_panel_site_token();
    if (!$token) {
        return array('ok' => false, 'error' => 'site_token yapılandırılmamış.');
    }

    $plugin_data = get_file_data(GHKALE_SHIELD_PLUGIN_FILE, array('Version' => 'Version'));

    $response = wp_remote_post(GHKALE_PANEL_CHECKIN_URL, array(
        'timeout' => 15,
        'body' => array(
            'site_token' => $token,
            'plugin_slug' => GHKALE_PANEL_PLUGIN_SLUG,
            'installed_version' => $plugin_data['Version'],
        ),
    ));

    if (is_wp_error($response)) {
        return array('ok' => false, 'error' => $response->get_error_message());
    }

    $code = wp_remote_retrieve_response_code($response);
    $body = json_decode(wp_remote_retrieve_body($response), true);

    if ($code !== 200 || !is_array($body)) {
        return array('ok' => false, 'error' => "Panel checkin HTTP {$code} döndürdü.");
    }

    update_option('ghkale_panel_last_checkin', current_time('mysql'), false);

    if (!empty($body['force_check'])) {
        delete_site_transient('update_plugins');
    }

    return array('ok' => true);
}

add_action('ghkale_panel_checkin_cron', 'ghkale_panel_checkin');
