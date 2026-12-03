<?php
/**
 * Core HMAC bridge between this site and the analysis tool (analiz.sitehizi.com).
 * The plugin generates its own permanent secret locally (see
 * ghkale_bridge_generate_secret below) and the site owner copies it once into
 * the analysis tool; every event afterward, in either direction, is
 * HMAC-SHA256 signed with that secret (header X-GH-Signature).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_BRIDGE_TABLE', 'guvenhizi_bridge_log');

function ghkale_bridge_table_name() {
    global $wpdb;
    return $wpdb->prefix . GHKALE_BRIDGE_TABLE;
}

function ghkale_bridge_install_table() {
    global $wpdb;
    $table = ghkale_bridge_table_name();
    $charset_collate = $wpdb->get_charset_collate();
    $sql = "CREATE TABLE {$table} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        direction VARCHAR(10) NOT NULL,
        event VARCHAR(64) NOT NULL,
        detail LONGTEXT NULL,
        created DATETIME NOT NULL,
        PRIMARY KEY (id)
    ) {$charset_collate};";
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    dbDelta($sql);
}

function ghkale_bridge_log($direction, $event, $detail) {
    global $wpdb;
    $wpdb->insert(ghkale_bridge_table_name(), array(
        'direction' => $direction,
        'event'     => $event,
        'detail'    => is_string($detail) ? $detail : wp_json_encode($detail),
        'created'   => current_time('mysql'),
    ));
}

/**
 * Strips anything that could identify the server layout or a real visitor
 * before it leaves the site: full paths collapse to a filename, IPs get their
 * last octet masked. The analysis tool only ever sees the redacted form.
 */
function ghkale_bridge_redact($data) {
    if (is_array($data)) {
        foreach ($data as $key => $value) {
            if ($key === 'file' && is_string($value)) {
                $data[$key] = basename($value);
            } elseif ($key === 'ip' && is_string($value)) {
                $data[$key] = preg_replace('/\.\d+$/', '.***', $value);
            } elseif (is_array($value)) {
                $data[$key] = ghkale_bridge_redact($value);
            }
        }
    }
    return $data;
}

function ghkale_bridge_sign($secret, $body) {
    return hash_hmac('sha256', $body, $secret);
}

function ghkale_bridge_secret() {
    return ghkale_secret_get('ghkale_bridge_secret');
}

function ghkale_bridge_hook_url() {
    return get_option('ghkale_bridge_hook_url', '');
}

/**
 * Manually callable from any scanning/cleanup module: reports an internal
 * event (malware-finding, file-change, login-attack, health-score) to the
 * analysis tool. Silently no-ops if the site isn't connected yet.
 */
function ghkale_bridge_report($event, $data) {
    $secret = ghkale_bridge_secret();
    $url = ghkale_bridge_hook_url();
    if (empty($secret) || empty($url)) {
        return false;
    }

    $payload = wp_json_encode(array(
        'event' => $event,
        'data'  => ghkale_bridge_redact($data),
    ));
    $signature = ghkale_bridge_sign($secret, $payload);

    $response = wp_remote_post($url, array(
        'timeout' => 15,
        'headers' => array(
            'Content-Type'    => 'application/json',
            'X-GH-Signature'  => $signature,
        ),
        'body' => $payload,
    ));

    $ok = !is_wp_error($response) && wp_remote_retrieve_response_code($response) < 400;
    ghkale_bridge_log('out', $event, array(
        'ok' => $ok,
        'data' => ghkale_bridge_redact($data),
    ));
    return $ok;
}


/**
 * Pairing model: the plugin generates its own 64-char secret locally and
 * shows it once in wp-admin; the admin copies it into the analysis tool's
 * "connect a site" field. No token round-trip, no server-to-server
 * verification call needed on either side — the secret never exists
 * anywhere before the site owner, who already trusts both ends, moves it
 * themselves. Same shape as generating a WooCommerce/GitHub API key.
 */
function ghkale_bridge_generate_secret($hook_url) {
    $secret = bin2hex(random_bytes(32));
    ghkale_secret_set('ghkale_bridge_secret', $secret);
    update_option('ghkale_bridge_hook_url', esc_url_raw($hook_url), false);
    update_option('ghkale_bridge_connected_since', time(), false);
    ghkale_bridge_log('out', 'secret-generated', array('hook_url' => $hook_url));
    return $secret;
}

function ghkale_bridge_disconnect() {
    delete_option('ghkale_bridge_secret');
    delete_option('ghkale_bridge_hook_url');
    delete_option('ghkale_bridge_connected_since');
    ghkale_bridge_log('out', 'disconnected', array());
}

