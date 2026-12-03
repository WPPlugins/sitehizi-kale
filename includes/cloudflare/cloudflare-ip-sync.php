<?php
/**
 * Cloudflare Guard beyin fırtınasının 2. maddesi (revize edilmiş hali):
 * "Wordfence CVE feed → Cloudflare IP Access Rules" fikri teknik olarak
 * yanlış temelliydi -- CVE verisi eklenti/tema SÜRÜM zafiyeti bilgisidir,
 * IP adresi değildir, Cloudflare Access Rules'a hiç uymaz.
 *
 * Gerçek IP verisi Kale'nin KENDİ koruma modüllerinde zaten var:
 * - ip-blacklist.php: elle eklenen (süresiz) IP listesi (ghkale_ip_ban_list).
 * - bruteforce.php: aynı IP 30 günde GHKALE_BRUTEFORCE_REPEAT_LOCKOUT_THRESHOLD
 *   kez kilitlenirse AYNI listeye 7 günlüğüne eklenir; süre dolunca
 *   ghkale_ip_ban_removed tetiklenir ve Cloudflare kuralı da silinir.
 *
 * Bu dosya o TEK listeyi (ghkale_ip_ban_added/ghkale_ip_ban_removed action'ları
 * üzerinden, ip-blacklist.php'nin kendi mantığına hiç dokunmadan) Cloudflare
 * IP Access Rules'a senkronize eder -- böylece bugün sadece PHP seviyesinde
 * (istek sunucuya ulaşmış, WordPress'e kadar gelmiş) 403 dönen bir IP,
 * Cloudflare edge'inde daha en baştan engellenir (sunucu kaynağı tasarrufu +
 * gerçek çift-katman koruma). DNS/zone-ayar değişikliği DEĞİL, salt bir
 * firewall access-rule ekleme/kaldırma olduğu için brief'in "DNS riskli,
 * otomatik yapılmaz" kuralına girmiyor -- yine de varsayılan KAPALI, kullanıcı
 * bilinçli olarak açmalı.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_cf_ip_sync_enabled() {
    return (bool) get_option('ghkale_cf_ip_sync_enabled', false);
}

function ghkale_cf_ip_sync_set_enabled($enabled) {
    update_option('ghkale_cf_ip_sync_enabled', (bool) $enabled, false);
}

function ghkale_cf_ip_sync_map() {
    return get_option('ghkale_cf_ip_sync_map', array());
}

function ghkale_cf_ip_access_rule_create($ip, $note) {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }
    $body = array(
        'mode' => 'block',
        'configuration' => array('target' => 'ip', 'value' => $ip),
        'notes' => $note,
    );
    return ghkale_cf_api_request('POST', "/zones/{$zone_id}/firewall/access_rules/rules", $token, $body);
}

function ghkale_cf_ip_access_rule_delete($rule_id) {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }
    return ghkale_cf_api_request('DELETE', "/zones/{$zone_id}/firewall/access_rules/rules/{$rule_id}", $token);
}

/** Tek bir IP'yi senkronize eder (zaten senkronize ise dokunmaz). Hem action-hook'tan hem de toplu geri-doldurmadan çağrılır. */
function ghkale_cf_ip_sync_one($ip, $note) {
    $map = ghkale_cf_ip_sync_map();
    if (isset($map[$ip])) {
        return array('ok' => true, 'already_synced' => true);
    }
    $result = ghkale_cf_ip_access_rule_create($ip, $note);
    if (!empty($result['ok']) && !empty($result['result']['id'])) {
        $map[$ip] = $result['result']['id'];
        update_option('ghkale_cf_ip_sync_map', $map, false);
    }
    return $result;
}

add_action('ghkale_ip_ban_added', function ($ip) {
    if (!ghkale_cf_ip_sync_enabled() || !ghkale_cf_connected() || ghkale_cf_token_broken()) {
        return;
    }
    ghkale_cf_ip_sync_one($ip, 'SiteHızı Kale — Yasak Listesi senkronizasyonu');
});

add_action('ghkale_ip_ban_removed', function ($ip) {
    if (!ghkale_cf_connected() || ghkale_cf_token_broken()) {
        return;
    }
    $map = ghkale_cf_ip_sync_map();
    if (!isset($map[$ip])) {
        return;
    }
    $rule_id = $map[$ip];
    unset($map[$ip]);
    update_option('ghkale_cf_ip_sync_map', $map, false);
    ghkale_cf_ip_access_rule_delete($rule_id);
});

/** Özellik daha önce banlanmış IP'ler üzerinde sonradan açıldığında -- listedeki henüz senkronize olmayan tüm IP'leri gönderir. */
function ghkale_cf_ip_sync_backfill() {
    if (!ghkale_cf_connected() || ghkale_cf_token_broken()) {
        return new WP_Error('ghkale_cf_not_connected', 'Cloudflare bağlı değil.');
    }
    $synced = 0;
    $failed = 0;
    foreach (ghkale_ip_ban_list() as $ip) {
        $result = ghkale_cf_ip_sync_one($ip, 'SiteHızı Kale — Yasak Listesi senkronizasyonu (geri dolgu)');
        if (!empty($result['already_synced'])) {
            continue;
        }
        if (!empty($result['ok'])) {
            $synced++;
        } else {
            $failed++;
        }
    }
    return array('synced' => $synced, 'failed' => $failed);
}

add_action('admin_post_ghkale_cf_ip_sync_toggle', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_ip_sync_toggle');
    ghkale_cf_ip_sync_set_enabled(!empty($_POST['ghkale_cf_ip_sync_enabled']));
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

add_action('admin_post_ghkale_cf_ip_sync_backfill', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_ip_sync_backfill');
    $result = ghkale_cf_ip_sync_backfill();
    if (is_wp_error($result)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), $result->get_error_message(), 60);
    } else {
        set_transient('ghkale_cf_notice_' . get_current_user_id(), "Senkronizasyon tamamlandı: {$result['synced']} yeni, {$result['failed']} hata.", 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});
