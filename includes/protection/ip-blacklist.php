<?php
/**
 * Faz 3, önlem 6/7: IP Yasak Listesi. "Kalıcı; kendi adresinizi
 * yasaklayamazsınız (self-whitelist). Geri alma: liste düzenleme."
 *
 * Kaba kuvvet kilidinden (bruteforce.php) farkı: o geçici ve otomatik
 * (transient, 5dk, başarısız girişlerden tetiklenir); bu KALICI ve elle
 * yönetilir (bilinen kötü niyetli bir IP'yi süresiz engellemek için).
 *
 * Kendi-kendini-kilitleme koruması burada da (rescue kapısı/kurtarma kodu
 * gibi) merkezi bir tema: ghkale_ip_ban_add() isteği GÖNDEREN kişinin kendi
 * IP'sini asla listeye eklemez -- bu WP-CLI/SSH erişimi olmayan gerçek
 * son kullanıcılar için tek koruma katmanı olduğundan önemli.
 */

if (!defined('ABSPATH')) {
    exit;
}

ghkale_hardening_register('ip_blacklist', 'IP Yasak Listesi', 'Listedeki IP adreslerinden gelen tüm istekler 403 ile reddedilir. Elle eklediğiniz adresler siz kaldırana kadar, giriş kilidinin otomatik eklediği adresler 7 gün engelli kalır. Kendi IP adresiniz elle eklenemez.');

/** Süreli (otomatik) engellerin bitiş zamanları: [ip => unix zamanı]. Listede olup burada olmayan = elle eklenmiş, süresiz. */
define('GHKALE_IP_BAN_EXPIRY', 'ghkale_ip_ban_expiry');

function ghkale_ip_ban_expiry_map() {
    $m = get_option(GHKALE_IP_BAN_EXPIRY, array());
    return is_array($m) ? $m : array();
}

/** Engelin bitiş zamanı; süresizse 0. */
function ghkale_ip_ban_expires($ip) {
    $m = ghkale_ip_ban_expiry_map();
    return isset($m[$ip]) ? (int) $m[$ip] : 0;
}

function ghkale_ip_ban_list() {
    return get_option('ghkale_ip_ban_list', array());
}

function ghkale_ip_ban_current_ip() {
    return ghkale_shield_client_ip();
}

/**
 * $skip_self_check: SADECE sistem-tetiklemeli otomatik banlar (ör.
 * bruteforce.php'nin tekrarlayan-kilitlenme eskalasyonu) için true
 * geçilmeli. O durumda "mevcut isteğin IP'si" zaten banlanmak istenen
 * saldırgan IP'nin ta kendisidir (istek onun tarayıcısından geliyor) --
 * bu yüzden kendi-kendini-kilitleme koruması burada anlamsız ve devre
 * dışı bırakılmalı. Admin panelinden (admin_post) çağrılan yol bu
 * parametreyi HİÇ vermez, koruma orada tam olarak çalışmaya devam eder.
 */
function ghkale_ip_ban_add($ip, $skip_self_check = false, $ttl = 0) {
    $ip = sanitize_text_field($ip);
    if (!$ip) {
        return array('ok' => false, 'error' => 'Geçersiz IP adresi.');
    }
    if (!$skip_self_check && $ip === ghkale_ip_ban_current_ip()) {
        return array('ok' => false, 'error' => 'Kendi IP adresinizi yasaklayamazsınız — bu kendi kendini kilitlemeyi önleyen kasıtlı bir korumadır.');
    }
    $list = ghkale_ip_ban_list();
    $already = in_array($ip, $list, true);
    // Süre: otomatik engel süreli; elle ekleme süresiz (varsa süresi kaldırılır).
    // Elle süresiz konmuş bir adresi otomatik engel süreliye çevirmez.
    $exp = ghkale_ip_ban_expiry_map();
    if ($ttl > 0 && (!$already || isset($exp[$ip]))) {
        $exp[$ip] = time() + (int) $ttl;
    } elseif ($ttl <= 0) {
        unset($exp[$ip]);
    }
    update_option(GHKALE_IP_BAN_EXPIRY, $exp, false);
    if (!$already) {
        $list[] = $ip;
        update_option('ghkale_ip_ban_list', $list, false);
        do_action('ghkale_ip_ban_added', $ip);
    }
    return array('ok' => true, 'list' => $list);
}

function ghkale_ip_ban_remove($ip) {
    $exp = ghkale_ip_ban_expiry_map();
    if (isset($exp[$ip])) {
        unset($exp[$ip]);
        update_option(GHKALE_IP_BAN_EXPIRY, $exp, false);
    }
    $list = array_values(array_diff(ghkale_ip_ban_list(), array($ip)));
    update_option('ghkale_ip_ban_list', $list, false);
    do_action('ghkale_ip_ban_removed', $ip);
    return $list;
}

function ghkale_ip_ban_is_banned($ip) {
    if (!in_array($ip, ghkale_ip_ban_list(), true)) {
        return false;
    }
    $until = ghkale_ip_ban_expires($ip);
    if ($until && $until <= time()) {
        ghkale_ip_ban_remove($ip);
        return false;
    }
    return true;
}

/**
 * Süresi dolan engelleri kaldırır. Saatlik: Cloudflare'e aktarılmış bir IP
 * sunucuya hiç ulaşamayacağı için "geldiğinde kaldır" yetmez; Cloudflare
 * kuralı da ghkale_ip_ban_removed üzerinden silinir.
 */
function ghkale_ip_ban_expire_due() {
    $removed = 0;
    foreach (ghkale_ip_ban_expiry_map() as $ip => $until) {
        if ((int) $until <= time()) {
            ghkale_ip_ban_remove((string) $ip);
            $removed++;
        }
    }
    return $removed;
}
add_action('ghkale_ip_ban_expire', 'ghkale_ip_ban_expire_due');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_ip_ban_expire')) {
        wp_schedule_event(time() + 300, 'hourly', 'ghkale_ip_ban_expire');
    }
});

/**
 * 0.9.95 geçişi: önceki sürümler tekrarlayan kilitlenmede IP'yi SÜRESİZ
 * engelliyordu. Sayaçta 3+ kilitlenmesi olan (yani otomatik eklenmiş)
 * adreslere bugünden 7 gün süre verilir; elle eklenenler dokunulmadan kalır.
 */
add_action('plugins_loaded', function () {
    if (get_option('ghkale_ip_ban_migr_0995')) {
        return;
    }
    update_option('ghkale_ip_ban_migr_0995', 1, false);
    $repeat = get_option('ghkale_bf_repeat_lockouts', array());
    if (!is_array($repeat)) {
        return;
    }
    $exp = ghkale_ip_ban_expiry_map();
    foreach (ghkale_ip_ban_list() as $ip) {
        $r = $repeat[$ip] ?? 0;
        $n = is_array($r) ? (int) ($r['n'] ?? 0) : (int) $r;
        if ($n >= 3 && !isset($exp[$ip])) {
            $exp[$ip] = time() + 7 * DAY_IN_SECONDS;
            unset($repeat[$ip]);
        }
    }
    update_option(GHKALE_IP_BAN_EXPIRY, $exp, false);
    update_option('ghkale_bf_repeat_lockouts', $repeat, false);
}, 2);

function ghkale_ip_ban_serve_403() {
    status_header(403);
    nocache_headers();
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>';
    exit;
}

add_action('plugins_loaded', function () {
    if (!ghkale_hardening_is_active('ip_blacklist')) {
        return;
    }
    if (php_sapi_name() === 'cli') {
        return; // WP-CLI/cron her zaman bağımsız — bu sadece HTTP isteklerini kapsar
    }
    // Kurtarma kapısı engelin arkasında kalmasın: engellenen site sahibi
    // kapıdan kendi engelini kaldırabilmeli. Kapı kendi kodu + 5 deneme
    // sınırıyla korunuyor; engelli bir saldırgan için kapı hiçbir şey açmaz.
    if (ghkale_rescue_bypass_requested()) {
        return;
    }
    if (ghkale_ip_ban_is_banned(ghkale_ip_ban_current_ip())) {
        ghkale_ip_ban_serve_403();
    }
}, 3);
