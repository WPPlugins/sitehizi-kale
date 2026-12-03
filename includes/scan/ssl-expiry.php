<?php
/**
 * SSL sertifikasının bitişi (Sağlık H-33 + e-posta).
 *
 * Let's Encrypt 4 Haziran 2025'ten beri bitiş hatırlatma e-postası
 * göndermiyor; otomatik yenileme sessizce bozulursa (DNS değişti, hosting
 * taşındı, .well-known engellendi) site sahibi ziyaretçinin "güvenli değil"
 * uyarısından öğreniyordu.
 *
 * İki sertifikaya bakılır:
 *  - Ziyaretçinin gördüğü: alan adına normal bağlantı (Cloudflare arkasında
 *    Cloudflare'in sertifikası; onu Cloudflare yeniler).
 *  - Sunucudaki: aynı ada, sunucunun kendisine (127.0.0.1, yoksa
 *    SERVER_ADDR) bağlantı. İkisi aynıysa tek sertifika vardır. Farklıysa
 *    site bir vekil/CDN arkasındadır; sunucudaki sertifikanın bitmesi
 *    Cloudflare "Full (strict)" modunda ziyaretçiye 526 hatası gösterir,
 *    "Full" modunda göstermez -- metin buna göre yazılır.
 *
 * Günlük görev sonucu GHKALE_SX_OPTION'a yazar; sağlık kontrolü yalnız onu
 * okur. Uyarı e-postası 14, 7 ve 3 gün eşiklerinin her birinde bir kez
 * gider; yeni sertifika gelince eşikler sıfırlanır.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SX_OPTION', 'ghkale_ssl_expiry');
define('GHKALE_SX_WARN_DAYS', 14);

/** Belirtilen adrese, verilen adla (SNI) bağlanıp sertifikayı okur. Okunamazsa null. */
function ghkale_sx_read_cert($addr, $host) {
    $target = strpos($addr, ':') !== false && strpos($addr, '[') !== 0 ? '[' . $addr . ']' : $addr;
    $ctx = stream_context_create(array('ssl' => array(
        'verify_peer' => false, 'verify_peer_name' => false, 'peer_name' => $host, 'SNI_enabled' => true, 'capture_peer_cert' => true,
    )));
    $s = @stream_socket_client('ssl://' . $target . ':443', $en, $es, 6, STREAM_CLIENT_CONNECT, $ctx);
    if (!$s) {
        return null;
    }
    $p = stream_context_get_params($s);
    fclose($s); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- TLS bağlantısı, dosya değil
    $raw = $p['options']['ssl']['peer_certificate'] ?? null;
    $c = $raw ? openssl_x509_parse($raw) : null;
    if (!$c || empty($c['validTo_time_t'])) {
        return null;
    }
    $issuer = (array) ($c['issuer'] ?? array());
    return array(
        'to'     => (int) $c['validTo_time_t'],
        'days'   => (int) floor(((int) $c['validTo_time_t'] - time()) / DAY_IN_SECONDS),
        'issuer' => (string) ($issuer['O'] ?? ($issuer['CN'] ?? '')),
        'fp'     => function_exists('openssl_x509_fingerprint') ? (string) openssl_x509_fingerprint($raw, 'sha256') : md5(wp_json_encode($c)),
        'covers' => ghkale_sx_covers($c, $host),
        'origin_ca' => stripos(implode(' ', array_map('strval', $issuer)), 'cloudflare') !== false && stripos(implode(' ', array_map('strval', $issuer)), 'origin') !== false,
    );
}

/** Sertifika bu adı kapsıyor mu (SAN, tek seviye joker). */
function ghkale_sx_covers($c, $host) {
    foreach (explode(',', (string) ($c['extensions']['subjectAltName'] ?? '')) as $s) {
        $s = strtolower(trim($s));
        if (strpos($s, 'dns:') !== 0) {
            continue;
        }
        $n = substr($s, 4);
        if ($n === $host || (strpos($n, '*.') === 0 && substr_count($host, '.') === substr_count($n, '.') && substr($host, strpos($host, '.')) === substr($n, 1))) {
            return true;
        }
    }
    return false;
}

/** Ölçer ve saklar. Site https değilse null saklar (H-12 bunu zaten söyler). */
function ghkale_sx_refresh() {
    $home = home_url();
    if (wp_parse_url($home, PHP_URL_SCHEME) !== 'https') {
        update_option(GHKALE_SX_OPTION, array('at' => time(), 'https' => false), false);
        return null;
    }
    $host = strtolower((string) wp_parse_url($home, PHP_URL_HOST));
    $public = ghkale_sx_read_cert($host, $host);
    $origin = null;
    foreach (array('127.0.0.1', isset($_SERVER['SERVER_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR'])) : '') as $ip) {
        if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) && ($origin = ghkale_sx_read_cert($ip, $host))) {
            if ($origin['covers']) {
                break;
            }
            $origin = null; // sunucunun bu ada ait olmayan yedek/varsayılan sertifikası: değerlendirilmez
        }
    }
    $proxied = $public && $origin && $public['fp'] !== $origin['fp'];
    $cf_mode = null;
    if ($proxied && function_exists('ghkale_cf_connected') && ghkale_cf_connected() && function_exists('ghkale_cf_last_audit')) {
        $a = ghkale_cf_last_audit();
        $cf_mode = isset($a['ssl']['raw']) ? (string) $a['ssl']['raw'] : null;
    }
    $r = array('at' => time(), 'https' => true, 'host' => $host, 'public' => $public, 'origin' => $proxied ? $origin : null, 'cf_mode' => $cf_mode);
    update_option(GHKALE_SX_OPTION, $r, false);
    ghkale_sx_maybe_notify($r);
    return $r;
}

/** Hangi sertifika sorunlu, ne kadar acil. Sorun yoksa null. */
function ghkale_sx_problem($r) {
    if (!$r || empty($r['https'])) {
        return null;
    }
    $p = $r['public'] ?? null;
    $o = $r['origin'] ?? null;
    if ($p && $p['days'] <= GHKALE_SX_WARN_DAYS) {
        return array('which' => 'public', 'cert' => $p);
    }
    // Cloudflare Origin sertifikası 15 yıllıktır; yine de dolarsa uyarılır.
    if ($o && $o['days'] <= GHKALE_SX_WARN_DAYS) {
        return array('which' => 'origin', 'cert' => $o);
    }
    return null;
}

function ghkale_sx_when_text($days) {
    if ($days < 0) {
        return 'süresi ' . abs($days) . ' gün önce doldu';
    }
    return $days === 0 ? 'süresi bugün doluyor' : 'süresi ' . $days . ' gün sonra doluyor';
}

/** Sağlık H-33. Henüz ölçülmediyse ya da site https değilse null. */
function ghkale_sx_health_check() {
    $r = get_option(GHKALE_SX_OPTION);
    if (!is_array($r) || empty($r['https'])) {
        return null;
    }
    $base = array('id' => 'H-33', 'label' => 'SSL sertifikasının süresi');
    if (empty($r['public'])) {
        return null; // okunamadı: başka kontroller (H-12) bağlantı sorununu söyler
    }
    $prob = ghkale_sx_problem($r);
    if (!$prob) {
        $d = 'Sertifika ' . date_i18n('j F Y', $r['public']['to']) . ' tarihine kadar geçerli (' . $r['public']['days'] . ' gün).';
        if (!empty($r['origin'])) {
            $d .= ' Sunucudaki sertifika: ' . date_i18n('j F Y', $r['origin']['to']) . '.';
        }
        return $base + array('pass' => true, 'severity' => 'high', 'fix' => null, 'desc' => $d);
    }
    $c = $prob['cert'];
    $sev = $c['days'] <= 3 ? 'critical' : 'high';
    if ($prob['which'] === 'public') {
        $desc = 'Sitenizin SSL sertifikasının ' . ghkale_sx_when_text($c['days']) . ' (' . date_i18n('j F Y', $c['to']) . ($c['issuer'] ? ', ' . $c['issuer'] : '') . '). '
            . 'Süresi dolunca ziyaretçiler "Bağlantınız gizli değil" uyarısı görür ve çoğu siteden çıkar.';
        $fix = 'Sertifika normalde kendiliğinden yenilenir; bu kadar yaklaştıysa yenileme çalışmıyor demektir. Hosting panelinizden sertifikayı yenileyin ya da hosting firmanıza "SSL otomatik yenilenmiyor" diye yazın.';
    } else {
        $strict = ($r['cf_mode'] ?? null) === 'strict';
        $desc = 'Sunucunuzdaki SSL sertifikasının ' . ghkale_sx_when_text($c['days']) . ' (' . date_i18n('j F Y', $c['to']) . '). Ziyaretçiler Cloudflare\'in sertifikasını görür; '
            . ($strict ? 'ancak Cloudflare "Full (strict)" modunda olduğu için süresi dolunca site 526 hatası verir.'
                : (($r['cf_mode'] ?? null) === 'full' ? 'Cloudflare "Full" modunda olduğu için ziyaretçi şu an fark etmez, ama "Full (strict)" moda geçilirse site 526 hatası verir.'
                    : 'Cloudflare "Full (strict)" modunda değilse ziyaretçi fark etmez, ama strict moda geçilirse site 526 hatası verir.'));
        $fix = 'Hosting panelinizden sunucudaki sertifikayı yenileyin ya da Cloudflare\'in 15 yıllık Origin sertifikasını kurun. Bilemiyorsanız hosting firmanıza bu metni iletin.';
        if (!$strict) {
            $sev = $c['days'] <= 3 ? 'high' : 'medium';
        }
    }
    return $base + array('pass' => false, 'severity' => $sev, 'desc' => $desc, 'fix' => $fix);
}

/** 14, 7, 3 gün eşiklerinin her birinde bir kez e-posta; sertifika değişince sıfırlanır. */
function ghkale_sx_maybe_notify($r) {
    $prob = ghkale_sx_problem($r);
    if (!$prob || !function_exists('ghkale_notify')) {
        return;
    }
    $c = $prob['cert'];
    $tier = $c['days'] <= 3 ? 3 : ($c['days'] <= 7 ? 7 : 14);
    $sent = get_option('ghkale_ssl_expiry_notified', array());
    $key = $prob['which'] . ':' . $c['fp'];
    if (isset($sent[$key]) && (int) $sent[$key] <= $tier) {
        return;
    }
    $h = ghkale_sx_health_check();
    if (!$h || $h['pass']) {
        return;
    }
    $subject = ($tier <= 7 ? '[ÖNEMLİ] ' : '') . 'SiteHızı Kale: ' . ($prob['which'] === 'public' ? 'SSL sertifikanızın ' : 'Sunucudaki SSL sertifikasının ') . ghkale_sx_when_text($c['days']);
    $lines = array(
        $r['host'],
        '',
        $h['desc'],
        '',
        'Ne yapmalı: ' . $h['fix'],
        '',
        'Ayrıntı: ' . admin_url('admin.php?page=guvenhizi-health'),
    );
    if (ghkale_notify($subject, $lines, array('window' => 0))) {
        update_option('ghkale_ssl_expiry_notified', array($key => $tier), false);
    }
}

add_action('ghkale_sx_cron', 'ghkale_sx_refresh');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_sx_cron')) {
        wp_schedule_event(time() + 3 * MINUTE_IN_SECONDS, 'daily', 'ghkale_sx_cron');
    }
});
