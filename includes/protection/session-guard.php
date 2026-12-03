<?php
/**
 * Yönetici oturumu koruması (anahtar, varsayılan KAPALI).
 *
 * Saldırganlar parolayı kırmak yerine çoğu zaman oturum çerezini çalar
 * (bilgisayardaki zararlı yazılım, ele geçirilmiş tarayıcı eklentisi). Çerezle
 * giren kişi parola ya da 2FA sormadan panele düşer. Bu modül:
 *
 *  1) Yönetici oturumunu en fazla 1 güne indirir ("beni hatırla" 14 gün yerine).
 *  2) Oturum açılırken ülkeyi ve ağı (operatör / ASN) kaydeder. Aynı oturum
 *     sonradan BAŞKA BİR ÜLKEDEN kullanılırsa oturum kapatılır, hesap sahibine
 *     e-posta gider. Aynı ülkede daha önce görülmemiş bir ağdan kullanılırsa
 *     yalnız e-posta gider (mobil hat ↔ ev interneti gibi geçişler oturumu
 *     düşürmez; daha önce görülmüş ağlar e-posta da üretmez).
 *  3) Yöneticinin daha önce görülmemiş bir ülke/ağdan girişinde e-posta.
 *
 * Kimseyi kilitlemez: giriş ekranı hiçbir zaman engellenmez; düşürülen oturum
 * sahibi parola (ve 2FA) ile yeniden girer. Konum bilinemezse (panel
 * erişilemez, özel ağ) hiçbir oturum düşürülmez.
 *
 * Konum bilgisi SiteHızı panelindeki DB-IP Lite veritabanından gelir (IP
 * üçüncü bir servise gitmez); panel bağlı değilse Cloudflare'in ülke başlığı
 * kullanılır (yalnız ülke, ağ bilgisi olmadan).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SSG_GEO_URL', 'https://panel.sitehizi.com/api/v1/ip-info');
define('GHKALE_SSG_LOG', 'ghkale_session_guard_log');
define('GHKALE_SSG_KNOWN_META', 'ghkale_ssg_known_places');
define('GHKALE_SSG_ADMIN_TTL', DAY_IN_SECONDS);

ghkale_hardening_register('session_guard', 'Yönetici Oturumu Koruması', 'Yönetici oturumunu en fazla 1 gün tutar. Oturum açıldıktan sonra başka bir ülkeden kullanılırsa (çalınan çerez) oturumu kapatır ve size e-posta gönderir; aynı ülkede yeni bir ağdan kullanılırsa yalnız e-posta gönderir. Yeni bir ülke ya da ağdan yönetici girişi de bildirilir. Giriş ekranını engellemez: oturumu kapanan kişi parolasıyla yeniden girer. Yurt dışındayken VPN açıp kapatıyorsanız her ülke değişiminde yeniden giriş istenir.');

function ghkale_ssg_on() {
    return function_exists('ghkale_hardening_is_active') && ghkale_hardening_is_active('session_guard');
}

/** Karşılaştırma anahtarı: IPv4 tam adres, IPv6 /64 (gizlilik adresleri sık değişir). */
function ghkale_ssg_netkey($ip) {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $bin = @inet_pton($ip);
        return $bin === false ? $ip : bin2hex(substr($bin, 0, 8)) . '::/64';
    }
    return (string) $ip;
}

/** Cloudflare'den geldiği doğrulanan isteğin ülke başlığı. */
function ghkale_ssg_cf_country() {
    $remote = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
    $cc = isset($_SERVER['HTTP_CF_IPCOUNTRY']) ? strtoupper(trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_CF_IPCOUNTRY'])))) : '';
    if ($remote !== '' && function_exists('ghkale_shield_is_cloudflare_ip') && ghkale_shield_is_cloudflare_ip($remote) && preg_match('/^[A-Z]{2}$/', $cc) && $cc !== 'XX' && $cc !== 'T1') {
        return $cc;
    }
    return '';
}

/**
 * IP için ['cc' => 'TR', 'asn' => 9121, 'org' => '…']; bilinemezse null.
 * $is_current: IP bu isteğin IP'si mi (Cloudflare başlığı yedek olarak kullanılabilir).
 */
function ghkale_ssg_lookup($ip, $is_current = true) {
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return null;
    }
    $key = 'ghkale_ssg_geo_' . md5(ghkale_ssg_netkey($ip));
    $c = get_transient($key);
    if (is_array($c)) {
        return empty($c['fail']) ? $c : ($is_current && ghkale_ssg_cf_country() !== '' ? array('cc' => ghkale_ssg_cf_country(), 'asn' => 0, 'org' => '') : null);
    }
    $res = null;
    $token = function_exists('ghkale_panel_site_token') ? ghkale_panel_site_token() : '';
    if ($token !== '') {
        $r = wp_remote_post(GHKALE_SSG_GEO_URL, array('timeout' => 4, 'body' => array('site_token' => $token, 'ips' => wp_json_encode(array($ip)))));
        if (!is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200) {
            $j = json_decode((string) wp_remote_retrieve_body($r), true);
            $x = $j['results'][$ip] ?? null;
            if (is_array($x) && preg_match('/^[A-Z]{2}$/', (string) ($x['cc'] ?? ''))) {
                $res = array('cc' => (string) $x['cc'], 'asn' => (int) ($x['asn'] ?? 0), 'org' => substr((string) ($x['org'] ?? ''), 0, 80));
            }
        }
    }
    if ($res) {
        set_transient($key, $res, DAY_IN_SECONDS);
        return $res;
    }
    set_transient($key, array('fail' => 1), 10 * MINUTE_IN_SECONDS);
    $cc = $is_current ? ghkale_ssg_cf_country() : '';
    return $cc !== '' ? array('cc' => $cc, 'asn' => 0, 'org' => '') : null;
}

function ghkale_ssg_place_label($g) {
    if (!$g) {
        return 'bilinmiyor';
    }
    $s = $g['cc'];
    if (!empty($g['asn'])) {
        $s .= ', ' . ($g['org'] !== '' ? $g['org'] : 'AS' . $g['asn']) . ' (AS' . $g['asn'] . ')';
    }
    return $s;
}

function ghkale_ssg_is_admin_user($user_id) {
    return $user_id && user_can($user_id, 'manage_options');
}

/** 1) Yönetici oturumu en fazla 1 gün. */
add_filter('auth_cookie_expiration', function ($length, $user_id, $remember) {
    if (ghkale_ssg_on() && ghkale_ssg_is_admin_user($user_id)) {
        return min((int) $length, GHKALE_SSG_ADMIN_TTL);
    }
    return $length;
}, 999, 3);

/** Kullanıcının bilinen yerleri: ["TR|9121" => son görülme]. */
function ghkale_ssg_known($user_id) {
    $k = get_user_meta($user_id, GHKALE_SSG_KNOWN_META, true);
    return is_array($k) ? $k : array();
}

function ghkale_ssg_remember($user_id, $g) {
    if (!$g) {
        return;
    }
    $k = ghkale_ssg_known($user_id);
    $k[$g['cc'] . '|' . (int) $g['asn']] = time();
    $k = array_filter($k, function ($t) { return time() - $t < 90 * DAY_IN_SECONDS; });
    arsort($k);
    update_user_meta($user_id, GHKALE_SSG_KNOWN_META, array_slice($k, 0, 20, true));
}

/** Bu ülke+ağ (ağ bilinmiyorsa yalnız ülke) daha önce görüldü mü? */
function ghkale_ssg_is_known($user_id, $g) {
    foreach (array_keys(ghkale_ssg_known($user_id)) as $k) {
        list($cc, $asn) = array_pad(explode('|', $k), 2, '0');
        if ($cc === $g['cc'] && (empty($g['asn']) || (int) $asn === (int) $g['asn'])) {
            return true;
        }
    }
    return false;
}

function ghkale_ssg_log($kind, $user, $detail) {
    $log = get_option(GHKALE_SSG_LOG, array());
    $log = is_array($log) ? $log : array();
    array_unshift($log, array('kind' => $kind, 'user' => $user, 'detail' => $detail, 'at' => time()));
    update_option(GHKALE_SSG_LOG, array_slice($log, 0, 30), false);
}

function ghkale_ssg_mail($user, $subject, $lines) {
    $to = array_unique(array_filter(array($user->user_email, get_option('admin_email'))));
    $lines[] = '';
    $lines[] = 'Site: ' . home_url();
    $lines[] = 'Hesap: ' . $user->user_login;
    $lines[] = 'Zaman: ' . wp_date('d.m.Y H:i');
    $lines[] = '';
    $lines[] = 'Konum bilgisi: IP Geolocation by DB-IP (db-ip.com).';
    ghkale_notify('SiteHızı Kale: ' . $subject, $lines, array('to' => $to));
}

/** 2) Oturum açılırken konum kaydı. */
add_filter('attach_session_information', function ($session, $user_id) {
    if (!ghkale_ssg_on() || !ghkale_ssg_is_admin_user($user_id) || !function_exists('ghkale_shield_client_ip')) {
        return $session;
    }
    $ip = ghkale_shield_client_ip();
    $g = ghkale_ssg_lookup($ip);
    $session['ghkale_net'] = ghkale_ssg_netkey($ip);
    $session['ghkale_ip'] = $ip;
    $session['ghkale_cc'] = $g ? $g['cc'] : '';
    $session['ghkale_asns'] = ($g && $g['asn']) ? array((int) $g['asn']) : array();
    return $session;
}, 10, 2);

/** 3) Yeni bir ülke/ağdan yönetici girişi. */
add_action('wp_login', function ($login, $user) {
    if (!ghkale_ssg_on() || !ghkale_ssg_is_admin_user($user->ID) || !function_exists('ghkale_shield_client_ip')) {
        return;
    }
    $ip = ghkale_shield_client_ip();
    $g = ghkale_ssg_lookup($ip);
    if (!$g) {
        return;
    }
    $first = !ghkale_ssg_known($user->ID);
    if (!$first && !ghkale_ssg_is_known($user->ID, $g)) {
        ghkale_ssg_log('new_place', $user->user_login, ghkale_ssg_place_label($g) . ', ' . $ip);
        ghkale_ssg_mail($user, 'Yeni bir yerden yönetici girişi (' . $user->user_login . ')', array(
            'Yönetici hesabınıza daha önce görülmemiş bir yerden giriş yapıldı.',
            '',
            'Yer: ' . ghkale_ssg_place_label($g),
            'IP adresi: ' . $ip,
            '',
            'Siz girdiyseniz (yolculuk, yeni internet bağlantısı, VPN) sorun yok.',
            'Siz değilseniz: hemen parolanızı değiştirin (Kullanıcılar → Profil), "Diğer tüm oturumları kapat" düğmesine basın ve 2FA\'yı açın (SiteHızı Kale → Koruma).',
        ));
    }
    ghkale_ssg_remember($user->ID, $g);
}, 20, 2);

/** Oturum her istekte: IP ağı değiştiyse konumu karşılaştır. */
add_action('init', function () {
    if (!ghkale_ssg_on() || (defined('WP_CLI') && WP_CLI) || wp_doing_cron() || !is_user_logged_in() || !function_exists('ghkale_shield_client_ip')) {
        return;
    }
    $user = wp_get_current_user();
    if (!ghkale_ssg_is_admin_user($user->ID)) {
        return;
    }
    $token = wp_get_session_token();
    if ($token === '') {
        return; // uygulama parolası vb. çerezsiz giriş
    }
    $mgr = WP_Session_Tokens::get_instance($user->ID);
    $s = $mgr->get($token);
    if (!is_array($s)) {
        return;
    }
    $ip = ghkale_shield_client_ip();
    $net = ghkale_ssg_netkey($ip);
    if (($s['ghkale_net'] ?? '') === $net) {
        return; // hızlı yol: aynı ağ
    }
    $g = ghkale_ssg_lookup($ip);
    if (!isset($s['ghkale_net'])) {
        // Anahtar açılmadan önce açılmış oturum: şimdiki yeri taban al.
        $s['ghkale_net'] = $net;
        $s['ghkale_ip'] = $ip;
        $s['ghkale_cc'] = $g ? $g['cc'] : '';
        $s['ghkale_asns'] = ($g && $g['asn']) ? array((int) $g['asn']) : array();
        $mgr->update($token, $s);
        return;
    }
    if (!$g) {
        return; // konum bilinmiyor: düşürme yok, sonra yeniden denenir
    }
    $old_cc = (string) ($s['ghkale_cc'] ?? '');
    if ($old_cc === '') {
        $s['ghkale_cc'] = $g['cc'];
    } elseif ($old_cc !== $g['cc']) {
        $old_ip = (string) ($s['ghkale_ip'] ?? '');
        $mgr->destroy($token);
        wp_clear_auth_cookie();
        ghkale_ssg_log('dropped', $user->user_login, $old_cc . ' → ' . ghkale_ssg_place_label($g) . ', ' . $ip);
        ghkale_ssg_mail($user, '[ÖNEMLİ] Yönetici oturumu kapatıldı (' . $user->user_login . ')', array(
            'Yönetici oturumunuz açıldığı ülkeden (' . $old_cc . ') farklı bir ülkeden kullanıldığı için kapatıldı.',
            '',
            'Oturumun açıldığı yer: ' . $old_cc . ($old_ip !== '' ? ', ' . $old_ip : ''),
            'Kullanılmak istendiği yer: ' . ghkale_ssg_place_label($g),
            'IP adresi: ' . $ip,
            '',
            'Siz VPN açtıysanız ya da yolculuktaysanız sorun yok; yeniden giriş yapmanız yeterli.',
            'Siz değilseniz oturum çereziniz çalınmış olabilir: bilgisayarınızı zararlı yazılıma karşı taratın, parolanızı değiştirin ve 2FA\'yı açın (SiteHızı Kale → Koruma).',
        ));
        if (wp_doing_ajax() || (defined('REST_REQUEST') && REST_REQUEST) || (isset($_SERVER['REQUEST_URI']) && strpos((string) wp_unslash($_SERVER['REQUEST_URI']), '/wp-json/') !== false)) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- raw path for substring check only
            status_header(403);
            wp_send_json(array('code' => 'ghkale_session_closed', 'message' => 'Oturum güvenlik nedeniyle kapatıldı. Yeniden giriş yapın.'), 403);
        }
        wp_safe_redirect(add_query_arg('ghkale_ssg', '1', wp_login_url()));
        exit;
    } elseif (!empty($g['asn']) && !in_array((int) $g['asn'], array_map('intval', (array) ($s['ghkale_asns'] ?? array())), true)) {
        $s['ghkale_asns'][] = (int) $g['asn'];
        if (!ghkale_ssg_is_known($user->ID, $g)) {
            ghkale_ssg_log('new_network', $user->user_login, ghkale_ssg_place_label($g) . ', ' . $ip);
            ghkale_ssg_mail($user, 'Yönetici oturumu yeni bir ağdan kullanıldı (' . $user->user_login . ')', array(
                'Açık yönetici oturumunuz daha önce görülmemiş bir ağdan kullanıldı. Ülke aynı olduğu için oturum kapatılmadı.',
                '',
                'Yeni ağ: ' . ghkale_ssg_place_label($g),
                'IP adresi: ' . $ip,
                '',
                'Siz başka bir internete geçtiyseniz (mobil hat, iş yeri, misafir ağı) sorun yok; bu ağ için bir daha e-posta gelmez.',
                'Siz değilseniz: Kullanıcılar → Profil\'den "Diğer tüm oturumları kapat"a basın, parolanızı değiştirin ve 2FA\'yı açın.',
            ));
        }
        ghkale_ssg_remember($user->ID, $g);
    }
    $s['ghkale_net'] = $net;
    $s['ghkale_ip'] = $ip;
    $mgr->update($token, $s);
}, 1);

add_filter('login_message', function ($msg) {
    if (isset($_GET['ghkale_ssg'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter
        $msg .= '<div class="message" style="border-left-color:#d63638">Oturumunuz farklı bir ülkeden kullanıldığı için güvenlik amacıyla kapatıldı. Yeniden giriş yapın. Siz değilseniz parolanızı değiştirin.</div>';
    }
    return $msg;
});

/** Sağlık maddesi H-28: yönetici oturumu koruması. */
function ghkale_ssg_health_check() {
    $base = array('id' => 'H-28', 'label' => 'Yönetici oturumu koruması');
    if (!ghkale_ssg_on()) {
        return $base + array('pass' => false, 'severity' => 'low',
            'desc' => 'Kapalı. Yönetici oturumu "beni hatırla" ile 14 gün açık kalır; çalınan oturum çereziyle giren kişi fark edilmez.',
            'fix' => 'Koruma → Sertleştirme\'den "Yönetici Oturumu Koruması"nı açın.');
    }
    $recent = array_filter((array) get_option(GHKALE_SSG_LOG, array()), function ($e) { return time() - (int) ($e['at'] ?? 0) < 7 * DAY_IN_SECONDS; });
    $dropped = array_filter($recent, function ($e) { return $e['kind'] === 'dropped'; });
    $panel = function_exists('ghkale_panel_site_token') && ghkale_panel_site_token() !== '';
    $src = $panel ? '' : ' Panel bağlı olmadığı için yalnız Cloudflare ülke bilgisi kullanılıyor; ağ değişimi izlenemiyor.';
    if ($recent) {
        $parts = array_map(function ($e) {
            $l = array('dropped' => 'oturum kapatıldı', 'new_place' => 'yeni yerden giriş', 'new_network' => 'yeni ağ');
            return $e['user'] . ': ' . ($l[$e['kind']] ?? $e['kind']) . ' (' . $e['detail'] . ', ' . wp_date('d.m.Y H:i', $e['at']) . ')';
        }, array_slice($recent, 0, 5));
        return $base + array('pass' => !$dropped, 'severity' => $dropped ? 'high' : 'medium',
            'desc' => 'Açık. Son 7 günde: ' . implode('; ', $parts) . '.' . $src . ($dropped ? ' Siz VPN/yolculuk nedeniyle düştüyseniz sorun yok.' : ''),
            'fix' => $dropped ? 'Siz değilseniz parolanızı değiştirin, 2FA\'yı açın ve bilgisayarınızı taratın.' : null);
    }
    return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null,
        'desc' => 'Açık: yönetici oturumu en fazla 1 gün; başka ülkeden kullanılan oturum kapatılır.' . $src);
}
