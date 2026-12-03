<?php
/**
 * Cloudflare Guard — Aşama 5: Origin IP sızıntı testi (farklılaşan özellik).
 * Ayrı, günde 1 kez çalışan bir WP-Cron işi — ana denetimden (ghkale_cf_run_audit)
 * KASITLI OLARAK AYRI, çünkü crt.sh/DoH sorguları yavaş olabilir ve
 * "Şimdi Kontrol Et" butonunu (hızlı, sadece Cloudflare API) yavaşlatmamalı.
 *
 * Yöntem: (1) zone'daki "gri bulut" (proxied=false) A kayıtları — en
 * güvenilir sinyal, tahmin gerektirmez; (2) crt.sh sertifika şeffaflık
 * loglarından alt alan adı listesi + Cloudflare'in kendi DoH çözücüsüyle
 * çözümleme, Cloudflare IP aralıkları dışında kalan sonuçlar aday olur;
 * (3) e-posta kayıtları: MX sunucularının IP'leri + SPF'teki tekil ip4:'ler.
 * Her aday IP'ye gerçek domain Host header'ıyla doğrudan istek atılıp
 * yanıt site başlığıyla eşleşiyor mu diye bakılır — sadece EŞLEŞME
 * bulunursa "açık" denir, aksi halde "temiz" (asla tahminle "kritik").
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_cf_ipv4_in_cidr($ip, $cidr) {
    if (strpos($cidr, '/') === false) {
        return $ip === $cidr;
    }
    list($subnet, $bits) = explode('/', $cidr, 2);
    $ip_long = ip2long($ip);
    $subnet_long = ip2long($subnet);
    if ($ip_long === false || $subnet_long === false) {
        return false;
    }
    $bits = (int) $bits;
    $mask = $bits === 0 ? 0 : (-1 << (32 - $bits));
    return ($ip_long & $mask) === ($subnet_long & $mask);
}

function ghkale_cf_cloudflare_ipv4_fallback() {
    // Cloudflare'in kendi yayınladığı liste ağa erişilemediğinde kullanılan
    // yedek — nadiren değişir, ama asıl kaynak her zaman canlı liste.
    return array(
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
        '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
        '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    );
}

function ghkale_cf_cloudflare_ipv4_ranges() {
    $cached = get_transient('ghkale_cf_ip_ranges_v4');
    if ($cached !== false) {
        return $cached;
    }
    $r = wp_remote_get('https://www.cloudflare.com/ips-v4', array('timeout' => 10));
    $lines = array();
    if (!is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200) {
        $lines = array_values(array_filter(array_map('trim', explode("\n", wp_remote_retrieve_body($r)))));
    }
    if (empty($lines)) {
        $lines = ghkale_cf_cloudflare_ipv4_fallback();
    }
    set_transient('ghkale_cf_ip_ranges_v4', $lines, DAY_IN_SECONDS);
    return $lines;
}

function ghkale_cf_cloudflare_ipv6_ranges() {
    $cached = get_transient('ghkale_cf_ip_ranges_v6');
    if ($cached !== false) {
        return $cached;
    }
    $r = wp_remote_get('https://www.cloudflare.com/ips-v6', array('timeout' => 10));
    $lines = array();
    if (!is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200) {
        $lines = array_values(array_filter(array_map('trim', explode("\n", wp_remote_retrieve_body($r)))));
    }
    if (empty($lines)) {
        $lines = array('2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32');
    }
    set_transient('ghkale_cf_ip_ranges_v6', $lines, DAY_IN_SECONDS);
    return $lines;
}

function ghkale_cf_ipv6_in_cidr($ip, $cidr) {
    list($subnet, $bits) = array_pad(explode('/', $cidr, 2), 2, '128');
    $a = @inet_pton($ip);
    $b = @inet_pton($subnet);
    if ($a === false || $b === false || strlen($a) !== 16 || strlen($b) !== 16) {
        return false;
    }
    $bits = (int) $bits;
    $bytes = intdiv($bits, 8);
    if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
        return false;
    }
    $rem = $bits % 8;
    if ($rem === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $rem)) & 0xFF;
    return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
}

/** Genel (yerel/ayrılmış olmayan), Cloudflare'e ait olmayan IPv6 mı? */
function ghkale_cf_ipv6_is_candidate($ip) {
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return false;
    }
    foreach (ghkale_cf_cloudflare_ipv6_ranges() as $cidr) {
        if (ghkale_cf_ipv6_in_cidr($ip, $cidr)) {
            return false;
        }
    }
    return true;
}

function ghkale_cf_ip_is_cloudflare($ip, $ranges) {
    foreach ($ranges as $cidr) {
        if (ghkale_cf_ipv4_in_cidr($ip, $cidr)) {
            return true;
        }
    }
    return false;
}

/** En güvenilir kaynak: zone'da proxied=false (gri bulut) olan A kayıtları, tahmin gerektirmez. */
function ghkale_cf_origin_candidates_from_dns($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?type=A&per_page=100", $token);
    if (!$r['ok']) {
        return array();
    }
    $out = array();
    foreach ((array) $r['result'] as $rec) {
        if (empty($rec['proxied']) && !empty($rec['content'])) {
            $out[] = array('host' => $rec['name'], 'ip' => $rec['content'], 'source' => 'dns_gri_bulut');
        }
    }
    // IPv6 (AAAA) gri bulut kayıtları: panel IPv6 ile deneyemez, yalnız not düşülür.
    $r6 = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?type=AAAA&per_page=100", $token);
    if ($r6['ok']) {
        foreach ((array) $r6['result'] as $rec) {
            if (empty($rec['proxied']) && !empty($rec['content']) && ghkale_cf_ipv6_is_candidate($rec['content'])) {
                $out[] = array('host' => $rec['name'], 'ip' => $rec['content'], 'source' => 'dns_gri_bulut');
            }
        }
    }
    return $out;
}

/**
 * Sertifika şeffaflık loglarından bu domaine ait alt alan adları — null =
 * hiçbir kaynağa ulaşılamadı. Önce Cert Spotter (SSLMate'in ücretsiz API'si,
 * saatte ~100 istek; ölçümde <1 sn), olmazsa crt.sh (joker sorgu 20-30 sn
 * sürüp 502 verebiliyor; süresi dolanlar hariç, tekrarsız istenir).
 */
function ghkale_cf_crtsh_subdomains($domain) {
    $raw_names = null;
    $r = wp_remote_get('https://api.certspotter.com/v1/issuances?domain=' . rawurlencode($domain) . '&include_subdomains=true&expand=dns_names', array('timeout' => 15));
    $data = !is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200 ? json_decode(wp_remote_retrieve_body($r), true) : null;
    if (is_array($data)) {
        $raw_names = array();
        foreach ($data as $row) {
            $raw_names = array_merge($raw_names, (array) ($row['dns_names'] ?? array()));
        }
    } else {
        $r = wp_remote_get('https://crt.sh/?q=' . rawurlencode('%.' . $domain) . '&output=json&exclude=expired&deduplicate=Y', array(
            'timeout' => 25,
            'headers' => array('Accept' => 'application/json'),
        ));
        $data = !is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200 ? json_decode(wp_remote_retrieve_body($r), true) : null;
        if (!is_array($data)) {
            return null;
        }
        $raw_names = array();
        foreach ($data as $row) {
            $raw_names = array_merge($raw_names, explode("\n", (string) ($row['name_value'] ?? '')));
        }
    }
    $names = array();
    $suffix = '.' . $domain;
    foreach ($raw_names as $n) {
        $n = strtolower(trim($n));
        $n = ltrim($n, '*.');
        if ($n === $domain || (strlen($n) > strlen($suffix) && substr($n, -strlen($suffix)) === $suffix)) {
            $names[$n] = true;
        }
    }
    $names = array_keys($names);
    sort($names);
    // crt.sh/DoH'u aşırı yüklememek için makul bir sınır.
    return array_slice($names, 0, 40);
}

/** Cloudflare'in kendi DoH çözücüsü — sitenin kendi hosting'inin yerel DNS önbelleğine bağımlı kalmamak için. */
function ghkale_cf_doh_resolve_a($hostname) {
    $r = wp_remote_get('https://cloudflare-dns.com/dns-query?name=' . rawurlencode($hostname) . '&type=A', array(
        'timeout' => 8,
        'headers' => array('Accept' => 'application/dns-json'),
    ));
    if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
        return array();
    }
    $data = json_decode(wp_remote_retrieve_body($r), true);
    if (empty($data['Answer'])) {
        return array();
    }
    $ips = array();
    foreach ($data['Answer'] as $a) {
        if (($a['type'] ?? 0) === 1 && !empty($a['data'])) {
            $ips[] = $a['data'];
        }
    }
    return $ips;
}

/** DoH ile AAAA kayıtları -- yalnız genel, Cloudflare dışı adresler. */
function ghkale_cf_doh_resolve_aaaa($hostname) {
    $r = wp_remote_get('https://cloudflare-dns.com/dns-query?name=' . rawurlencode($hostname) . '&type=AAAA', array(
        'timeout' => 8,
        'headers' => array('Accept' => 'application/dns-json'),
    ));
    if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
        return array();
    }
    $data = json_decode(wp_remote_retrieve_body($r), true);
    $ips = array();
    foreach ((array) ($data['Answer'] ?? array()) as $a) {
        if ((int) ($a['type'] ?? 0) === 28 && !empty($a['data']) && ghkale_cf_ipv6_is_candidate($a['data'])) {
            $ips[] = $a['data'];
        }
    }
    return $ips;
}

/** crt.sh'den bulunan alt alan adlarını çözüp Cloudflare aralığı DIŞINDA kalanları aday olarak döner. */
function ghkale_cf_origin_candidates_from_crtsh($domain, $cf_ranges) {
    $subs = ghkale_cf_crtsh_subdomains($domain);
    if ($subs === null) {
        return array('candidates' => array(), 'crtsh_ok' => false);
    }
    $candidates = array();
    foreach ($subs as $host) {
        foreach (ghkale_cf_doh_resolve_a($host) as $ip) {
            if (!ghkale_cf_ip_is_cloudflare($ip, $cf_ranges)) {
                $candidates[] = array('host' => $host, 'ip' => $ip, 'source' => 'crt.sh');
            }
        }
        foreach (ghkale_cf_doh_resolve_aaaa($host) as $ip) {
            $candidates[] = array('host' => $host, 'ip' => $ip, 'source' => 'crt.sh');
        }
    }
    return array('candidates' => $candidates, 'crtsh_ok' => true);
}

/**
 * E-posta kayıtları -- en sık sızıntı kaynağı: e-posta web sitesiyle aynı
 * sunucudan çıkıyorsa MX kaydı (mail.alanadi.com → sunucu IP'si) ve SPF
 * kaydı (ip4:sunucu-IP'si) IP'yi herkese gösterir. Proxy'lenemedikleri için
 * Cloudflare'de "turuncu bulut" yapmak da mümkün değil. Google Workspace /
 * Yandex gibi harici bir sağlayıcıda adres o sağlayıcınındır, doğrudan
 * probe siteyi döndürmez -- yanlış alarm üretmez.
 */
function ghkale_cf_doh_resolve_mx($domain) {
    $r = wp_remote_get('https://cloudflare-dns.com/dns-query?name=' . rawurlencode($domain) . '&type=MX', array(
        'timeout' => 8,
        'headers' => array('Accept' => 'application/dns-json'),
    ));
    if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
        return array();
    }
    $data = json_decode(wp_remote_retrieve_body($r), true);
    $hosts = array();
    foreach ((array) ($data['Answer'] ?? array()) as $a) {
        // MX = 15, değer "10 mail.alanadi.com." biçiminde.
        if ((int) ($a['type'] ?? 0) === 15 && preg_match('/^\d+\s+(\S+?)\.?$/', trim((string) ($a['data'] ?? '')), $m)) {
            $hosts[] = strtolower($m[1]);
        }
    }
    return array_values(array_unique($hosts));
}

/** SPF kaydındaki tekil ip4: adresleri. Aralıklar (/24 vb.) atlanır -- onlar mail sağlayıcısının bloklarıdır, tek bir sunucu değil. */
function ghkale_cf_spf_single_ips($domain) {
    $records = function_exists('ghkale_cf_doh_resolve_txt') ? ghkale_cf_doh_resolve_txt($domain) : null;
    $ips = array();
    foreach ((array) $records as $txt) {
        if (stripos($txt, 'v=spf1') !== 0) {
            continue;
        }
        if (preg_match_all('~\bip4:([0-9.]+)(?:/32)?(?=\s|$)~i', $txt, $m)) {
            foreach ($m[1] as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $ips[] = $ip;
                }
            }
        }
    }
    return array_values(array_unique($ips));
}

function ghkale_cf_origin_candidates_from_mail($domain, $cf_ranges) {
    $candidates = array();
    foreach (ghkale_cf_doh_resolve_mx($domain) as $host) {
        foreach (ghkale_cf_doh_resolve_a($host) as $ip) {
            if (!ghkale_cf_ip_is_cloudflare($ip, $cf_ranges)) {
                $candidates[] = array('host' => $host, 'ip' => $ip, 'source' => 'mx');
            }
        }
        foreach (ghkale_cf_doh_resolve_aaaa($host) as $ip) {
            $candidates[] = array('host' => $host, 'ip' => $ip, 'source' => 'mx');
        }
    }
    foreach (ghkale_cf_spf_single_ips($domain) as $ip) {
        if (!ghkale_cf_ip_is_cloudflare($ip, $cf_ranges)) {
            $candidates[] = array('host' => 'SPF', 'ip' => $ip, 'source' => 'spf');
        }
    }
    // SPF'teki tekil ip6: adresleri (aralıklar mail sağlayıcısının bloklarıdır, atlanır).
    $records = function_exists('ghkale_cf_doh_resolve_txt') ? ghkale_cf_doh_resolve_txt($domain) : null;
    foreach ((array) $records as $txt) {
        if (stripos($txt, 'v=spf1') === 0 && preg_match_all('~\bip6:([0-9a-f:]+)(?:/128)?(?=\s|$)~i', $txt, $m)) {
            foreach ($m[1] as $ip) {
                if (ghkale_cf_ipv6_is_candidate($ip)) {
                    $candidates[] = array('host' => 'SPF', 'ip' => $ip, 'source' => 'spf');
                }
            }
        }
    }
    return $candidates;
}

/** Sitenin kendi adı -- başka bir sunucuda tesadüfen görülmesi olası olmayan bir imza. */
function ghkale_cf_site_fingerprint() {
    $name = trim(get_bloginfo('name'));
    return $name !== '' ? $name : null;
}

/** Aday IP'ye gerçek domainin Host header'ıyla doğrudan istek atar, yanıt site imzasını içeriyor mu diye bakar. */
function ghkale_cf_probe_candidate($ip, $domain, $fingerprint) {
    foreach (array('https', 'http') as $scheme) {
        $r = wp_remote_get("{$scheme}://{$ip}/", array(
            'timeout' => 8,
            'sslverify' => false,
            'redirection' => 0,
            'headers' => array('Host' => $domain),
        ));
        if (is_wp_error($r)) {
            continue;
        }
        $body = wp_remote_retrieve_body($r);
        if ($body !== '' && stripos($body, $fingerprint) !== false) {
            return true;
        }
    }
    return false;
}

define('GHKALE_CF_ORIGIN_PROBE_URL', 'https://panel.sitehizi.com/api/v1/origin-probe');

/**
 * Doğrulama adresi: panel, aday IP'ye alan adını sabitleyip
 * ?rest_route=/guvenhizi/v1/origin-proof&n=<nonce> ister. Yalnız o an
 * bekleyen nonce için hash_hmac(nonce, site_token) döner; başka her
 * durumda 404 -- dışarıdan bir "kanıt üretme" kapısı değil.
 */
add_action('rest_api_init', function () {
    register_rest_route('guvenhizi/v1', '/origin-proof', array(
        'methods' => 'GET',
        'permission_callback' => '__return_true',
        'callback' => function ($req) {
            $n = strtolower((string) $req->get_param('n'));
            $token = function_exists('ghkale_panel_site_token') ? ghkale_panel_site_token() : '';
            if (!$token || !preg_match('/^[a-f0-9]{32,64}$/', $n) || !ghkale_cf_origin_nonce_pending($n)) {
                return new WP_REST_Response(array('ok' => false), 404);
            }
            $res = new WP_REST_Response(array('proof' => hash_hmac('sha256', $n, $token)), 200);
            $res->header('Cache-Control', 'no-store, private');
            return $res;
        },
    ));
});

/*
 * Bekleyen nonce'lar dizi olarak tutulur: günlük kontrol ile elle başlatılan
 * kontrol aynı anda çalışırsa biri diğerinin nonce'unu ezmesin (ezilirse
 * panel doğrulayamaz, sonuç yanlış çıkar). Her biri 5 dk geçerli.
 */
function ghkale_cf_origin_nonce_add($nonce) {
    $list = get_transient('ghkale_cf_origin_nonces');
    $list = is_array($list) ? $list : array();
    $now = time();
    $list = array_filter($list, function ($exp) use ($now) { return $exp > $now; });
    $list[$nonce] = $now + 5 * MINUTE_IN_SECONDS;
    set_transient('ghkale_cf_origin_nonces', array_slice($list, -5, 5, true), 5 * MINUTE_IN_SECONDS);
}

function ghkale_cf_origin_nonce_remove($nonce) {
    $list = get_transient('ghkale_cf_origin_nonces');
    if (is_array($list) && isset($list[$nonce])) {
        unset($list[$nonce]);
        $list ? set_transient('ghkale_cf_origin_nonces', $list, 5 * MINUTE_IN_SECONDS) : delete_transient('ghkale_cf_origin_nonces');
    }
}

function ghkale_cf_origin_nonce_pending($nonce) {
    $list = get_transient('ghkale_cf_origin_nonces');
    if (!is_array($list)) {
        return false;
    }
    foreach ($list as $n => $exp) {
        if ($exp > time() && hash_equals((string) $n, $nonce)) {
            return true;
        }
    }
    return false;
}

/** Sunucunun kendi genel IPv4 adresleri: SERVER_ADDR (genelse) ve dışarı çıkış IP'si. */
function ghkale_cf_origin_own_ips() {
    $ips = array();
    $addr = isset($_SERVER['SERVER_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR'])) : '';
    if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        $ips[] = $addr;
    }
    $out = function_exists('ghkale_cf_attack_server_ip') ? ghkale_cf_attack_server_ip() : null;
    if ($out && filter_var($out, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        $ips[] = $out;
    }
    return array_values(array_unique($ips));
}

/** Panelden dış deneme ister. Başarısızsa null. */
function ghkale_cf_origin_probe_via_panel($candidates, $force) {
    $token = function_exists('ghkale_panel_site_token') ? ghkale_panel_site_token() : '';
    if (!$token) {
        return null;
    }
    $map = array('dns_gri_bulut' => 'dns', 'crt.sh' => 'crt', 'mx' => 'mx', 'spf' => 'spf', 'own' => 'own');
    $send = array();
    foreach ($candidates as $c) {
        $send[] = array('ip' => $c['ip'], 'host' => $c['host'], 'source' => $map[$c['source']] ?? 'dns');
    }
    $nonce = bin2hex(random_bytes(16));
    ghkale_cf_origin_nonce_add($nonce);
    $res = wp_remote_post(GHKALE_CF_ORIGIN_PROBE_URL, array(
        'timeout' => 60,
        'body' => array(
            'site_token' => $token,
            'nonce' => $nonce,
            'candidates' => wp_json_encode(array_slice($send, 0, 10)),
            'force' => $force ? 1 : 0,
        ),
    ));
    ghkale_cf_origin_nonce_remove($nonce);
    $data = is_wp_error($res) ? null : json_decode(wp_remote_retrieve_body($res), true);
    if (!is_array($data) || !isset($data['status']) || !in_array($data['status'], array('open', 'closed', 'uncertain', 'no_candidates'), true)) {
        return null;
    }
    return $data;
}

/**
 * Tüm süreci çalıştırır ve ghkale_cf_origin_check_result option'ına önbellekler.
 *
 * Panel bağlıysa deneme DIŞARIDAN yapılır (kendi IP'sine kendi içinden
 * atılan istek güvenlik duvarına uğramaz, "yalnız Cloudflare'e açık"
 * kurulumu yanlışlıkla "açık" gösterirdi). Adaylara sunucunun kendi IP'si
 * de eklenir: kayıtlarda görünmese bile sunucu dışarıya açıksa eski DNS
 * geçmişinden ya da internet taramalarından bulunabilir.
 *
 * Panel yoksa eski yerel deneme yalnız sunucunun kendi IP'si OLMAYAN
 * adaylarla yapılır; karar verilemezse "bilinmiyor".
 */
function ghkale_cf_run_origin_check($force = false) {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return new WP_Error('ghkale_cf_not_connected', 'Cloudflare bağlı değil.');
    }

    $domain = preg_replace('~^www\.~i', '', wp_parse_url(home_url(), PHP_URL_HOST));
    $cf_ranges = ghkale_cf_cloudflare_ipv4_ranges();
    $own_ips = ghkale_cf_origin_own_ips();

    $dns_candidates = ghkale_cf_origin_candidates_from_dns($token, $zone_id);
    $mail_candidates = ghkale_cf_origin_candidates_from_mail($domain, $cf_ranges);
    $crt = ghkale_cf_origin_candidates_from_crtsh($domain, $cf_ranges);

    // Kayıtlardan bulunanlar önce (hangi kayıttan sızdığı bilgisi kaybolmasın), sonra kendi IP'si.
    $seen = array();
    $unique = array();
    $v6_seen = array();
    foreach (array_merge($dns_candidates, $mail_candidates, $crt['candidates']) as $c) {
        if (isset($seen[$c['ip']])) {
            continue;
        }
        $seen[$c['ip']] = true;
        if (filter_var($c['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $unique[] = $c;
        } elseif (filter_var($c['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $v6_seen[] = $c;
        }
    }
    foreach ($own_ips as $ip) {
        if (!isset($seen[$ip]) && !ghkale_cf_ip_is_cloudflare($ip, $cf_ranges)) {
            $seen[$ip] = true;
            $unique[] = array('host' => '', 'ip' => $ip, 'source' => 'own');
        }
    }

    $mail_direct = ghkale_cf_mail_sent_directly();
    $panel = ghkale_cf_origin_probe_via_panel($unique, $force);
    if ($panel !== null) {
        $result = ghkale_cf_origin_result_from_panel($panel, $own_ips, $mail_direct, $unique);
    } else {
        $result = ghkale_cf_origin_result_local($unique, $own_ips, $domain, $dns_candidates, $crt);
    }
    if ($mail_direct && empty($result['mail_noted'])) {
        $result['note'] = trim($result['note'] . ' ' . ghkale_cf_mail_direct_note());
    }
    unset($result['mail_noted']);
    if ($v6_seen) {
        $v = $v6_seen[0];
        $result['note'] = trim($result['note'] . ' Ayrıca IPv6 adresi ' . $v['ip'] . ' (' . ghkale_cf_origin_source_label($v) . ') kayıtlarda görünüyor. Bu adresten siteye erişilip erişilemediği denenemedi (dış deneme şimdilik yalnız IPv4); sunucunun güvenlik duvarı kuralının IPv6\'yı da kapsadığından emin olun, VPS kartındaki betik ikisini de kapsar.');
        $result['ipv6_seen'] = array_slice(array_column($v6_seen, 'ip'), 0, 5);
    }
    $result['checked_at'] = time();
    update_option('ghkale_cf_origin_check_result', $result, false);
    return $result;
}

function ghkale_cf_origin_source_label($c) {
    switch ($c['source'] ?? '') {
        case 'own': return 'sunucunun kendi adresi';
        case 'mx': return ($c['host'] ?? '') . ' (MX) kaydı';
        case 'spf': return 'SPF kaydı';
        default: return ($c['host'] ?? '') . ' kaydı';
    }
}

/*
 * WordPress e-postasının nasıl gönderildiği, gönderim anında kaydedilir.
 * Yalnız kesin durum işaretlenir: PHPMailer'ın kendisi (bir eklentinin alt
 * sınıfı değil) mail()/sendmail ile gönderiyorsa e-posta bu sunucudan çıkar
 * ve başlıkta sunucu IP'si yazar. SMTP ya da API kullanan eklentilerde
 * (sağlayıcıya göre değişir) bir şey söylenmez; pre_wp_mail ile gönderimi
 * tamamen devralan eklentilerde bu kanca hiç çalışmaz, kayıt oluşmaz.
 */
add_action('phpmailer_init', function ($phpmailer) {
    $rec = array(
        'class' => get_class($phpmailer),
        'mailer' => (string) ($phpmailer->Mailer ?? ''),
        'host' => ($phpmailer->Mailer ?? '') === 'smtp' ? substr((string) $phpmailer->Host, 0, 120) : '',
    );
    $prev = get_option('ghkale_mail_transport');
    if (!is_array($prev) || array_diff_assoc($rec, array_intersect_key($prev, $rec)) || (time() - (int) ($prev['at'] ?? 0)) > DAY_IN_SECONDS) {
        $rec['at'] = time();
        update_option('ghkale_mail_transport', $rec, false);
    }
}, PHP_INT_MAX);

/** true = son 30 günde e-posta kesin olarak doğrudan bu sunucudan gönderildi; null = bilinmiyor/başka yol. */
function ghkale_cf_mail_sent_directly() {
    $t = get_option('ghkale_mail_transport');
    if (!is_array($t) || (time() - (int) ($t['at'] ?? 0)) > 30 * DAY_IN_SECONDS) {
        return null;
    }
    $plain = in_array(ltrim((string) $t['class'], '\\'), array('PHPMailer\\PHPMailer\\PHPMailer', 'PHPMailer'), true);
    return $plain && in_array($t['mailer'], array('mail', 'sendmail', 'qmail'), true) ? true : null;
}

function ghkale_cf_mail_direct_note() {
    return 'Sitenizin e-postaları (sipariş, form bildirimi) doğrudan bu sunucudan gönderiliyor; giden her e-postanın başlığında sunucunun IP adresi yazar. Bir e-posta gönderim servisine (SMTP/API eklentisi) geçmek bu sızıntıyı kapatır.';
}

function ghkale_cf_origin_result_from_panel($panel, $own_ips, $mail_direct = null, $current = array()) {
    $open = array_values(array_filter((array) ($panel['results'] ?? array()), function ($r) {
        return !empty($r['open']);
    }));
    // Panel 10 dk içinde önbellekten dönebilir; o sonuçtaki kaynak bilgisi eski
    // aday listesine aittir. Açık IP'nin kaynağı bugünkü listeden yeniden eşlenir
    // (kayıtlardan gelenler listede kendi IP'den önce durur, ilk eşleşme yeter).
    foreach ($open as $i => $r) {
        foreach ((array) $current as $c) {
            if (($c['ip'] ?? '') === ($r['ip'] ?? null)) {
                $map = array('dns_gri_bulut' => 'dns', 'crt.sh' => 'crt');
                $open[$i]['source'] = $map[$c['source']] ?? $c['source'];
                $open[$i]['host'] = $c['host'];
                break;
            }
        }
    }
    if ($panel['status'] === 'closed') {
        return array('good' => true, 'status_label' => 'Kapalı', 'via' => 'panel', 'note' => 'Sunucunuz Cloudflare dışından gelen isteklere bu siteyi vermiyor (dışarıdan denendi). IP adresi bilinse bile saldırı Cloudflare\'i atlatamaz.');
    }
    if ($panel['status'] === 'uncertain') {
        return array('good' => null, 'status_label' => 'Belirsiz', 'via' => 'panel', 'note' => 'Sunucunuz dışarıdan gelen denemeye cevap verdi ama bir güvenlik katmanı (ör. hosting firmasının güvenlik duvarı ya da bir güvenlik eklentisi) denemeyi durdurdu; Cloudflare atlanarak siteye erişilip erişilemediği anlaşılamadı. Sunucuyu yalnız Cloudflare\'e açmak bu soruyu kesin olarak kapatır (VPS kartındaki betik).');
    }
    if ($panel['status'] !== 'open' || !$open) {
        return array('good' => null, 'status_label' => 'bilinmiyor', 'via' => 'panel', 'note' => 'Denenecek bir sunucu adresi bulunamadı.');
    }
    $leaked = array_values(array_filter($open, function ($r) {
        return ($r['source'] ?? '') !== 'own';
    }));
    $mail = array_filter($leaked, function ($r) {
        return in_array($r['source'] ?? '', array('mx', 'spf'), true);
    });
    $fix = ' Çözüm: sunucunuzun güvenlik duvarında 80/443 portlarını yalnız Cloudflare\'e açın (VPS kartındaki betik). Paylaşımlı hostingdeyseniz bunu hosting firmanız yapabilir.';
    if ($leaked) {
        $l = $leaked[0];
        $hint = $mail ? ' E-posta bu sunucudan çıktığı sürece IP herkese görünür; IP değiştirmeden önce e-postayı ayrı bir servise taşıyın.' : '';
        return array(
            'good' => false,
            'status_label' => 'Açık',
            'via' => 'panel',
            'mail_noted' => (bool) $mail,
            'note' => "Gerçek sunucu IP'si ({$l['ip']}, " . ghkale_cf_origin_source_label($l) . ' üzerinden bulundu) dışarıdan denendi: Cloudflare atlanarak siteye doğrudan erişiliyor.' . $hint . $fix,
        );
    }
    if ($mail_direct) {
        return array(
            'good' => false,
            'status_label' => 'Açık',
            'via' => 'panel',
            'mail_noted' => true,
            'note' => "Sunucunuz ({$open[0]['ip']}) Cloudflare dışından gelen isteklere de siteyi veriyor (dışarıdan denendi). Adres DNS kayıtlarında görünmese de e-postalarınız ele veriyor: " . ghkale_cf_mail_direct_note() . $fix,
        );
    }
    return array(
        'good' => false,
        'status_label' => 'Açık (kayıtlarda yok)',
        'via' => 'panel',
        'note' => "Sunucunuzun adresi ({$open[0]['ip']}) şu an herkese açık bir kayıtta görünmüyor, ama sunucu Cloudflare dışından gelen isteklere de siteyi veriyor. Eski DNS kayıtlarından ya da internet taramalarından bulunursa saldırı Cloudflare'i atlatabilir." . $fix,
    );
}

/** Panel yokken: eski yerel deneme, ama sunucunun kendi IP'si kendi içinden denenmez. */
function ghkale_cf_origin_result_local($unique, $own_ips, $domain, $dns_candidates, $crt) {
    $fingerprint = ghkale_cf_site_fingerprint();
    if (!$fingerprint) {
        return array('good' => null, 'status_label' => 'bilinmiyor', 'via' => 'yerel', 'note' => 'Site başlığı boş, doğrulama için bir imza bulunamadı.');
    }
    $skipped_own = false;
    foreach ($unique as $c) {
        if (in_array($c['ip'], $own_ips, true)) {
            $skipped_own = true;
            continue;
        }
        if (ghkale_cf_probe_candidate($c['ip'], $domain, $fingerprint)) {
            $hint = in_array($c['source'], array('mx', 'spf'), true)
                ? ' E-posta bu sunucudan çıktığı sürece IP herkese görünür; IP değiştirmeden önce e-postayı ayrı bir servise taşıyın, yoksa yeni IP de aynı kayıttan bulunur.'
                : '';
            return array('good' => false, 'status_label' => 'Açık', 'via' => 'yerel', 'note' => "Gerçek sunucu IP'si ({$c['ip']}, " . ghkale_cf_origin_source_label($c) . ' üzerinden bulundu) Cloudflare atlanarak doğrudan erişilebiliyor.' . $hint);
        }
    }
    if ($skipped_own) {
        return array('good' => null, 'status_label' => 'bilinmiyor', 'via' => 'yerel', 'note' => 'Sunucunuzun adresi bir kayıtta görünüyor; dışarıdan erişilebilir mi, bu sunucunun kendi içinden doğru denenemez. Dış deneme için Kale\'ın panele bağlı (lisanslı) olması gerekir.');
    }
    if (empty($dns_candidates) && !$crt['crtsh_ok']) {
        return array('good' => null, 'status_label' => 'bilinmiyor', 'via' => 'yerel', 'note' => 'Sertifika kayıt servisleri (Cert Spotter, crt.sh) yanıt vermedi, alt alan adları taranamadı. DNS ve e-posta kayıtlarında açık bulunmadı. Yarın kendiliğinden yeniden denenecek.');
    }
    return array('good' => true, 'status_label' => 'Temiz', 'via' => 'yerel', 'note' => 'Kayıtlarda sunucu adresi bulunmadı. Sunucunun dışarıya kapalı olup olmadığı ancak dış denemeyle (panel bağlantısı) görülebilir.');
}

function ghkale_cf_last_origin_check() {
    return get_option('ghkale_cf_origin_check_result', null);
}

add_action('ghkale_cf_daily_origin_check_cron', function () {
    if (ghkale_cf_connected() && !ghkale_cf_token_broken()) {
        ghkale_cf_run_origin_check();
    }
});
