<?php
/**
 * Saldırı Modu -- site HTTP saldırısı (L7) altındayken tek tıkla açılan,
 * geçici sıkı kural seti. Cloudflare'in "Under Attack" modunun yerine:
 * o mod HER ziyaretçiye doğrulama ekranı gösterir, gerçek kullanıcılar
 * takılır. Burada yalnız saldırı trafiğinin tipik kaynakları hedeflenir.
 *
 * İki parça, ikisi de ücretsiz planda çalışır:
 * 1) Custom Rule (http_request_firewall_custom): veri merkezi/bulut ASN'leri
 *    ve boş User-Agent → managed_challenge. Gerçek ziyaretçi ev/mobil
 *    internetinden gelir; saldırı trafiği çoğunlukla kiralık sunuculardan.
 *    Hariç: doğrulanmış botlar (Googlebot vb.), sitenin kendi sunucu IP'si
 *    (wp-cron/loopback istekleri) ve WooCommerce ödeme bildirimleri (wc-api).
 *    Ülke kapısıyla aynı fazı paylaşır -- tek kural, ücretsiz plandaki 5
 *    kural hakkından yalnız birini kullanır.
 * 2) Cache Rule (http_request_cache_settings): oturumsuz ziyaretçinin
 *    sayfaları Cloudflare'den sunulur, istek sunucuya hiç ulaşmaz. Oturum,
 *    sepet, yorum ve parola çerezleri ile wp-admin/giriş/REST/cron hariç.
 *    Süre "respect_origin": WooCommerce sepet/ödeme sayfalarının gönderdiği
 *    no-cache başlıkları geçerli kalır (dile göre değişen slug'lara metinle
 *    bakmak güvenilmez olurdu -- cache-rules denetimindeki aynı ilke).
 *
 * Yol bazlı hız sınırı BİLEREK yok: ücretsiz planın tek hız sınırı kuralı
 * giriş/XML-RPC korumasına ayrıldı (cloudflare-fix.php).
 *
 * Mod 24 saat sonra kendiliğinden kapanır -- açık unutulursa ödeme/webhook
 * gibi veri merkezinden gelen meşru istekler challenge'a takılmasın diye.
 * Müşterinin kendi kurallarına dokunulmaz (kurallar description ile tanınır).
 *
 * Hazırlık: saldırı anında PHP işçileri dolduğu için WordPress paneli
 * çoğu zaman açılmaz -- düğmeye basılamaz. Bu yüzden kurallar site
 * sağlıklıyken KAPALI olarak kurulabilir; saldırıda Cloudflare panelinden
 * (sunucudan bağımsız) tek anahtarla açılır. Hazırlık varken "kapat"
 * kuralları silmez, kapalı duruma döndürür. Cloudflare panelinden yapılan
 * aç/kapat ghkale_cf_attack_mode_sync() ile yerel duruma yansır ve 24 saatlik
 * otomatik kapanma oradan açılan mod için de kurulur. SSH'tan:
 * `wp guvenhizi attack-mode on|off|prepare|status` (cloudflare-cli.php).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CF_ATTACK_WAF_DESC', 'SiteHızı Kale — Saldırı Modu (veri merkezi doğrulaması)');
define('GHKALE_CF_ATTACK_CACHE_DESC', 'SiteHızı Kale — Saldırı Modu (ziyaretçi önbelleği)');
define('GHKALE_CF_ATTACK_DURATION', DAY_IN_SECONDS);

/** Büyük bulut/VPS sağlayıcıları. Türk hosting ASN'leri bilerek yok -- ödeme kuruluşları ve izleme servisleri oradan gelir. */
function ghkale_cf_attack_datacenter_asns() {
    return array(
        16509, 14618,          // Amazon AWS
        15169, 396982,         // Google / Google Cloud
        8075,                  // Microsoft Azure
        16276,                 // OVH
        24940, 213230,         // Hetzner
        14061,                 // DigitalOcean
        63949,                 // Akamai Linode
        20473,                 // Vultr (Choopa)
        51167,                 // Contabo
        197540,                // netcup
        45102, 37963,          // Alibaba Cloud
        132203,                // Tencent Cloud
        31898,                 // Oracle Cloud
        12876,                 // Scaleway
        9009,                  // M247
        60781, 28753,          // Leaseweb
        36352,                 // ColoCrossing
        49981,                 // WorldStream
        62240,                 // Clouvider
        202425,                // IP Volume
        212238,                // Datacamp
    );
}

function ghkale_cf_attack_mode_state() {
    $s = get_option('ghkale_cf_attack_mode', array());
    return is_array($s) ? $s : array();
}

function ghkale_cf_attack_mode_is_on() {
    return !empty(ghkale_cf_attack_mode_state()['on_at']);
}

/** Sunucunun dışarıya çıkan IP'si -- Cloudflare'in trace uç noktası isteği yapanın IP'sini düz metin döner. Bulunamazsa null. */
function ghkale_cf_attack_server_ip() {
    $r = wp_remote_get('https://www.cloudflare.com/cdn-cgi/trace', array('timeout' => 8));
    if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
        return null;
    }
    if (preg_match('/^ip=(.+)$/m', wp_remote_retrieve_body($r), $m)) {
        $ip = trim($m[1]);
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null;
    }
    return null;
}

/**
 * Google-Agent (kullanıcı adına siteyi gezen Google ajanı) Google'ın ASN'sinden
 * gelir; Cloudflare'in onu cf.client.bot saydığı belgelenmemiş. Google, WAF'ta
 * izin verilmesini ve bot doğrulaması gösterilmemesini istiyor:
 * developers.google.com/crawling/docs/crawlers-fetchers/allow-google-agent
 * İstisna User-Agent'a tek başına değil, Google'ın yayınladığı IP listesiyle
 * birlikte bakar -- yalnız UA'ya bakılsa saldırgan onu yazıp geçerdi.
 * Liste haftada bir yenilenir; alınamazsa aşağıdaki son bilinen liste kullanılır.
 */
function ghkale_cf_attack_google_agent_ranges() {
    $fallback = array( // 26.11.2026 user-triggered-agents.json
        '136.121.16.0/24', '136.121.24.0/21', '136.121.40.0/21', '136.122.0.0/16',
        '74.125.232.0/28', '74.125.232.16/28', '74.125.232.32/28', '74.125.232.48/28',
        '74.125.232.64/28', '74.125.232.80/28', '74.125.232.96/28', '74.125.232.112/28',
        '2001:4860:c::/124', '2001:4860:c::10/124', '2001:4860:c::20/124', '2001:4860:c::30/124',
        '2001:4860:c::40/124', '2001:4860:c::50/124', '2001:4860:c::60/124', '2001:4860:c::70/124',
    );
    $cached = get_transient('ghkale_cf_gagent_ranges');
    if (is_array($cached) && $cached) {
        return $cached;
    }
    $out = array();
    $r = wp_remote_get('https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json', array('timeout' => 8));
    if (!is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200) {
        $j = json_decode(wp_remote_retrieve_body($r), true);
        foreach ((array) ($j['prefixes'] ?? array()) as $p) {
            $cidr = (string) ($p['ipv4Prefix'] ?? $p['ipv6Prefix'] ?? '');
            $parts = explode('/', $cidr);
            if (count($parts) === 2 && filter_var($parts[0], FILTER_VALIDATE_IP) && ctype_digit($parts[1])) {
                $out[] = $cidr;
            }
        }
    }
    // Liste beklenmedik büyüklükteyse (kural ifadesi 4096 karakterle sınırlı) son bilinen listeye dön.
    if (!$out || count($out) > 150) {
        set_transient('ghkale_cf_gagent_ranges', $fallback, DAY_IN_SECONDS);
        return $fallback;
    }
    sort($out);
    set_transient('ghkale_cf_gagent_ranges', $out, WEEK_IN_SECONDS);
    return $out;
}

function ghkale_cf_attack_waf_expression($server_ip) {
    $expr = '(ip.src.asnum in {' . implode(' ', ghkale_cf_attack_datacenter_asns()) . '} or http.user_agent eq "")'
        . ' and not cf.client.bot'
        . ' and not (http.user_agent contains "Google-Agent" and ip.src in {' . implode(' ', ghkale_cf_attack_google_agent_ranges()) . '})'
        . ' and not http.request.uri.query contains "wc-api"'
        . ' and not http.request.uri.path contains "/wc-api/"';
    if ($server_ip) {
        $expr .= ' and ip.src ne ' . $server_ip;
    }
    return $expr;
}

function ghkale_cf_attack_cache_expression() {
    $paths = array('/wp-admin', 'wp-login.php', '/wp-json/', 'xmlrpc.php', 'wp-cron.php', '/feed');
    $cookies = array('wordpress_logged_in', 'wp-postpass', 'comment_author', 'woocommerce_items_in_cart', 'wp_woocommerce_session');
    $parts = array();
    foreach ($paths as $p) {
        $parts[] = 'not http.request.uri.path contains "' . $p . '"';
    }
    foreach ($cookies as $c) {
        $parts[] = 'not http.cookie contains "' . $c . '"';
    }
    $parts[] = 'not http.request.uri.query contains "wc-api"';
    return implode(' and ', $parts);
}

function ghkale_cf_attack_strip_rules($rules, $desc) {
    return array_values(array_filter((array) $rules, function ($r) use ($desc) {
        return !ghkale_cf_desc_is($r['description'] ?? '', $desc);
    }));
}

/** Bir fazın kurallarını okur. Fazda hiç kural yoksa ("could not find entrypoint") boş liste döner, diğer hatalar hata. */
function ghkale_cf_attack_get_phase_rules($token, $zone_id, $phase) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/{$phase}/entrypoint", $token);
    if (!$r['ok']) {
        if (stripos($r['error'] ?? '', 'could not find entrypoint') !== false) {
            return array('ok' => true, 'rules' => array());
        }
        return array('ok' => false, 'error' => $r['error'] ?? '');
    }
    return array('ok' => true, 'rules' => (array) ($r['result']['rules'] ?? array()));
}

/** Fazdaki kendi kuralımızı çıkarır, $new_rule verilmişse sona ekler ve yazar. Değişiklik yoksa yazmaz. */
function ghkale_cf_attack_put_phase($token, $zone_id, $phase, $desc, $new_rule = null) {
    $current = ghkale_cf_attack_get_phase_rules($token, $zone_id, $phase);
    if (!$current['ok']) {
        return $current;
    }
    $rules = ghkale_cf_attack_strip_rules($current['rules'], $desc);
    if ($new_rule === null && count($rules) === count($current['rules'])) {
        return array('ok' => true, 'no_change' => true);
    }
    if ($new_rule !== null) {
        $rules[] = $new_rule;
    }
    return ghkale_cf_api_request('PUT', "/zones/{$zone_id}/rulesets/phases/{$phase}/entrypoint", $token, array('rules' => $rules));
}

/**
 * Modu açar. İki parça bağımsız uygulanır; biri başarısız olursa diğeri
 * yine kurulur ve sonuçta hangisinin tuttuğu ayrı ayrı döner. Hiçbiri
 * tutmazsa mod açık sayılmaz.
 */
/** İki kuralın gövdesi. $enabled=false → "hazır" kural: Cloudflare'de durur ama hiçbir isteği etkilemez. */
function ghkale_cf_attack_rule_bodies($server_ip, $enabled) {
    return array(
        'waf' => array(
            'action' => 'managed_challenge',
            'expression' => ghkale_cf_attack_waf_expression($server_ip),
            'description' => GHKALE_CF_ATTACK_WAF_DESC,
            'enabled' => $enabled,
        ),
        'cache' => array(
            'action' => 'set_cache_settings',
            'action_parameters' => array(
                'cache' => true,
                'edge_ttl' => array('mode' => 'respect_origin'),
                'browser_ttl' => array('mode' => 'respect_origin'),
            ),
            'expression' => ghkale_cf_attack_cache_expression(),
            'description' => GHKALE_CF_ATTACK_CACHE_DESC,
            'enabled' => $enabled,
        ),
    );
}

/** İki kuralı verilen durumda yazar. Her parça bağımsız; sonuç parça parça döner. */
function ghkale_cf_attack_write_rules($token, $zone_id, $enabled) {
    $server_ip = ghkale_cf_attack_server_ip();
    $bodies = ghkale_cf_attack_rule_bodies($server_ip, $enabled);
    $waf = ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_firewall_custom', GHKALE_CF_ATTACK_WAF_DESC, $bodies['waf']);
    if (!empty($waf['ok'])) {
        update_option('ghkale_cf_attack_expr_hash', md5($bodies['waf']['expression']), false);
    }
    return array(
        'server_ip' => $server_ip,
        'waf' => $waf,
        'cache' => ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_cache_settings', GHKALE_CF_ATTACK_CACHE_DESC, $bodies['cache']),
    );
}

/**
 * Hazırda (kapalı) bekleyen kuralın ifadesi eskidiyse -- önceki sürümün
 * kurduğu kural ya da Google-Agent IP listesi değişti -- kapalı olarak
 * yeniden yazılır. Kural saldırı anında e-postadaki düğmeyle ya da
 * Cloudflare panelinden yalnız "açılır", ifadesi o an güncellenmez; bu
 * yüzden güncelliği burada tutulur. Mod açıkken dokunulmaz.
 */
function ghkale_cf_attack_refresh_prepared() {
    if (!ghkale_cf_attack_is_prepared() || ghkale_cf_attack_mode_is_on() || !ghkale_cf_connected() || ghkale_cf_token_broken()) {
        return;
    }
    $prep = get_option('ghkale_cf_attack_mode_prepared');
    $server_ip = is_array($prep) ? ($prep['server_ip'] ?? null) : null;
    if (get_option('ghkale_cf_attack_expr_hash') === md5(ghkale_cf_attack_waf_expression($server_ip))) {
        return;
    }
    $live = ghkale_cf_attack_live_status(true);
    if ($live['waf'] !== 'off' || $live['cache'] === 'on') {
        return; // Cloudflare'den açılmış ya da okunamadı: senkron halleder, sonra yeniden denenir
    }
    $w = ghkale_cf_attack_write_rules(ghkale_cf_get_token(), ghkale_cf_zone_id(), false);
    delete_transient('ghkale_cf_attack_live');
    if ($w['waf']['ok']) {
        update_option('ghkale_cf_attack_mode_prepared', array('at' => time(), 'server_ip' => $w['server_ip']), false);
    }
    ghkale_cf_log_fix('attack_mode', 'hazır (kapalı)', 'hazır (kapalı)', $w['waf']['ok'] && $w['cache']['ok'],
        'Hazır kural güncellendi (Google-Agent istisnası / IP listesi)'
        . ($w['waf']['ok'] ? '' : ' — WAF hata: ' . $w['waf']['error'])
        . ($w['cache']['ok'] ? '' : ' — Önbellek hata: ' . $w['cache']['error']));
}

function ghkale_cf_attack_is_prepared() {
    return (bool) get_option('ghkale_cf_attack_mode_prepared', false);
}

/**
 * Cloudflare'deki gerçek durum: her parça için 'on' / 'off' (hazır, kapalı)
 * / 'missing' / null (okunamadı). Mod Cloudflare panelinden de açılıp
 * kapatılabildiği için asıl kaynak burası; 60 sn önbellek.
 */
function ghkale_cf_attack_live_status($force = false) {
    if (!$force) {
        $cached = get_transient('ghkale_cf_attack_live');
        if (is_array($cached)) {
            return $cached;
        }
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('waf' => null, 'cache' => null);
    }
    $out = array();
    foreach (array('waf' => array('http_request_firewall_custom', GHKALE_CF_ATTACK_WAF_DESC), 'cache' => array('http_request_cache_settings', GHKALE_CF_ATTACK_CACHE_DESC)) as $part => $def) {
        $r = ghkale_cf_attack_get_phase_rules($token, $zone_id, $def[0]);
        if (!$r['ok']) {
            $out[$part] = null;
            continue;
        }
        $out[$part] = 'missing';
        foreach ($r['rules'] as $rule) {
            if (ghkale_cf_desc_is($rule['description'] ?? '', $def[1])) {
                $out[$part] = (!isset($rule['enabled']) || $rule['enabled']) ? 'on' : 'off';
            }
        }
    }
    set_transient('ghkale_cf_attack_live', $out, MINUTE_IN_SECONDS);
    return $out;
}

/**
 * Yerel durumu Cloudflare'deki gerçek duruma eşitler:
 * - Kural Cloudflare panelinden açıldıysa (WordPress'e erişilemezken),
 *   açılış zamanını kaydedip 24 saatlik otomatik kapanmayı kurar.
 * - Cloudflare panelinden kapatıldıysa yerel "açık" kaydını ve zamanlayıcıyı siler.
 * Okunamayan parça (null) hiçbir şeyi değiştirmez.
 */
function ghkale_cf_attack_mode_sync($live = null) {
    $live = $live ?: ghkale_cf_attack_live_status();
    if ($live['waf'] === null || $live['cache'] === null) {
        return;
    }
    $active = $live['waf'] === 'on' || $live['cache'] === 'on';
    if ($active && !ghkale_cf_attack_mode_is_on()) {
        $on_at = time();
        update_option('ghkale_cf_attack_mode', array(
            'on_at' => $on_at,
            'waf' => $live['waf'] === 'on',
            'cache' => $live['cache'] === 'on',
            'server_ip' => null,
            'waf_error' => $live['waf'] === 'on' ? '' : 'Cloudflare panelinde kapalı',
            'cache_error' => $live['cache'] === 'on' ? '' : 'Cloudflare panelinde kapalı',
            'source' => 'cloudflare',
        ), false);
        wp_clear_scheduled_hook('ghkale_cf_attack_mode_expire');
        wp_schedule_single_event($on_at + GHKALE_CF_ATTACK_DURATION, 'ghkale_cf_attack_mode_expire');
    } elseif (!$active && ghkale_cf_attack_mode_is_on()) {
        delete_option('ghkale_cf_attack_mode');
        wp_clear_scheduled_hook('ghkale_cf_attack_mode_expire');
    }
}

/**
 * Kuralları KAPALI olarak önceden kurar. Saldırı anında WordPress paneli
 * açılmasa bile Cloudflare panelinden (Security → WAF → Custom rules ve
 * Caching → Cache Rules) tek anahtarla açılabilir. Kapalı kuralın siteye
 * etkisi yoktur; ücretsiz plandaki 5 özel kural hakkından birini kullanır.
 */
function ghkale_cf_attack_mode_prepare() {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }
    if (ghkale_cf_attack_mode_is_on()) {
        return array('ok' => false, 'error' => 'Saldırı Modu şu an açık; önce kapatın.');
    }
    $w = ghkale_cf_attack_write_rules($token, $zone_id, false);
    delete_transient('ghkale_cf_attack_live');
    $ok = $w['waf']['ok'] && $w['cache']['ok'];
    ghkale_cf_log_fix('attack_mode', 'hazır değil', $ok ? 'hazır (kapalı)' : null, $ok,
        'Hazırlama — WAF: ' . ($w['waf']['ok'] ? 'kuruldu' : 'hata — ' . $w['waf']['error'])
        . ' / Önbellek: ' . ($w['cache']['ok'] ? 'kuruldu' : 'hata — ' . $w['cache']['error']));
    if (!$ok) {
        // Yarım hazırlık bırakma -- kurulan parçayı geri al.
        ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_firewall_custom', GHKALE_CF_ATTACK_WAF_DESC);
        ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_cache_settings', GHKALE_CF_ATTACK_CACHE_DESC);
        return array('ok' => false, 'error' => $w['waf']['ok'] ? $w['cache']['error'] : $w['waf']['error']);
    }
    update_option('ghkale_cf_attack_mode_prepared', array('at' => time(), 'server_ip' => $w['server_ip']), false);
    return array('ok' => true, 'server_ip' => $w['server_ip']);
}

/** Hazır (kapalı) kuralları Cloudflare'den tamamen kaldırır. */
function ghkale_cf_attack_mode_unprepare() {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }
    if (ghkale_cf_attack_mode_is_on()) {
        return array('ok' => false, 'error' => 'Saldırı Modu şu an açık; önce kapatın.');
    }
    $waf = ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_firewall_custom', GHKALE_CF_ATTACK_WAF_DESC);
    $cache = ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_cache_settings', GHKALE_CF_ATTACK_CACHE_DESC);
    delete_transient('ghkale_cf_attack_live');
    if (!$waf['ok'] || !$cache['ok']) {
        return array('ok' => false, 'error' => $waf['ok'] ? $cache['error'] : $waf['error']);
    }
    delete_option('ghkale_cf_attack_mode_prepared');
    ghkale_cf_log_fix('attack_mode', 'hazır (kapalı)', 'hazır değil', true, 'Hazırlık kaldırıldı');
    return array('ok' => true);
}

/**
 * Modu açar. İki parça bağımsız uygulanır; biri başarısız olursa diğeri
 * yine kurulur ve sonuçta hangisinin tuttuğu ayrı ayrı döner. Hiçbiri
 * tutmazsa mod açık sayılmaz.
 */
function ghkale_cf_attack_mode_enable() {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }

    $w = ghkale_cf_attack_write_rules($token, $zone_id, true);
    $waf = $w['waf'];
    $cache = $w['cache'];
    $server_ip = $w['server_ip'];
    delete_transient('ghkale_cf_attack_live');

    ghkale_cf_log_fix('attack_mode', 'kapalı', 'açık', $waf['ok'] || $cache['ok'],
        'WAF: ' . ($waf['ok'] ? 'kuruldu' : 'hata — ' . $waf['error'])
        . ' / Önbellek: ' . ($cache['ok'] ? 'kuruldu' : 'hata — ' . $cache['error'])
        . ($server_ip ? '' : ' / sunucu IP bulunamadı, istisna eklenmedi'));

    if (!$waf['ok'] && !$cache['ok']) {
        return array('ok' => false, 'error' => 'Kurallar kurulamadı: ' . $waf['error']);
    }

    $on_at = time();
    update_option('ghkale_cf_attack_mode', array(
        'on_at' => $on_at,
        'waf' => $waf['ok'],
        'cache' => $cache['ok'],
        'server_ip' => $server_ip,
        'waf_error' => $waf['ok'] ? '' : $waf['error'],
        'cache_error' => $cache['ok'] ? '' : $cache['error'],
        'source' => 'wordpress',
    ), false);
    wp_clear_scheduled_hook('ghkale_cf_attack_mode_expire');
    wp_schedule_single_event($on_at + GHKALE_CF_ATTACK_DURATION, 'ghkale_cf_attack_mode_expire');

    return array('ok' => true, 'waf' => $waf['ok'], 'cache' => $cache['ok'], 'server_ip' => $server_ip);
}

/**
 * Modu kapatır. Hazırlık yapılmışsa kurallar silinmez, kapalı (hazır)
 * duruma döner -- bir sonraki saldırıda Cloudflare panelinden yine tek
 * anahtarla açılabilsin. Hazırlık yoksa iki fazdan da kendi kuralımızı
 * arar ve kaldırır.
 */
function ghkale_cf_attack_mode_disable($reason = 'elle') {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }
    if (ghkale_cf_attack_is_prepared()) {
        $w = ghkale_cf_attack_write_rules($token, $zone_id, false);
        $waf = $w['waf'];
        $cache = $w['cache'];
    } else {
        $waf = ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_firewall_custom', GHKALE_CF_ATTACK_WAF_DESC);
        $cache = ghkale_cf_attack_put_phase($token, $zone_id, 'http_request_cache_settings', GHKALE_CF_ATTACK_CACHE_DESC);
    }
    delete_transient('ghkale_cf_attack_live');
    $ok = $waf['ok'] && $cache['ok'];

    ghkale_cf_log_fix('attack_mode', 'açık', $ok ? (ghkale_cf_attack_is_prepared() ? 'hazır (kapalı)' : 'kapalı') : null, $ok,
        'Kapatma (' . $reason . ')' . ($ok ? '' : ': ' . ($waf['ok'] ? $cache['error'] : $waf['error'])));

    if (!$ok) {
        // Durum kaydı korunur -- kurallar Cloudflare'de açık duruyor olabilir, panel "açık" göstermeye devam etmeli.
        return array('ok' => false, 'error' => $waf['ok'] ? $cache['error'] : $waf['error']);
    }
    delete_option('ghkale_cf_attack_mode');
    wp_clear_scheduled_hook('ghkale_cf_attack_mode_expire');
    return array('ok' => true);
}

add_action('ghkale_cf_attack_mode_expire', function () {
    if (!ghkale_cf_attack_mode_is_on()) {
        return;
    }
    $r = ghkale_cf_attack_mode_disable('24 saat doldu');
    if (!$r['ok']) {
        // Cloudflare'e ulaşılamadıysa bir saat sonra tekrar dene.
        wp_schedule_single_event(time() + HOUR_IN_SECONDS, 'ghkale_cf_attack_mode_expire');
    }
});

// Cloudflare panelinden yapılan aç/kapat günde bir kez de olsa fark edilsin -- sayfa açılmasa bile 24 saat kuralı işlesin.
add_action('ghkale_cf_daily_audit_cron', function () {
    if (ghkale_cf_connected() && !ghkale_cf_token_broken() && (ghkale_cf_attack_is_prepared() || ghkale_cf_attack_mode_is_on())) {
        ghkale_cf_attack_mode_sync(ghkale_cf_attack_live_status(true));
        ghkale_cf_attack_refresh_prepared();
    }
}, 20);
