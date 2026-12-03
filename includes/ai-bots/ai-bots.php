<?php
/**
 * Yapay zekâ botları (0.9.74, 2026-11-04) — GPTBot, ClaudeBot, PerplexityBot vb. sitenize geliyor mu, hangi sayfaları okuyor.
 *
 * İki kaynak:
 *  - Sunucu kaydı (tercih edilen): yönetici erişim kaydının yolunu ekrandan girerse (ya da GHKALE_AIB_LOG_PATH sabiti) WP-Cron ile
 *    15 dakikada bir kaldığı yerden okunur. Önbellekten verilen sayfalar dahil her ziyaret sayılır.
 *  - PHP (yedek): kayıt okunamıyorsa yalnız PHP'ye ulaşan istekler sayılır; sayfa önbelleği varsa sayı EKSİKTİR, ekranda yazar.
 * Doğrulama (0.9.123'ten beri isteğe bağlı, varsayılan KAPALI): yönetici açarsa şirketlerin yayımladığı IP listeleri (OpenAI, Perplexity,
 * Google, Bing, Apple) günde bir indirilir ve IP o listede değilse istek "taklit" sayılır. Kapalıyken hiçbir dış istek yapılmaz.
 * Listesi olmayan botlar (Anthropic, Meta, ByteDance, Common Crawl, Amazon) "adına göre" sayılır; bunlarda hata (4xx/5xx) alan istek
 * şüpheli sayılır (taklit kovası). 04.11 sitehizi.com kaydı: GPTBot 199 isteğin 194'ü, ChatGPT-User/Perplexity-User'ın tamamı taklitti.
 * 0.9.107: Google-Agent (Google altyapısında kullanıcı adına gezen ajan) eklendi; user-triggered-agents.json ile doğrulanır.
 * Kalibrasyon: botun sayfayı okuması, o sayfanın yapay zekâ cevaplarında kaynak gösterileceği anlamına gelmez.
 */
if (!defined('ABSPATH')) {
    exit;
}

const GHKALE_AIB_DB_VER = 2; // 2: adres tablosunun anahtarı path_hash (utf8mb4'te 767 bayt sınırı)
const GHKALE_AIB_KEEP_DAYS = 120;
const GHKALE_AIB_MAX_READ = 20971520; // tek çalışmada en çok 20 MB kayıt okunur
const GHKALE_AIB_FIRST_READ = 52428800; // ilk okumada dosyanın son 50 MB'ı

/** Bot kataloğu. purpose: train (model eğitimi) | search (yapay zekâ araması) | user (kullanıcı isteğiyle anlık) | index (arama motoru) */
function ghkale_aib_catalog() {
    return array(
        'gptbot'          => array('GPTBot', 'OpenAI', 'train', '/GPTBot/i', array('https://openai.com/gptbot.json')),
        'oai-searchbot'   => array('OAI-SearchBot', 'OpenAI', 'search', '/OAI-SearchBot/i', array('https://openai.com/searchbot.json')),
        'chatgpt-user'    => array('ChatGPT-User', 'OpenAI', 'user', '/ChatGPT-User/i', array('https://openai.com/chatgpt-user.json')),
        'claudebot'       => array('ClaudeBot', 'Anthropic', 'train', '/ClaudeBot/i', array()),
        'claude-search'   => array('Claude-SearchBot', 'Anthropic', 'search', '/Claude-SearchBot/i', array()),
        'claude-user'     => array('Claude-User', 'Anthropic', 'user', '/Claude-User/i', array()),
        'perplexitybot'   => array('PerplexityBot', 'Perplexity', 'search', '/PerplexityBot/i', array('https://www.perplexity.ai/perplexitybot.json')),
        'perplexity-user' => array('Perplexity-User', 'Perplexity', 'user', '/Perplexity-User/i', array('https://www.perplexity.ai/perplexity-user.json')),
        'google-agent'    => array('Google-Agent', 'Google', 'user', '/Google-Agent/i', array('https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json')),
        'googlebot'       => array('Googlebot', 'Google', 'index', '/Googlebot/i', array('https://developers.google.com/static/crawling/ipranges/common-crawlers.json')),
        'bingbot'         => array('Bingbot', 'Microsoft', 'index', '/bingbot/i', array('https://www.bing.com/toolbox/bingbot.json')),
        'applebot'        => array('Applebot', 'Apple', 'index', '/Applebot/i', array('https://search.developer.apple.com/applebot.json')),
        'meta'            => array('Meta-ExternalAgent', 'Meta', 'train', '/meta-externalagent/i', array()),
        'bytespider'      => array('Bytespider', 'ByteDance', 'train', '/Bytespider/i', array()),
        'ccbot'           => array('CCBot', 'Common Crawl', 'train', '/CCBot/i', array()),
        'amazonbot'       => array('Amazonbot', 'Amazon', 'train', '/Amazonbot/i', array()),
    );
}

function ghkale_aib_purpose_label($p) {
    return array('train' => 'Model eğitimi', 'search' => 'Yapay zekâ araması', 'user' => 'Kullanıcı isteği', 'index' => 'Arama motoru')[$p] ?? $p;
}

/** User-Agent → bot anahtarı ya da null. Ucuz ön süzgeç: önce sabit parçalar aranır. */
function ghkale_aib_match($ua) {
    static $pre = array('bot', 'google-agent', 'gpt', 'claude', 'perplexity', 'meta-externalagent', 'bytespider');
    $l = strtolower((string) $ua);
    $hit = false;
    foreach ($pre as $p) {
        if (strpos($l, $p) !== false) { $hit = true; break; }
    }
    if (!$hit) return null;
    foreach (ghkale_aib_catalog() as $k => $b) {
        if (preg_match($b[3], $ua)) return $k;
    }
    return null;
}

/* ───────── Tablolar ───────── */
function ghkale_aib_tables() {
    global $wpdb;
    return array($wpdb->prefix . 'sitehizi_ai_bots', $wpdb->prefix . 'sitehizi_ai_bot_paths');
}

function ghkale_aib_install() {
    global $wpdb;
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    list($t, $tp) = ghkale_aib_tables();
    $c = $wpdb->get_charset_collate();
    dbDelta("CREATE TABLE {$t} (
        day DATE NOT NULL,
        bot VARCHAR(32) NOT NULL,
        verified INT UNSIGNED NOT NULL DEFAULT 0,
        unverified INT UNSIGNED NOT NULL DEFAULT 0,
        spoofed INT UNSIGNED NOT NULL DEFAULT 0,
        s2 INT UNSIGNED NOT NULL DEFAULT 0,
        s3 INT UNSIGNED NOT NULL DEFAULT 0,
        s4 INT UNSIGNED NOT NULL DEFAULT 0,
        s5 INT UNSIGNED NOT NULL DEFAULT 0,
        PRIMARY KEY  (day, bot)
    ) {$c};");
    dbDelta("CREATE TABLE {$tp} (
        day DATE NOT NULL,
        bot VARCHAR(32) NOT NULL,
        path_hash CHAR(32) NOT NULL DEFAULT '',
        path VARCHAR(191) NOT NULL,
        hits INT UNSIGNED NOT NULL DEFAULT 0,
        PRIMARY KEY  (day, bot, path_hash)
    ) {$c};");
    // Sürüm yalnız iki tablo da gerçekten varsa kaydedilir; yoksa bir sonraki yönetim sayfasında yeniden denenir.
    foreach (array($t, $tp) as $table) {
        if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) !== $table) {
            return false;
        }
    }
    if (!$wpdb->get_var($wpdb->prepare('SHOW COLUMNS FROM %i LIKE %s', $tp, 'path_hash'))) {
        return false;
    }
    update_option('ghkale_aib_db', GHKALE_AIB_DB_VER, false);
    return true;
}

add_action('admin_init', function () {
    if ((int) get_option('ghkale_aib_db') !== GHKALE_AIB_DB_VER) ghkale_aib_install();
});

/* ───────── IP doğrulama ───────── */
/**
 * IP listelerini indirip doğrulama açık mı. Yönetici "Yapay zekâ botları" ekranından açar;
 * kapalıyken şirketlerin sunucularına hiçbir istek gitmez.
 */
function ghkale_aib_verify_enabled() {
    $v = get_option('ghkale_aib_verify_ips', null);
    return (bool) $v;
}

/** Şirket listesi (önbellek 1 gün; alınamazsa son başarılı liste). Dönüş: CIDR listesi ya da null (liste yok/alınamadı/doğrulama kapalı). */
function ghkale_aib_ranges($bot) {
    $cat = ghkale_aib_catalog();
    if (empty($cat[$bot][4]) || !ghkale_aib_verify_enabled()) return null;
    $key = 'ghkale_aib_r_' . $bot;
    $cached = get_transient($key);
    if (is_array($cached)) return $cached;
    $out = array();
    foreach ($cat[$bot][4] as $url) {
        $r = wp_remote_get($url, array('timeout' => 8, 'user-agent' => 'WordPress'));
        if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) continue;
        $j = json_decode(wp_remote_retrieve_body($r), true);
        foreach ($j['prefixes'] ?? array() as $p) {
            $c = $p['ipv4Prefix'] ?? ($p['ipv6Prefix'] ?? null);
            if ($c) $out[] = (string) $c;
        }
    }
    if (!$out) {
        $old = get_option('ghkale_aib_r_last_' . $bot);
        set_transient($key, is_array($old) ? $old : array(), HOUR_IN_SECONDS); // ağ hatası: bir saat sonra tekrar dene
        return is_array($old) && $old ? $old : null;
    }
    set_transient($key, $out, DAY_IN_SECONDS);
    update_option('ghkale_aib_r_last_' . $bot, $out, false);
    return $out;
}

/** 'verified' | 'unverified' (liste yok / IP Cloudflare'in) | 'spoofed' (listede değil) */
function ghkale_aib_verify($bot, $ip) {
    if ($ip === '' || (function_exists('ghkale_shield_is_cloudflare_ip') && ghkale_shield_is_cloudflare_ip($ip))) return 'unverified';
    $ranges = ghkale_aib_ranges($bot);
    if ($ranges === null || !$ranges) return 'unverified';
    foreach ($ranges as $cidr) {
        if (ghkale_shield_ip_in_cidr($ip, $cidr)) return 'verified';
    }
    return 'spoofed';
}

/* ───────── Kayıt ───────── */
/** Birikmiş sayaçları tek seferde yazar. $agg[day][bot] = [verified, unverified, spoofed, s2..s5, paths=>[path=>n]] */
function ghkale_aib_flush(array $agg) {
    global $wpdb;
    list($t, $tp) = ghkale_aib_tables();
    foreach ($agg as $day => $bots) {
        foreach ($bots as $bot => $a) {
            $wpdb->query($wpdb->prepare(
                "INSERT INTO %i (day, bot, verified, unverified, spoofed, s2, s3, s4, s5) VALUES (%s,%s,%d,%d,%d,%d,%d,%d,%d)
                 ON DUPLICATE KEY UPDATE verified=verified+VALUES(verified), unverified=unverified+VALUES(unverified), spoofed=spoofed+VALUES(spoofed),
                 s2=s2+VALUES(s2), s3=s3+VALUES(s3), s4=s4+VALUES(s4), s5=s5+VALUES(s5)",
                $t, $day, $bot, $a['verified'], $a['unverified'], $a['spoofed'], $a['s2'], $a['s3'], $a['s4'], $a['s5']
            ));
            arsort($a['paths']);
            foreach (array_slice($a['paths'], 0, 60, true) as $path => $n) { // gün × bot başına en çok 60 adres
                $wpdb->query($wpdb->prepare(
                    "INSERT INTO %i (day, bot, path_hash, path, hits) VALUES (%s,%s,%s,%s,%d) ON DUPLICATE KEY UPDATE hits=hits+VALUES(hits)",
                    $tp, $day, $bot, md5($path), $path, $n
                ));
            }
        }
    }
}

/** Zafiyet tarayıcılarının yokladığı tipik adresler (gizli dosyalar, yapılandırma, yönetim/API uçları). Gerçek botların okuduğu
 *  içerik adresleri, site haritası ve robots.txt buna girmez. Bir site bu adreslere 200/301 dönse bile istek şüphelidir. */
function ghkale_aib_is_probe($path) {
    $p = strtolower((string) strtok((string) $path, '?#'));
    return (bool) preg_match('#(^|/)\.(?!well-known/)|\.(env|ini|bak|old|sql|log|ya?ml|conf|config|pem|key|swp|zip|tar|gz|rar)$|(^|/)[a-z0-9_-]*(service|credential|secret|config|settings|account|admin|auth|token|key)[a-z0-9_-]*\.json$|^/(api|userfiles|vendor|cgi-bin|phpmyadmin|pma|server-status|actuator|backup|backups|debug|console|_profiler|telescope|horde|owa|ecp|autodiscover)(/|$)|debug-trigger|wp-config|/xmlrpc\.php$|/(phpinfo|info|test|shell|wso|alfa)\.php$#', $p);
}

/** İstek adresini saklanabilir hale getirir: sorgu dizgisi atılır, URL'de geçerli olmayan karakterler silinir, 191 karaktere kısalır. */
function ghkale_aib_clean_path($path) {
    $p = strtok((string) $path, '?#');
    if ($p === false) {
        return '';
    }
    $p = preg_replace('~[^A-Za-z0-9\-._\~/%!$&\'()*+,;=:@]~', '', $p);
    return substr((string) $p, 0, 191);
}

function ghkale_aib_add(array &$agg, $day, $bot, $ip, $path, $status) {
    $path = ghkale_aib_clean_path($path);
    if (!isset($agg[$day][$bot])) $agg[$day][$bot] = array('verified' => 0, 'unverified' => 0, 'spoofed' => 0, 's2' => 0, 's3' => 0, 's4' => 0, 's5' => 0, 'paths' => array());
    $v = ghkale_aib_verify($bot, $ip);
    // IP listesi olmayan botlarda hata alan istek şüphelidir: gerçek tarayıcılar var olan adresleri okur, bot adını taklit eden
    // zafiyet tarayıcıları /.env, /userfiles gibi olmayan adresleri yoklar (sitehizi.com kaydında 04.11 görüldü). Taklitle aynı kovaya.
    if ($v === 'unverified' && ((int) $status >= 400 || ghkale_aib_is_probe($path))) $v = 'spoofed';
    $agg[$day][$bot][$v]++;
    $sc = (int) floor(((int) $status) / 100);
    if ($v !== 'spoofed' && $sc >= 2 && $sc <= 5) $agg[$day][$bot]['s' . $sc]++; // durum kodları yalnız gerçek isteklerden
    if ($v !== 'spoofed' && (int) $status < 400) { // taklit/şüpheli ve hata alan isteklerin adresleri listelenmez
        $p = $path;
        if ($p !== '' && !preg_match('#\.(css|js|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|map)$#i', $p)) {
            $agg[$day][$bot]['paths'][$p] = ($agg[$day][$bot]['paths'][$p] ?? 0) + 1;
        }
    }
}

/* ───────── Kaynak 1: sunucu kaydı ───────── */
/** Yöneticinin ekrandan girdiği erişim kaydı yolu ('' = girilmemiş). */
function ghkale_aib_configured_log() {
    if (defined('GHKALE_AIB_LOG_PATH')) {
        return (string) GHKALE_AIB_LOG_PATH;
    }
    return (string) get_option('ghkale_aib_log_file', '');
}

function ghkale_aib_log_candidates() {
    $c = array();
    if (ghkale_aib_configured_log() !== '') $c[] = ghkale_aib_configured_log();
    return apply_filters('ghkale_aib_log_candidates', array_unique($c));
}

/** Okunabilir ilk kayıt dosyası ya da null. Sonuç bir saat önbellekte (her istekte dosya sistemi yoklanmasın). */
function ghkale_aib_log_path($fresh = false) {
    $c = get_transient('ghkale_aib_logpath');
    if (!$fresh && $c !== false) return $c === '' ? null : $c;
    $found = '';
    foreach (ghkale_aib_log_candidates() as $f) {
        if (@is_file($f) && @is_readable($f)) { $found = $f; break; }
    }
    set_transient('ghkale_aib_logpath', $found, HOUR_IN_SECONDS);
    return $found === '' ? null : $found;
}

/** Combined biçimli satır → [ip, day(Y-m-d), path, status, ua] ya da null */
function ghkale_aib_parse_line($line) {
    if (!preg_match('#^(\S+) \S+ \S+ \[([^\]]+)\] "(?:[A-Z]+) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"#', $line, $m)) return null;
    $ts = DateTime::createFromFormat('d/M/Y:H:i:s O', $m[2]);
    if (!$ts) return null;
    $ts->setTimezone(wp_timezone());
    return array($m[1], $ts->format('Y-m-d'), $m[3], (int) $m[4], $m[5]);
}

/** Kaydı kaldığı yerden okur. Dönüş: ['read'=>bayt, 'bots'=>satır] ya da null (kayıt yok). */
function ghkale_aib_read_log() {
    $f = ghkale_aib_log_path();
    if (!$f) return null;
    clearstatcache(true, $f);
    $size = (int) @filesize($f);
    $ino = (int) @fileinode($f);
    $st = get_option('ghkale_aib_pos', array('ino' => 0, 'pos' => -1));
    $pos = (int) $st['pos'];
    if ((int) $st['ino'] !== $ino || $pos > $size) $pos = -1;          // dosya döndürüldü / yeniden oluştu
    if ($pos < 0) $pos = max(0, $size - GHKALE_AIB_FIRST_READ);          // ilk okuma: son 50 MB
    $h = @fopen($f, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    if (!$h) return null;
    fseek($h, $pos);
    if ($pos > 0 && (int) $st['pos'] < 0) fgets($h);                 // ilk okumada yarım satırı atla
    $agg = array(); $n = 0; $start = ftell($h);
    while (($line = fgets($h)) !== false) {
        if (substr($line, -1) !== "\n") { fseek($h, -strlen($line), SEEK_CUR); break; } // yazılmakta olan satır: sonraki tura
        if (ftell($h) - $start > GHKALE_AIB_MAX_READ) break;
        if (ghkale_aib_match($line) === null) continue;                    // hızlı yol: satırda bot adı yoksa ayrıştırma yok
        $p = ghkale_aib_parse_line($line);
        if (!$p) continue;
        $bot = ghkale_aib_match($p[4]);
        if ($bot === null) continue;
        ghkale_aib_add($agg, $p[1], $bot, $p[0], $p[2], $p[3]);
        $n++;
    }
    $end = ftell($h);
    fclose($h); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    ghkale_aib_flush($agg);
    update_option('ghkale_aib_pos', array('ino' => $ino, 'pos' => $end), false);
    update_option('ghkale_aib_last_read', array('at' => time(), 'bytes' => $end - $start, 'bots' => $n, 'file' => $f), false);
    return array('read' => $end - $start, 'bots' => $n);
}

/* ───────── Kaynak 2: PHP (kayıt okunamıyorsa) ───────── */
add_action('init', function () {
    if (is_admin() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) return;
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $bot = ghkale_aib_match($ua);
    if ($bot === null || ghkale_aib_log_path() !== null) return; // kayıt okunabiliyorsa sayım oradan
    $path = isset($_SERVER['REQUEST_URI']) ? ghkale_aib_clean_path(esc_url_raw(wp_unslash($_SERVER['REQUEST_URI']))) : '/';
    register_shutdown_function(function () use ($bot, $path) {
        $agg = array();
        ghkale_aib_add($agg, wp_date('Y-m-d'), $bot, ghkale_shield_client_ip(), $path, (int) http_response_code());
        ghkale_aib_flush($agg);
    });
}, 1);

/* ───────── Zamanlama ───────── */
add_filter('cron_schedules', function ($s) {
    if (!isset($s['ghkale_15min'])) $s['ghkale_15min'] = array('interval' => 900, 'display' => 'Her 15 dakika (Kale)');
    return $s;
});
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_aib_tick')) wp_schedule_event(time() + 60, 'ghkale_15min', 'ghkale_aib_tick');
});
add_action('ghkale_aib_tick', function () {
    if ((int) get_option('ghkale_aib_db') !== GHKALE_AIB_DB_VER) ghkale_aib_install();
    ghkale_aib_read_log();
    if ((int) get_option('ghkale_aib_purged') !== (int) wp_date('Ymd')) {
        global $wpdb;
        list($t, $tp) = ghkale_aib_tables();
        $cut = wp_date('Y-m-d', time() - GHKALE_AIB_KEEP_DAYS * DAY_IN_SECONDS);
        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE day < %s', $t, $cut));
        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE day < %s', $tp, wp_date('Y-m-d', time() - 35 * DAY_IN_SECONDS)));
        update_option('ghkale_aib_purged', (int) wp_date('Ymd'), false);
    }
});

/* ───────── robots.txt ───────── */
/** Bot için "/" engelli mi: true (engelli) | false (izinli) | null (okunamadı). Basit, Google kurallarına yakın ayrıştırma. */
function ghkale_aib_robots_blocks($robots, $token) {
    if ($robots === null) return null;
    $groups = array(); $cur = null; $lastWasUa = false;
    foreach (preg_split('/\r?\n/', $robots) as $l) {
        $l = trim(preg_replace('/#.*/', '', $l));
        if ($l === '' || strpos($l, ':') === false) continue;
        list($k, $v) = array_map('trim', explode(':', $l, 2));
        $k = strtolower($k);
        if ($k === 'user-agent') {
            if (!$lastWasUa) { $groups[] = array('ua' => array(), 'rules' => array()); $cur = count($groups) - 1; }
            $groups[$cur]['ua'][] = strtolower($v); $lastWasUa = true;
        } elseif ($cur !== null && ($k === 'disallow' || $k === 'allow')) {
            $groups[$cur]['rules'][] = array($k, $v); $lastWasUa = false;
        } else {
            $lastWasUa = false;
        }
    }
    $tok = strtolower($token); $pick = null; $star = null;
    foreach ($groups as $g) {
        if (in_array($tok, $g['ua'], true)) { $pick = $g; break; }
        if ($star === null && in_array('*', $g['ua'], true)) $star = $g;
    }
    $g = $pick ?: $star;
    if (!$g) return false;
    $best = null; $bestLen = -1;
    foreach ($g['rules'] as $r) {
        if ($r[1] === '') continue;
        $rp = rtrim($r[1], '*$');
        if ($rp === '' || $rp === '/') { // yalnız kökü (tüm siteyi) kapsayan kurallar
            $len = strlen($r[1]);
            if ($len > $bestLen || ($len === $bestLen && $r[0] === 'allow')) { $best = $r[0]; $bestLen = $len; }
        }
    }
    return $best === 'disallow';
}

function ghkale_aib_robots_txt() {
    $c = get_transient('ghkale_aib_robots');
    if ($c !== false) return $c === '' ? null : $c;
    $r = wp_remote_get(home_url('/robots.txt'), array('timeout' => 8, 'redirection' => 3));
    $body = (!is_wp_error($r) && wp_remote_retrieve_response_code($r) === 200) ? (string) wp_remote_retrieve_body($r) : '';
    set_transient('ghkale_aib_robots', $body, 6 * HOUR_IN_SECONDS);
    return $body === '' ? null : $body;
}

/* ───────── Okuma (ekran ve panel) ───────── */
/** Son $days günün bot özeti: [bot => [verified, unverified, spoofed, s2..s5, last]] */
function ghkale_aib_summary($days = 30) {
    global $wpdb;
    list($t) = ghkale_aib_tables();
    $from = wp_date('Y-m-d', time() - ($days - 1) * DAY_IN_SECONDS);
    $rows = $wpdb->get_results($wpdb->prepare(
        "SELECT bot, SUM(verified) v, SUM(unverified) u, SUM(spoofed) s, SUM(s2) s2, SUM(s3) s3, SUM(s4) s4, SUM(s5) s5,
                MAX(CASE WHEN verified + unverified > 0 THEN day END) last
         FROM %i WHERE day >= %s GROUP BY bot", $t, $from), ARRAY_A);
    $out = array();
    foreach ((array) $rows as $r) $out[$r['bot']] = $r;
    return $out;
}

/** En çok okunan adresler (eğitim + yapay zekâ araması + kullanıcı isteği botları). */
function ghkale_aib_top_paths($days = 30, $limit = 15, $purposes = array('train', 'search', 'user')) {
    global $wpdb;
    list(, $tp) = ghkale_aib_tables();
    $bots = array_keys(array_filter(ghkale_aib_catalog(), fn($b) => in_array($b[2], $purposes, true)));
    if (!$bots) return array();
    $from = wp_date('Y-m-d', time() - ($days - 1) * DAY_IN_SECONDS);
    $in = implode(',', array_fill(0, count($bots), '%s'));
    return (array) $wpdb->get_results($wpdb->prepare(
        // $in yalnız "%s,%s,…" yer tutucuları; değerler dizide.
        "SELECT path, SUM(hits) hits, GROUP_CONCAT(DISTINCT bot) bots FROM %i WHERE day >= %s AND bot IN ({$in}) GROUP BY path ORDER BY hits DESC LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $in is a generated list of %s placeholders, values passed in the array
        array_merge(array($tp, $from), $bots, array($limit))), ARRAY_A);
}
