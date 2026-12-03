<?php
/**
 * Ziyaretçinin gerçek IP adresi -- kaba kuvvet kilidi, IP yasak listesi,
 * gizli giriş beyaz listesi ve Turnstile doğrulaması bu TEK fonksiyonu
 * kullanır.
 *
 * Sorun: site Cloudflare arkasındaysa ve sunucu gerçek IP'yi geri
 * yüklemiyorsa (Apache'de mod_remoteip yok, nginx'te real_ip yok, çoğu
 * paylaşımlı hosting) REMOTE_ADDR ziyaretçinin değil Cloudflare kenar
 * sunucusunun adresidir. O zaman kaba kuvvet kilidi bir Cloudflare IP'sini
 * kilitler ve o kenar sunucudan gelen TÜM gerçek ziyaretçiler engellenir;
 * IP senkronu bu yasağı Cloudflare'e de taşır.
 *
 * Çözüm: CF-Connecting-IP başlığına SADECE istek gerçekten bir Cloudflare
 * aralığından geldiğinde güvenilir. Başlık herkes tarafından yazılabilir --
 * doğrudan sunucu IP'sine gelen bir saldırgan kendine başka bir IP
 * "seçemesin" diye REMOTE_ADDR kontrolü şarttır. Sunucu gerçek IP'yi zaten
 * geri yüklüyorsa (xCloud/LiteSpeed gibi) REMOTE_ADDR Cloudflare aralığında
 * olmaz ve olduğu gibi kullanılır.
 *
 * Bu fonksiyon HER istekte çalışır (yasak listesi kontrolü), bu yüzden ağ
 * isteği yapmaz: Cloudflare Guard'ın günlük önbelleğe aldığı canlı IPv4
 * listesi varsa onu, yoksa sabit yedek listeyi kullanır.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_shield_cloudflare_ipv6_ranges() {
    return array(
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    );
}

function ghkale_shield_cloudflare_ipv4_ranges_offline() {
    $cached = get_transient('ghkale_cf_ip_ranges_v4');
    if (is_array($cached) && !empty($cached)) {
        return $cached;
    }
    // cloudflare-origin.php'deki yedek listeyle aynı -- o dosya bu dosyadan
    // sonra yüklendiği için fonksiyon çalışma anında mevcuttur.
    return function_exists('ghkale_cf_cloudflare_ipv4_fallback') ? ghkale_cf_cloudflare_ipv4_fallback() : array();
}

/** IPv4 ve IPv6 için ortak CIDR eşleştirme (inet_pton ile bayt bayt). */
function ghkale_shield_ip_in_cidr($ip, $cidr) {
    if (strpos($cidr, '/') === false) {
        return $ip === $cidr;
    }
    list($subnet, $bits) = explode('/', $cidr, 2);
    $ip_bin = @inet_pton($ip);
    $subnet_bin = @inet_pton($subnet);
    if ($ip_bin === false || $subnet_bin === false || strlen($ip_bin) !== strlen($subnet_bin)) {
        return false;
    }
    $bits = (int) $bits;
    $full_bytes = intdiv($bits, 8);
    if (substr($ip_bin, 0, $full_bytes) !== substr($subnet_bin, 0, $full_bytes)) {
        return false;
    }
    $rest = $bits % 8;
    if ($rest === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $rest)) & 0xFF;
    return (ord($ip_bin[$full_bytes]) & $mask) === (ord($subnet_bin[$full_bytes]) & $mask);
}

function ghkale_shield_is_cloudflare_ip($ip) {
    $ranges = strpos($ip, ':') !== false ? ghkale_shield_cloudflare_ipv6_ranges() : ghkale_shield_cloudflare_ipv4_ranges_offline();
    foreach ($ranges as $cidr) {
        if (ghkale_shield_ip_in_cidr($ip, $cidr)) {
            return true;
        }
    }
    return false;
}

function ghkale_shield_client_ip() {
    $remote = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
    $ip = $remote !== '' ? $remote : '0.0.0.0';

    if ($remote !== '' && !empty($_SERVER['HTTP_CF_CONNECTING_IP']) && ghkale_shield_is_cloudflare_ip($remote)) {
        $cf_ip = trim(wp_unslash($_SERVER['HTTP_CF_CONNECTING_IP'])); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated below with filter_var(FILTER_VALIDATE_IP); sanitizing first could turn a malformed header into a valid IP
        if (filter_var($cf_ip, FILTER_VALIDATE_IP)) {
            $ip = $cf_ip;
        }
    }

    // Başka bir vekil sunucu (ör. kendi yük dengeleyicisi) arkasındaki
    // kurulumlar için kaçış kapısı.
    return (string) apply_filters('ghkale_shield_client_ip', $ip, $remote);
}

/**
 * ?gh-rescue yalnız kurtarma kapısı gerçekten kuruluysa engeli atlatır
 * (0.9.108). Öncesinde parametreyi ekleyen her engelli IP geçebiliyordu;
 * kapı dosyası yoksa ya da kod oluşturulmamışsa istek normal sayfaya
 * düşüyordu.
 */
function ghkale_rescue_bypass_requested() {
    return isset($_GET['gh-rescue']) // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- presence check only; the rescue gate verifies its own code
        && is_file(ghkale_mu_dir() . '/gh-shield-rescue.php')
        && (bool) get_option('ghkale_rescue_code_hash');
}

