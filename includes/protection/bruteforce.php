<?php
/**
 * Faz 3, önlem 1/7: Kaba kuvvet kilidi. 5 yanlış deneme/5 dk → IP kilidi.
 *
 * Kilit süresince o IP'den gelen HER giriş denemesi reddedilir, doğru parola
 * dahil -- aksi halde kilit parola tahminini durdurmaz (saldırgan denemeye
 * devam eder, doğruyu bulduğu an girer). `authenticate` filtresine
 * WordPress'in kendi kontrolünden (öncelik 20) SONRA (öncelik 30) bağlanıyoruz
 * ki sonucu kesin olarak ezelim. Meşru yönetici için bedel en fazla 5 dakika
 * beklemek; kilit süresi her yanlış denemede yenilenir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_BRUTEFORCE_MAX_ATTEMPTS', 5);
define('GHKALE_BRUTEFORCE_WINDOW', 5 * MINUTE_IN_SECONDS);
/**
 * Tekrarlayan kilitlenme eşiği: aynı IP, GHKALE_BRUTEFORCE_REPEAT_WINDOW
 * içinde AYRI AYRI (her biri kendi 5dk penceresini dolduran) bu kadar
 * kilitlenme döngüsüne girerse ısrarlı bir saldırgan kabul edilip
 * GHKALE_BRUTEFORCE_AUTO_BAN_TTL süreyle Yasak Listesi'ne (ip-blacklist.php)
 * eklenir; bağlıysa Cloudflare'e de aktarılır, yöneticiye e-posta gider.
 *
 * 0.9.95'e kadar sayaç hiç azalmıyordu ve engel süresizdi: aynı ofis ya da
 * mobil operatör IP'sinden aylar içinde üç kez parola unutan site sahibi
 * tüm siteye (kurtarma kapısı dahil) kalıcı olarak 403 alıyordu. Şimdi
 * sayaç 30 günde sıfırlanır, doğru parolayla giriş de sıfırlar, engel 7
 * gün sürer.
 */
define('GHKALE_BRUTEFORCE_REPEAT_LOCKOUT_THRESHOLD', 3);
define('GHKALE_BRUTEFORCE_REPEAT_WINDOW', 30 * DAY_IN_SECONDS);
define('GHKALE_BRUTEFORCE_AUTO_BAN_TTL', 7 * DAY_IN_SECONDS);

ghkale_hardening_register('bruteforce', 'Kaba Kuvvet Kilidi', '5 yanlış giriş denemesinden sonra o IP 5 dakika kilitlenir; kilit süresince bu adresten doğru parolayla da giriş yapılamaz. Aynı IP 30 gün içinde 3 kez kilitlenirse 7 gün engellenir ve size e-posta gelir.');

function ghkale_bruteforce_ip() {
    return ghkale_shield_client_ip();
}

function ghkale_bruteforce_lock_key($ip) {
    return 'ghkale_bf_' . md5($ip);
}

function ghkale_bruteforce_attempt_count($ip) {
    return (int) get_transient(ghkale_bruteforce_lock_key($ip));
}

function ghkale_bruteforce_is_locked($ip) {
    return ghkale_bruteforce_attempt_count($ip) >= GHKALE_BRUTEFORCE_MAX_ATTEMPTS;
}

add_action('wp_login_failed', function ($username) {
    if (!ghkale_hardening_is_active('bruteforce')) {
        return;
    }
    $ip = ghkale_bruteforce_ip();
    $key = ghkale_bruteforce_lock_key($ip);
    $count = ghkale_bruteforce_attempt_count($ip);
    set_transient($key, $count + 1, GHKALE_BRUTEFORCE_WINDOW);
    // Bu deneme az önce YENİ bir kilitlenme döngüsü açtıysa (daha önce
    // kilitli değildi, şimdi oldu) tekrar-sayacını artır.
    if ($count + 1 === GHKALE_BRUTEFORCE_MAX_ATTEMPTS) {
        ghkale_bruteforce_register_lockout($ip);
    }
});

/**
 * Tekrarlayan-kilitlenme sayacı: IP'nin son 30 günde kaç AYRI 5dk
 * penceresinde kilitlendiği. Kayıt biçimi ['n' => sayı, 't' => son kilit];
 * 0.9.95 öncesi düz sayı kayıtları zamansız olduğu için sıfır sayılır.
 */
function ghkale_bruteforce_repeat_lockout_count($ip) {
    $map = get_option('ghkale_bf_repeat_lockouts', array());
    $r = is_array($map) && isset($map[$ip]) ? $map[$ip] : null;
    if (!is_array($r)) {
        return 0;
    }
    if ((int) ($r['t'] ?? 0) < time() - GHKALE_BRUTEFORCE_REPEAT_WINDOW) {
        return 0;
    }
    return (int) ($r['n'] ?? 0);
}

/** Yeni bir kilitlenme döngüsünü kaydeder; eşiğe ulaşırsa IP'yi 7 gün Yasak Listesi'ne ekler (bkz. ip-blacklist.php). */
function ghkale_bruteforce_register_lockout($ip) {
    $map = get_option('ghkale_bf_repeat_lockouts', array());
    $map = is_array($map) ? $map : array();
    $n = ghkale_bruteforce_repeat_lockout_count($ip) + 1;
    $map[$ip] = array('n' => $n, 't' => time());
    // Eski/süresi geçmiş kayıtları temizle (seçenek büyümesin).
    foreach ($map as $k => $r) {
        if (!is_array($r) || (int) ($r['t'] ?? 0) < time() - GHKALE_BRUTEFORCE_REPEAT_WINDOW) {
            unset($map[$k]);
        }
    }
    if ($n >= GHKALE_BRUTEFORCE_REPEAT_LOCKOUT_THRESHOLD && function_exists('ghkale_ip_ban_add')) {
        // skip_self_check=true: bu çağrı anında "mevcut isteğin IP'si" zaten
        // engellenecek IP'nin kendisi -- kendi-kendini-kilitleme koruması
        // burada uygulanamaz, aksi halde saldırgan asla engellenmez. Engel
        // süreli olduğu ve e-posta gittiği için yanlışlıkla engellenen site
        // sahibi en geç 7 günde, kurtarma kapısı ya da güvenli modla hemen açar.
        unset($map[$ip]); // engel bitince temiz sayfa
        update_option('ghkale_bf_repeat_lockouts', $map, false);
        ghkale_ip_ban_add($ip, true, GHKALE_BRUTEFORCE_AUTO_BAN_TTL);
        ghkale_bruteforce_notify_ban($ip);
        return;
    }
    update_option('ghkale_bf_repeat_lockouts', $map, false);
}

function ghkale_bruteforce_notify_ban($ip) {
    $enforced = ghkale_hardening_is_active('ip_blacklist');
    $cf = function_exists('ghkale_cf_ip_sync_enabled') && ghkale_cf_ip_sync_enabled();
    if (!$enforced && !$cf) {
        return; // listeye girdi ama ne sitede ne Cloudflare'de uygulanıyor
    }
    $until = function_exists('ghkale_ip_ban_expires') ? ghkale_ip_ban_expires($ip) : 0;
    $lines = array(
        sprintf('%s adresinden son 30 gün içinde 3 ayrı kez art arda 5 yanlış parola denendi. Bu adres %s tarihine kadar sitenize giremeyecek.', $ip, $until ? wp_date('d.m.Y H:i', $until) : '7 gün sonrasına'),
    );
    if ($cf) {
        $lines[] = 'Engel Cloudflare\'e de aktarıldı; bu adresten gelen istekler sunucunuza hiç ulaşmaz.';
    }
    $lines = array_merge($lines, array(
        '',
        'Bu adres sizin ya da çalışanlarınızınsa:',
        '1. Başka bir internet bağlantısından (ör. telefonun mobil verisi) panele girin, SiteHızı Kale → Koruma → IP Yasak Listesi\'nden adresi kaldırın: ' . admin_url('admin.php?page=guvenhizi-protection&tab=ip'),
        'Son çare: hiçbiri olmuyorsa hosting dosya yöneticisinden wp-config.php dosyasına define(\'KALE_GUVENLI_MOD\', true); satırını ekleyin (sunucu önbelleği yüzünden etkisi 1–2 dakika sürebilir), panele girince silin.',
        '',
        'Tanımadığınız bir adresse bir şey yapmanız gerekmez; parola deneyen bir bot durduruldu.',
        '',
        'Site: ' . home_url(),
    ));
    ghkale_notify('SiteHızı Kale: Parola deneyen bir IP adresi 7 gün engellendi', $lines, array('kind' => 'bf-auto-ban', 'window' => 6 * HOUR_IN_SECONDS));
}

/** Doğru parolayla giriş: o IP'nin yanlış deneme ve tekrar sayaçları sıfırlanır. */
add_action('wp_login', function () {
    $ip = ghkale_bruteforce_ip();
    delete_transient(ghkale_bruteforce_lock_key($ip));
    ghkale_bruteforce_reset_repeat_lockout_count($ip);
});

add_filter('authenticate', function ($user, $username, $password) {
    if (!ghkale_hardening_is_active('bruteforce')) {
        return $user;
    }
    if (empty($username) && empty($password)) {
        // Bare page load (no credentials submitted yet) -- nothing to lock on.
        return $user;
    }
    // While the IP is locked every attempt is refused, even with the correct
    // password -- otherwise the lock would not stop password guessing.
    if (ghkale_bruteforce_is_locked(ghkale_bruteforce_ip())) {
        return new WP_Error('ghkale_bruteforce_locked', '<strong>Hata</strong>: Çok fazla başarısız giriş denemesi. Lütfen birkaç dakika sonra tekrar deneyin.');
    }
    return $user;
}, 30, 3);

/** Geri alma: bir IP'nin kilidini elle kaldırır (transient silme) VE tekrarlayan-kilitlenme sayacını sıfırlar -- aksi halde bir sonraki tek kilitlenmede haksız yere kalıcı banlanabilir. */
function ghkale_bruteforce_unlock($ip) {
    delete_transient(ghkale_bruteforce_lock_key($ip));
    ghkale_bruteforce_reset_repeat_lockout_count($ip);
    return array('ok' => true, 'ip' => $ip);
}

function ghkale_bruteforce_reset_repeat_lockout_count($ip) {
    $map = get_option('ghkale_bf_repeat_lockouts', array());
    if (isset($map[$ip])) {
        unset($map[$ip]);
        update_option('ghkale_bf_repeat_lockouts', $map, false);
    }
}

/**
 * Admin, IP Yasak Listesi'nden elle "Kaldır" derse (ip-blacklist.php'nin
 * ghkale_ip_ban_remove() çağrısı), bu IP'ye gerçekten yeniden temiz bir sayfa
 * açılsın istiyoruz -- yoksa sayaç 3'te kalır ve bir sonraki TEK kilitlenme
 * IP'yi anında tekrar (haksız yere) kalıcı banlar.
 */
add_action('ghkale_ip_ban_removed', function ($ip) {
    ghkale_bruteforce_reset_repeat_lockout_count($ip);
});
