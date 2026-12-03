<?php
/**
 * Faz 3, önlem 2/7: 2FA (TOTP). "Google Authenticator uyumlu; 8 yedek kod;
 * yedek kodlar wp_hash_password ile hashli." Bağımlılıksız -- RFC 6238
 * (TOTP) ve RFC 4648 (Base32) burada sıfırdan, sadece çekirdek PHP
 * fonksiyonlarıyla (hash_hmac, random_bytes) uygulanıyor; harici kütüphane
 * veya HTTP çağrısı yok (bir QR kod servisine sır anahtarı göndermek zaten
 * kendi başına bir güvenlik hatası olurdu -- bu yüzden kurulum ekranı QR
 * yerine elle girilecek anahtar + otpauth:// URI gösteriyor).
 *
 * Bu, diğer 6 sertleştirme önleminin aksine TEK bir site-geneli açma/kapama
 * anahtarı değildir -- her kullanıcı kendi hesabı için ayrı ayrı kurar, bu
 * yüzden ghkale_hardening_register() sistemine dahil edilmedi; kendi
 * admin-arayüzü bölümü var (mevcut kullanıcıya özel).
 */

if (!defined('ABSPATH')) {
    exit;
}

// --- Base32 (RFC 4648) ---

function ghkale_totp_base32_encode($data) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $binary = '';
    foreach (str_split($data) as $char) {
        $binary .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($binary, 5) as $chunk) {
        $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
        $out .= $alphabet[bindec($chunk)];
    }
    return $out;
}

function ghkale_totp_base32_decode($base32) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $base32 = strtoupper(preg_replace('/[^A-Z2-7]/', '', (string) $base32));
    $binary = '';
    foreach (str_split($base32) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) {
            continue;
        }
        $binary .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $bytes = '';
    foreach (str_split($binary, 8) as $byte) {
        if (strlen($byte) < 8) {
            continue;
        }
        $bytes .= chr(bindec($byte));
    }
    return $bytes;
}

// --- TOTP (RFC 6238, HOTP RFC 4226 tabanlı) ---

function ghkale_totp_generate_secret($bytes = 20) {
    return ghkale_totp_base32_encode(random_bytes($bytes));
}

function ghkale_totp_code_at($secret, $timestamp, $digits = 6, $period = 30) {
    $key = ghkale_totp_base32_decode($secret);
    $counter = (int) floor($timestamp / $period);
    $counter_bytes = pack('N*', 0, $counter); // 8 byte big-endian sayaç
    $hash = hash_hmac('sha1', $counter_bytes, $key, true);
    $offset = ord($hash[19]) & 0xf;
    $truncated = ((ord($hash[$offset]) & 0x7f) << 24)
        | ((ord($hash[$offset + 1]) & 0xff) << 16)
        | ((ord($hash[$offset + 2]) & 0xff) << 8)
        | (ord($hash[$offset + 3]) & 0xff);
    $code = $truncated % (10 ** $digits);
    return str_pad((string) $code, $digits, '0', STR_PAD_LEFT);
}

/** ±1 zaman adımı (30sn) tolerans -- cihaz saati küçük ölçüde kaymışsa da kod kabul edilir. */
function ghkale_totp_verify($secret, $code, $window = 1, $period = 30) {
    $code = preg_replace('/\D/', '', (string) $code);
    if (strlen($code) !== 6) {
        return false;
    }
    $now = time();
    for ($i = -$window; $i <= $window; $i++) {
        if (hash_equals(ghkale_totp_code_at($secret, $now + ($i * $period)), $code)) {
            return true;
        }
    }
    return false;
}

/**
 * Kullanıcının kayıtlı sırrıyla doğrular ve aynı 30 saniyelik kodun ikinci
 * kez kullanılmasını engeller (0.9.108): son kabul edilen zaman adımı
 * saklanır, ondan eski ya da aynı adım reddedilir.
 */
function ghkale_totp_verify_for_user($user_id, $code, $window = 1, $period = 30) {
    $secret = get_user_meta($user_id, 'ghkale_totp_secret', true);
    $code = preg_replace('/\D/', '', (string) $code);
    if (!$secret || strlen($code) !== 6) {
        return false;
    }
    $now_step = (int) floor(time() / $period);
    $last = (int) get_user_meta($user_id, 'ghkale_totp_last_step', true);
    for ($i = -$window; $i <= $window; $i++) {
        $step = $now_step + $i;
        if ($step <= $last) {
            continue;
        }
        if (hash_equals(ghkale_totp_code_at($secret, $step * $period), $code)) {
            update_user_meta($user_id, 'ghkale_totp_last_step', $step);
            return true;
        }
    }
    return false;
}

/** Kullanıcı başına deneme sınırı: giriş jetonundan bağımsız, 15 dakikada 10. */
define('GHKALE_TOTP_USER_MAX_ATTEMPTS', 10);

function ghkale_totp_user_attempts($user_id) {
    return (int) get_transient('ghkale_totp_uatt_' . (int) $user_id);
}

function ghkale_totp_user_attempt_failed($user_id) {
    set_transient('ghkale_totp_uatt_' . (int) $user_id, ghkale_totp_user_attempts($user_id) + 1, 15 * MINUTE_IN_SECONDS);
}

// --- Yedek kodlar ---

function ghkale_totp_generate_backup_codes($count = 8) {
    $codes = array();
    for ($i = 0; $i < $count; $i++) {
        $codes[] = strtoupper(bin2hex(random_bytes(5))); // 10 hex karakter
    }
    return $codes;
}

function ghkale_totp_store_backup_codes($user_id, $plain_codes) {
    $hashed = array_map(function ($c) {
        return array('hash' => wp_hash_password($c), 'used' => false);
    }, $plain_codes);
    update_user_meta($user_id, 'ghkale_totp_backup_codes', $hashed);
}

function ghkale_totp_consume_backup_code($user_id, $submitted_code) {
    $submitted_code = strtoupper(trim((string) $submitted_code));
    if ($submitted_code === '') {
        return false;
    }
    $stored = get_user_meta($user_id, 'ghkale_totp_backup_codes', true);
    if (!is_array($stored)) {
        return false;
    }
    foreach ($stored as $i => $entry) {
        if (empty($entry['used']) && wp_check_password($submitted_code, $entry['hash'])) {
            $stored[$i]['used'] = true;
            update_user_meta($user_id, 'ghkale_totp_backup_codes', $stored);
            return true;
        }
    }
    return false;
}

// --- Kurulum / durum / geri alma ---

function ghkale_totp_is_enabled_for_user($user_id) {
    return (bool) get_user_meta($user_id, 'ghkale_totp_secret', true);
}

/** Adım 1: geçici bir sır üretir (henüz aktif değil), 10 dakika transient'te tutulur. */
function ghkale_totp_setup_begin($user_id) {
    $secret = ghkale_totp_generate_secret();
    set_transient('ghkale_totp_setup_' . $user_id, $secret, 30 * MINUTE_IN_SECONDS);
    $user = get_userdata($user_id);
    $issuer = rawurlencode(get_bloginfo('name') ?: 'SiteHiziKale');
    $label = rawurlencode(($user ? $user->user_login : 'user'));
    $uri = "otpauth://totp/{$issuer}:{$label}?secret={$secret}&issuer={$issuer}";
    return array('secret' => $secret, 'uri' => $uri);
}

/** Adım 2: kullanıcı authenticator'ından okuduğu kodu girer -- doğrularsa sır kalıcı olur ve yedek kodlar üretilir. */
function ghkale_totp_setup_confirm($user_id, $code) {
    // Açık 2FA'nın üzerine yeni sır yazılmaz: önce mevcut kodla kapatılmalı
    // (çalınan oturum çereziyle 2FA'yı ele geçirmeyi önler).
    if (ghkale_totp_is_enabled_for_user($user_id)) {
        return array('ok' => false, 'error' => 'Bu hesapta 2FA zaten açık. Yeni telefon için önce mevcut kodla kapatın.');
    }
    $secret = get_transient('ghkale_totp_setup_' . $user_id);
    if (!$secret) {
        return array('ok' => false, 'error' => 'Kurulum süresi doldu, tekrar başlatın.');
    }
    if (!ghkale_totp_verify($secret, $code)) {
        return array('ok' => false, 'error' => 'Kod hatalı. Authenticator uygulamanızdaki güncel 6 haneli kodu girin.');
    }
    update_user_meta($user_id, 'ghkale_totp_secret', $secret);
    delete_transient('ghkale_totp_setup_' . $user_id);
    $backup_codes = ghkale_totp_generate_backup_codes();
    ghkale_totp_store_backup_codes($user_id, $backup_codes);
    return array('ok' => true, 'backup_codes' => $backup_codes);
}

/** Geri alma: usermeta temizliği (mimari dokümanla birebir). */
function ghkale_totp_disable_for_user($user_id) {
    delete_user_meta($user_id, 'ghkale_totp_secret');
    delete_user_meta($user_id, 'ghkale_totp_backup_codes');
    delete_user_meta($user_id, 'ghkale_totp_last_step');
    return array('ok' => true);
}

// --- Giriş akışına müdahale ---

/**
 * Kullanıcı adı+parola doğruysa VE bu kullanıcı için 2FA açıksa, normal
 * girişi TAMAMLAMADAN (auth cookie set edilmeden) kod girme adımına
 * yönlendirir. Bruteforce filtresinden (öncelik 30) SONRA çalışır (öncelik
 * 40) -- böylece önce kilit kontrolü, sonra 2FA kontrolü sırayla işler.
 */
add_filter('authenticate', function ($user, $username, $password) {
    if (!($user instanceof WP_User)) {
        return $user;
    }
    if (empty($username) && empty($password)) {
        return $user;
    }
    if (!ghkale_totp_is_enabled_for_user($user->ID)) {
        return $user;
    }
    if (function_exists('ghkale_safe_mode') && ghkale_safe_mode()) {
        return $user;
    }
    // Uygulama parolası (XML-RPC: Jetpack, mobil uygulama) iki adımlı
    // doğrulamayı WordPress'in tasarımı gereği atlar; kod soracak ekranı
    // yoktur. 0.9.95'e kadar bu girişler de giriş sayfasına yönlendirilip
    // kesiliyordu. Yeni uygulama parolası app-passwords.php ile bildiriliyor.
    if (did_action('application_password_did_authenticate')) {
        return $user;
    }
    // API'den normal parolayla giriş: yönlendirme yerine anlaşılır hata.
    if ((defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) || (defined('REST_REQUEST') && REST_REQUEST)) {
        return new WP_Error('ghkale_totp_api', 'Bu hesapta iki adımlı doğrulama açık. Uygulama ve API bağlantılarında normal parola yerine uygulama parolası kullanın (Kullanıcılar → Profil → Uygulama Parolaları).');
    }
    $token = wp_generate_password(32, false);
    set_transient('ghkale_totp_pending_' . $token, $user->ID, 5 * MINUTE_IN_SECONDS);
    wp_safe_redirect(add_query_arg(array('action' => 'ghkale_totp_verify', 'ghkale_token' => $token), wp_login_url()));
    exit;
}, 40, 3);

/**
 * wp-login.php'nin resmi uzantı noktası: tanınmayan bir `action` değeri
 * için `login_form_{action}` hook'u ateşlenir, varsayılan giriş formu
 * render edilmeden önce. Burada exit edildiği için normal form hiç
 * render edilmiyor.
 */
add_action('login_form_ghkale_totp_verify', function () {
    $token = isset($_REQUEST['ghkale_token']) ? sanitize_text_field(wp_unslash($_REQUEST['ghkale_token'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- pre-login 2FA form, protected by one-time ghkale_token transient
    $user_id = $token ? (int) get_transient('ghkale_totp_pending_' . $token) : 0;
    if (!$user_id) {
        wp_die('Kod girme süresi doldu veya geçersiz istek. <a href="' . esc_url(wp_login_url()) . '">Tekrar giriş yapın</a>.');
    }

    $attempts_key = 'ghkale_totp_attempts_' . $token;
    $error = '';

    if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['ghkale_totp_code'])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- pre-login 2FA form, protected by one-time ghkale_token transient
        // İki sınır: bu giriş jetonu için 10 ve kullanıcı için 15 dakikada
        // 10 (0.9.108). Yalnız jeton sınırı vardı; parolayı bilen biri
        // yeniden giriş yapıp her seferinde 10 yeni deneme alabiliyordu.
        if ((int) get_transient($attempts_key) >= 10 || ghkale_totp_user_attempts($user_id) >= GHKALE_TOTP_USER_MAX_ATTEMPTS) {
            delete_transient('ghkale_totp_pending_' . $token);
            wp_die('Çok fazla hatalı deneme. 15 dakika sonra <a href="' . esc_url(wp_login_url()) . '">tekrar giriş yapın</a>.');
        }
        $submitted = sanitize_text_field(wp_unslash($_POST['ghkale_totp_code'])); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- pre-login 2FA form, protected by one-time ghkale_token transient
        $valid = ghkale_totp_verify_for_user($user_id, $submitted) || ghkale_totp_consume_backup_code($user_id, $submitted);
        if ($valid) {
            delete_transient('ghkale_totp_pending_' . $token);
            delete_transient($attempts_key);
            wp_set_auth_cookie($user_id, false);
            wp_safe_redirect(admin_url());
            exit;
        }
        set_transient($attempts_key, (int) get_transient($attempts_key) + 1, 5 * MINUTE_IN_SECONDS);
        ghkale_totp_user_attempt_failed($user_id);
        $error = 'Kod hatalı veya süresi dolmuş.';
    }
    $left = max(0, 10 - (int) get_transient($attempts_key));
    $host = wp_parse_url(home_url(), PHP_URL_HOST);
    wp_register_style('ghkale-shield-fonts', plugins_url('assets/fonts/shield-fonts.css', GHKALE_SHIELD_PLUGIN_FILE), array(), defined('GHKALE_SHIELD_VERSION') ? GHKALE_SHIELD_VERSION : '1');
    wp_register_style('ghkale-totp-login', plugins_url('assets/totp-login.css', GHKALE_SHIELD_PLUGIN_FILE), array('ghkale-shield-fonts'), GHKALE_SHIELD_VERSION);
    wp_register_script('ghkale-totp-login', plugins_url('assets/totp-login.js', GHKALE_SHIELD_PLUGIN_FILE), array(), GHKALE_SHIELD_VERSION, true);
    $action = add_query_arg(array('action' => 'ghkale_totp_verify', 'ghkale_token' => $token), wp_login_url());
    nocache_headers();
    ?>
    <!doctype html>
    <html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow"><title>İki adımlı doğrulama · <?php echo esc_html($host); ?></title>
    <?php wp_print_styles('ghkale-totp-login'); ?>
    </head><body>
    <main class="wrap">
      <div class="brand"><svg width="18" height="20" viewBox="0 0 24 26" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.4c3 1.3 5.5 2.1 8 2.5v7.3c0 5.7-3.3 9.5-8 11.4-4.7-1.9-8-5.7-8-11.4V4.9c2.5-.4 5-1.2 8-2.5z"/><path d="M6.3 13.3H9l1.5-3.5 2 6.5 1.5-3h3.7"/></svg>SiteHızı Kale</div>
      <div class="card">
        <div class="icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="2.5" width="12" height="19" rx="2.5"/><path d="M10.5 18.5h3"/><path d="M9.5 9.5l2 2 3.5-3.5"/></svg></div>
        <h1>İki adımlı doğrulama</h1>
        <p class="host"><?php echo esc_html($host); ?></p>
        <p class="lead" id="lead">Telefonunuzdaki doğrulama uygulamasını (Google Authenticator, Authy, 1Password…) açın ve bu site için görünen 6 haneli kodu girin.</p>
        <?php if ($error): ?><div class="err" role="alert"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" style="flex:none;margin-top:2px"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5v.01"/></svg><span><?php echo esc_html($error); ?><?php if ($left <= 5): ?> Kalan deneme: <?php echo (int) $left; ?>.<?php endif; ?></span></div><?php endif; ?>
        <form method="post" action="<?php echo esc_url($action); ?>" id="f">
          <label for="code" id="lbl">Doğrulama kodu</label>
          <input class="code" type="text" id="code" name="ghkale_totp_code" inputmode="numeric" pattern="[0-9]{6}|[A-Fa-f0-9]{10}" maxlength="10"
                 autocomplete="one-time-code" autocapitalize="off" spellcheck="false" placeholder="000000" autofocus required aria-describedby="hint">
          <p class="hint" id="hint">Kod her 30 saniyede bir yenilenir. Bu sayfa 5 dakika geçerlidir.</p>
          <button type="submit" id="go">Doğrula ve giriş yap</button>
        </form>
        <div class="alt">
          <button type="button" class="link" id="sw">Telefonum yanımda değil, yedek kod kullan</button>
          <a href="<?php echo esc_url(wp_login_url()); ?>">← Girişe dön</a>
        </div>
      </div>
      <p class="foot">Bu hesap iki adımlı doğrulamayla korunuyor.</p>
    </main>
    <?php wp_print_scripts('ghkale-totp-login'); ?>
    </body></html>
    <?php
    exit;
});
