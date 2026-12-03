<?php
/**
 * Mağaza Koruması (WooCommerce): kart deneme (card testing) ve sahte sipariş
 * saldırılarına karşı.
 *
 * Arka plan (2026-10-03): bir müşteri mağazasında bir gecede ~30.000 misafir
 * sipariş açıldı -- aynı ürün, aynı tutar, sahte e-postalar, saniyede bir
 * deneme, hiçbiri ödenmedi. Kart numarası ödeme sağlayıcısının (iyzico,
 * PayTR...) kendi sayfasında girildiği için Kale kartı GÖRMEZ; ama her
 * deneme önce WooCommerce'te bir sipariş açmak zorunda. Siparişin açılmasını
 * durdurmak denemeyi de durdurur. Bu dosya o noktada çalışır.
 *
 * İki giriş yolu var ve İKİSİ de kapsanmalı:
 *  - Klasik ödeme (form + ?wc-ajax=checkout): woocommerce_checkout_process
 *    ve woocommerce_after_checkout_validation.
 *  - Store API (/wp-json/wc/store/v1/checkout): blok ödeme sayfasının
 *    kullandığı uç; klasik ödeme kullanan sitelerde de AÇIKTIR ve bot formu
 *    hiç yüklemeden buradan sipariş açabilir. rest_pre_dispatch ile yakalanır.
 *
 * Dört parça, her biri ayrı açılıp kapanır (varsayılan hepsi kapalı;
 * "Önerilen ayarlarla aç" düğmesi store-guard-admin.php'de):
 *  1. brake       Otomatik fren: kısa sürede çok sipariş açılıp çoğu
 *                 ödenmediyse ödeme adımı kilitlenir (Turnstile ister ya da
 *                 tamamen kapanır), yöneticiye e-posta gider, süre dolunca
 *                 kendiliğinden açılır. IP değiştiren botlara karşı asıl
 *                 koruma bu -- tek tek IP sınırı onları durdurmaz.
 *  2. rate_limit  IP başına deneme ve e-posta başına sipariş sınırı.
 *  3. honeypot    Görünmez alan + imzalı zaman damgası: formu birkaç
 *                 saniyede gönderen ya da gizli alanı dolduran reddedilir.
 *  4. store_api_block  Klasik ödeme kullanan sitede kullanılmayan Store API
 *                 ödeme ucunu kapatır.
 *
 * Yöneticiler ve daha önce ödeme yapmış giriş yapmış müşteriler hiçbir
 * kontrole takılmaz (ghkale_sg_exempt).
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_sg_defaults() {
    return array(
        'brake' => 0,
        'brake_window' => 15,      // dakika: bakılan pencere
        'brake_min_orders' => 20,  // pencerede en az bu kadar sipariş
        'brake_unpaid_pct' => 90,  // ...ve en az bu oranı ödenmemiş
        'brake_minutes' => 60,     // fren süresi
        'brake_mode' => 'challenge', // challenge | close
        'rate_limit' => 0,
        'ip_max' => 8,
        'ip_window' => 10,         // dakika
        'email_max' => 4,
        'email_window' => 60,      // dakika
        'honeypot' => 0,
        'min_seconds' => 4,
        'store_api_block' => 0,
        'closed_message' => '',
    );
}

function ghkale_sg_settings() {
    return wp_parse_args((array) get_option('ghkale_store_guard', array()), ghkale_sg_defaults());
}

function ghkale_sg_on($key) {
    $s = ghkale_sg_settings();
    return !empty($s[$key]);
}

function ghkale_sg_any_on() {
    $s = ghkale_sg_settings();
    return !empty($s['brake']) || !empty($s['rate_limit']) || !empty($s['honeypot']) || !empty($s['store_api_block']);
}

function ghkale_sg_wc_active() {
    return class_exists('WooCommerce');
}

/** Yönetici/mağaza yöneticisi ve daha önce ödeme yapmış giriş yapmış müşteri hiçbir kontrole takılmaz. */
function ghkale_sg_exempt() {
    if (!is_user_logged_in()) {
        return false;
    }
    if (current_user_can('manage_woocommerce')) {
        return true;
    }
    return function_exists('wc_get_customer_total_spent') && (float) wc_get_customer_total_spent(get_current_user_id()) > 0;
}

function ghkale_sg_closed_message() {
    $m = trim((string) ghkale_sg_settings()['closed_message']);
    return $m !== '' ? $m : 'Online ödeme şu anda geçici olarak kapalı. Sipariş vermek için lütfen bizimle iletişime geçin.';
}

function ghkale_sg_messages($reason) {
    $map = array(
        'ip_limit' => 'Kısa sürede çok fazla sipariş denemesi yapıldı. Lütfen birkaç dakika sonra tekrar deneyin.',
        'email_limit' => 'Bu e-posta adresiyle kısa sürede çok fazla sipariş verildi. Lütfen daha sonra tekrar deneyin ya da bizimle iletişime geçin.',
        'honeypot' => 'Siparişiniz gönderilemedi. Lütfen sayfayı yenileyip tekrar deneyin.',
        'too_fast' => 'Siparişiniz gönderilemedi. Lütfen sayfayı yenileyip tekrar deneyin.',
        'store_api' => 'Siparişiniz gönderilemedi. Lütfen ödeme sayfasını kullanın.',
        'brake' => ghkale_sg_closed_message(),
        'turnstile' => 'Robot doğrulaması tamamlanmadı. Lütfen kutucuğu işaretleyip tekrar deneyin.',
    );
    return $map[$reason] ?? $map['honeypot'];
}

function ghkale_sg_reason_label($reason) {
    $map = array(
        'ip_limit' => 'IP sınırı',
        'email_limit' => 'E-posta sınırı',
        'honeypot' => 'Gizli alan dolduruldu',
        'too_fast' => 'Form çok hızlı gönderildi',
        'store_api' => 'Kapalı ödeme ucu',
        'brake' => 'Fren açıkken deneme',
        'turnstile' => 'Robot doğrulamasını geçemedi',
    );
    return $map[$reason] ?? $reason;
}

/* ---------------------------------------------------------------------
 * Sayaçlar (sabit pencereli, transient)
 * ------------------------------------------------------------------- */

function ghkale_sg_counter_key($bucket, $id) {
    return 'ghkale_sg_' . $bucket . '_' . md5(strtolower((string) $id));
}

function ghkale_sg_counter_get($bucket, $id) {
    $v = get_transient(ghkale_sg_counter_key($bucket, $id));
    return (is_array($v) && $v['exp'] > time()) ? (int) $v['n'] : 0;
}

function ghkale_sg_counter_hit($bucket, $id, $window_sec) {
    $key = ghkale_sg_counter_key($bucket, $id);
    $v = get_transient($key);
    if (!is_array($v) || $v['exp'] <= time()) {
        $v = array('n' => 0, 'exp' => time() + max(60, (int) $window_sec));
    }
    $v['n']++;
    set_transient($key, $v, max(1, $v['exp'] - time()));
    return (int) $v['n'];
}

/* ---------------------------------------------------------------------
 * Kayıt: günlük sayaçlar + son 100 olay. Saldırı altında saniyede birkaç
 * yazma olabileceği için olay listesi saatte en fazla 100 satır alır;
 * sayaçlar her zaman artar.
 * ------------------------------------------------------------------- */

function ghkale_sg_record($reason, $path, $email = '') {
    $day = wp_date('Y-m-d');
    $counts = (array) get_option('ghkale_sg_counts', array());
    $counts[$day][$reason] = (isset($counts[$day][$reason]) ? (int) $counts[$day][$reason] : 0) + 1;
    if (count($counts) > 14) {
        ksort($counts);
        $counts = array_slice($counts, -14, null, true);
    }
    update_option('ghkale_sg_counts', $counts, false);

    if (ghkale_sg_counter_hit('lograte', 'h' . gmdate('YmdH'), HOUR_IN_SECONDS) > 100) {
        return;
    }
    $log = (array) get_option('ghkale_sg_log', array());
    $log[] = array(
        't' => time(),
        'r' => $reason,
        'ip' => ghkale_shield_client_ip(),
        'p' => $path,
        'e' => $email !== '' ? ghkale_sg_mask_email($email) : '',
    );
    if (count($log) > 100) {
        $log = array_slice($log, -100);
    }
    update_option('ghkale_sg_log', $log, false);
}

/** Kayıtta tam e-posta tutulmaz: ilk harf + alan adı. */
function ghkale_sg_mask_email($email) {
    $email = strtolower(trim($email));
    $at = strpos($email, '@');
    if ($at === false) {
        return '';
    }
    return substr($email, 0, 1) . '***' . substr($email, $at);
}

function ghkale_sg_count_since($seconds) {
    $counts = (array) get_option('ghkale_sg_counts', array());
    $total = 0;
    $by = array();
    $days = $seconds > DAY_IN_SECONDS ? (int) ceil($seconds / DAY_IN_SECONDS) : 1;
    for ($i = 0; $i <= $days; $i++) {
        $d = wp_date('Y-m-d', time() - $i * DAY_IN_SECONDS);
        foreach ((array) ($counts[$d] ?? array()) as $r => $n) {
            $by[$r] = ($by[$r] ?? 0) + (int) $n;
            $total += (int) $n;
        }
    }
    return array('total' => $total, 'by' => $by);
}

/* ---------------------------------------------------------------------
 * Otomatik fren
 * ------------------------------------------------------------------- */

/** Etkin fren durumu ya da false. until = PHP_INT_MAX: yönetici açana kadar. */
function ghkale_sg_brake_state() {
    $b = get_option('ghkale_sg_brake_state');
    if (!is_array($b) || empty($b['until'])) {
        return false;
    }
    return (int) $b['until'] > time() ? $b : false;
}

/** Fren açık ve bu istekte Turnstile ile geçişe izin veriliyor mu (challenge modu + Turnstile kurulu). */
function ghkale_sg_brake_wants_challenge() {
    $b = ghkale_sg_brake_state();
    return $b && ($b['mode'] ?? 'close') === 'challenge' && function_exists('ghkale_turnstile_configured') && ghkale_turnstile_configured();
}

/** Fren açık ve ödeme tamamen kapalı mı (close modu ya da Turnstile kurulu değil). */
function ghkale_sg_brake_closes() {
    return ghkale_sg_brake_state() && !ghkale_sg_brake_wants_challenge();
}

function ghkale_sg_brake_start($minutes, $mode, $manual, $stats = array()) {
    $until = $minutes <= 0 ? PHP_INT_MAX : time() + (int) $minutes * MINUTE_IN_SECONDS;
    $state = array(
        'since' => time(),
        'until' => $until,
        'mode' => $mode === 'challenge' ? 'challenge' : 'close',
        'manual' => (bool) $manual,
        'who' => $manual ? (wp_get_current_user()->user_login ?: 'yönetici') : 'otomatik',
        'stats' => $stats,
    );
    update_option('ghkale_sg_brake_state', $state, false);

    $hist = (array) get_option('ghkale_sg_brake_history', array());
    $hist[] = array('t' => time(), 'manual' => (bool) $manual, 'who' => $state['who'], 'mode' => $state['mode'], 'stats' => $stats, 'until' => $until);
    update_option('ghkale_sg_brake_history', array_slice($hist, -20), false);
    return $state;
}

function ghkale_sg_brake_stop() {
    $b = get_option('ghkale_sg_brake_state');
    delete_option('ghkale_sg_brake_state');
    // Elle açıldıktan sonra pencerede kalan eski saldırı siparişleri sayılmaz;
    // yoksa ilk gerçek siparişte fren hemen yeniden devreye girerdi.
    update_option('ghkale_sg_brake_released_at', time(), false);
    if (is_array($b)) {
        $hist = (array) get_option('ghkale_sg_brake_history', array());
        $hist[] = array('t' => time(), 'released' => true, 'who' => wp_get_current_user()->user_login ?: 'yönetici');
        update_option('ghkale_sg_brake_history', array_slice($hist, -20), false);
    }
}

/**
 * Son N dakikadaki siparişlere bakar: toplam ve ödenmemiş (bekliyor /
 * başarısız / iptal). Havale (on-hold) ödenmemiş sayılmaz -- meşru olarak
 * günlerce bekleyebilir. checkout-draft (Store API taslağı) sayılmaz.
 */
function ghkale_sg_recent_order_stats($window_min, $not_before = 0) {
    $since = max(time() - (int) $window_min * MINUTE_IN_SECONDS, (int) $not_before);
    $base = array(
        'type' => 'shop_order',
        'date_created' => '>' . $since,
        'limit' => 1,
        'paginate' => true,
        'return' => 'ids',
    );
    $all = wc_get_orders($base + array('status' => array_keys(wc_get_order_statuses())));
    $unpaid = wc_get_orders($base + array('status' => array('wc-pending', 'wc-failed', 'wc-cancelled')));
    return array('total' => (int) $all->total, 'unpaid' => (int) $unpaid->total, 'window' => (int) $window_min);
}

/** Yeni sipariş açıldıktan sonra çağrılır; eşik aşıldıysa freni çeker ve yöneticiye yazar. */
function ghkale_sg_brake_evaluate() {
    if (!ghkale_sg_on('brake') || ghkale_sg_brake_state()) {
        return;
    }
    $s = ghkale_sg_settings();
    $st = ghkale_sg_recent_order_stats($s['brake_window'], (int) get_option('ghkale_sg_brake_released_at', 0));
    if ($st['total'] < (int) $s['brake_min_orders']) {
        return;
    }
    if ($st['unpaid'] * 100 < (int) $s['brake_unpaid_pct'] * $st['total']) {
        return;
    }
    $state = ghkale_sg_brake_start((int) $s['brake_minutes'], $s['brake_mode'], false, $st);
    ghkale_sg_brake_notify($state);
}

function ghkale_sg_brake_notify($state) {
    // Aynı saldırıda fren tekrar tekrar devreye girerse e-posta kutusu dolmasın:
    // 3 saatte bir, aradakiler sonraki e-postada sayılır (bkz. notify.php).
    $st = $state['stats'];
    $challenge = $state['mode'] === 'challenge' && function_exists('ghkale_turnstile_configured') && ghkale_turnstile_configured();
    $lines = array(
        'Site: ' . home_url(),
        '',
        sprintf('Son %d dakikada %d sipariş açıldı, %d tanesi ödenmedi. Bu, çalıntı kartların denendiği bir saldırıya benziyor.', $st['window'], $st['total'], $st['unpaid']),
        '',
        $challenge
            ? 'Ödeme adımı şimdi her müşteriden "robot değilim" doğrulaması istiyor. Gerçek müşteriler sipariş verebilir, botlar duruyor.'
            : 'Ödeme adımı şimdilik kapatıldı. Müşterilere şu mesaj gösteriliyor: "' . ghkale_sg_closed_message() . '"',
        'Bitiş: ' . ($state['until'] === PHP_INT_MAX ? 'siz açana kadar' : wp_date('d.m.Y H:i', $state['until'])) . ' (süre dolunca kendiliğinden açılır).',
        '',
        'Erken açmak için: ' . admin_url('admin.php?page=guvenhizi-protection&tab=magaza'),
        '',
        'Ödeme sağlayıcınıza (iyzico, PayTR vb.) da haber vermeniz iyi olur: 3D Secure zorunluluğu ve deneme sınırları onların tarafında ayarlanır.',
    );
    ghkale_notify('[ÖNEMLİ] SiteHızı Kale: Mağazada sahte sipariş saldırısı, ödeme freni devrede', $lines, array('window' => 3 * HOUR_IN_SECONDS));
}

/* ---------------------------------------------------------------------
 * Bot tuzağı: gizli alan + imzalı zaman damgası
 * ------------------------------------------------------------------- */

function ghkale_sg_sign_ts($ts) {
    return $ts . '.' . substr(hash_hmac('sha256', 'ghkale_sg|' . $ts, wp_salt('nonce')), 0, 20);
}

/** null = geçerli imzalı damga yok; aksi halde formun açılmasından bu yana geçen saniye. */
function ghkale_sg_elapsed_from($signed) {
    $parts = explode('.', (string) $signed, 2);
    if (count($parts) !== 2 || !ctype_digit($parts[0])) {
        return null;
    }
    if (!hash_equals(ghkale_sg_sign_ts($parts[0]), $signed)) {
        return null;
    }
    return time() - (int) $parts[0];
}

/**
 * Alanlar ödeme formunun müşteri bilgileri bölümüne konur, sipariş özeti
 * bölümüne DEĞİL: özet her adres değişikliğinde AJAX ile yenilenir, zaman
 * damgası da yenilenip gerçek müşteriyi "çok hızlı" sayabilirdi.
 */
add_action('woocommerce_checkout_before_customer_details', function () {
    if (!ghkale_sg_on('honeypot')) {
        return;
    }
    echo '<div style="position:absolute!important;left:-10000px!important;width:1px;height:1px;overflow:hidden" aria-hidden="true">'
        . '<label for="ghkale_sg_website">Web sitesi</label>'
        . '<input type="text" id="ghkale_sg_website" name="ghkale_sg_website" value="" tabindex="-1" autocomplete="off">'
        . '</div>'
        . '<input type="hidden" name="ghkale_sg_t" value="' . esc_attr(ghkale_sg_sign_ts(time())) . '">';
});

/* ---------------------------------------------------------------------
 * Ortak karar: bu istek engellenmeli mi? Dönüş: neden kodu ya da ''.
 * ------------------------------------------------------------------- */

function ghkale_sg_check_ip() {
    if (!ghkale_sg_on('rate_limit')) {
        return '';
    }
    $s = ghkale_sg_settings();
    $n = ghkale_sg_counter_hit('ip', ghkale_shield_client_ip(), (int) $s['ip_window'] * MINUTE_IN_SECONDS);
    return $n > (int) $s['ip_max'] ? 'ip_limit' : '';
}

function ghkale_sg_check_email($email) {
    if (!ghkale_sg_on('rate_limit') || !is_email($email)) {
        return '';
    }
    $s = ghkale_sg_settings();
    return ghkale_sg_counter_get('email', $email) >= (int) $s['email_max'] ? 'email_limit' : '';
}

function ghkale_sg_count_order_email($email) {
    if (!ghkale_sg_on('rate_limit') || !is_email($email)) {
        return;
    }
    ghkale_sg_counter_hit('email', $email, (int) ghkale_sg_settings()['email_window'] * MINUTE_IN_SECONDS);
}

/* ---------------------------------------------------------------------
 * Klasik ödeme
 * ------------------------------------------------------------------- */

/** Öncelik 1: WooCommerce'in kendi doğrulamasından ve Turnstile'dan önce, ucuz kontroller. */
add_action('woocommerce_checkout_process', function () {
    if (!ghkale_sg_any_on() && !ghkale_sg_brake_state()) {
        return;
    }
    if (ghkale_sg_exempt()) {
        return;
    }
    $email = isset($_POST['billing_email']) ? sanitize_email(wp_unslash($_POST['billing_email'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the WooCommerce checkout submission, which has its own nonce
    $reason = '';

    if (ghkale_sg_brake_closes()) {
        $reason = 'brake';
    }
    if ($reason === '' && ghkale_sg_on('honeypot')) {
        if (!empty($_POST['ghkale_sg_website'])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the WooCommerce checkout submission, which has its own nonce
            $reason = 'honeypot';
        } else {
            $elapsed = ghkale_sg_elapsed_from(isset($_POST['ghkale_sg_t']) ? sanitize_text_field(wp_unslash($_POST['ghkale_sg_t'])) : ''); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the WooCommerce checkout submission, which has its own nonce
            if ($elapsed === null) {
                $reason = 'honeypot';
            } elseif ($elapsed < (int) ghkale_sg_settings()['min_seconds']) {
                $reason = 'too_fast';
            }
        }
    }
    if ($reason === '') {
        $reason = ghkale_sg_check_ip();
    }
    if ($reason === '') {
        $reason = ghkale_sg_check_email($email);
    }
    if ($reason !== '') {
        ghkale_sg_record($reason, 'checkout', $email);
        wc_add_notice(ghkale_sg_messages($reason), 'error');
    }
}, 1);

add_action('woocommerce_checkout_order_created', function ($order) {
    if (ghkale_sg_exempt()) {
        return;
    }
    ghkale_sg_count_order_email($order->get_billing_email());
    ghkale_sg_brake_evaluate();
});

/* ---------------------------------------------------------------------
 * Store API (/wp-json/wc/store/v1/checkout)
 * ------------------------------------------------------------------- */

function ghkale_sg_site_uses_block_checkout() {
    $id = function_exists('wc_get_page_id') ? (int) wc_get_page_id('checkout') : 0;
    return $id > 0 && has_block('woocommerce/checkout', $id);
}

/**
 * Store API ödeme ucunu kendi işi için kullanan ödeme eklentileri (ör. ürün
 * sayfasındaki Apple Pay / Google Pay düğmeleri). Bunlar etkinse uç
 * kapatılırsa o düğmeler bozulur; yönetici ekranında uyarı gösterilir.
 */
function ghkale_sg_store_api_dependents() {
    $map = array(
        'woocommerce-payments/woocommerce-payments.php' => 'WooPayments',
        'woocommerce-gateway-stripe/woocommerce-gateway-stripe.php' => 'Stripe',
        'woocommerce-paypal-payments/woocommerce-paypal-payments.php' => 'PayPal Payments',
        'mstore-api/mstore-api.php' => 'MStore API (mobil uygulama)',
    );
    if (!function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $out = array();
    foreach ($map as $file => $name) {
        if (is_plugin_active($file)) {
            $out[] = $name;
        }
    }
    return $out;
}

/** Store API'de ödeme ucunu kapatmak bu sitede güvenli mi (klasik ödeme + uca bağımlı eklenti yok). */
function ghkale_sg_store_api_block_safe() {
    return !ghkale_sg_site_uses_block_checkout() && !ghkale_sg_store_api_dependents();
}

add_filter('rest_pre_dispatch', function ($result, $server, $request) {
    if ($result !== null || !ghkale_sg_wc_active()) {
        return $result;
    }
    if (strtoupper($request->get_method()) !== 'POST') {
        return $result;
    }
    if (!preg_match('#^/wc/store(?:/v\d+)?/checkout(?:/\d+)?/?$#', (string) $request->get_route())) {
        return $result;
    }
    $ts_setting = function_exists('ghkale_turnstile_form_enabled') && ghkale_turnstile_form_enabled('woocommerce_checkout');
    if ((!ghkale_sg_any_on() && !ghkale_sg_brake_state() && !$ts_setting) || ghkale_sg_exempt()) {
        return $result;
    }

    $billing = $request->get_param('billing_address');
    $email = is_array($billing) && isset($billing['email']) ? sanitize_email($billing['email']) : '';
    $reason = '';
    $status = 403;

    if (ghkale_sg_on('store_api_block') && !ghkale_sg_site_uses_block_checkout()) {
        $reason = 'store_api';
    } else {
        // Fren açıkken: blok ödeme sayfası Turnstile gösterebiliyorsa (store-guard-blocks.php)
        // doğrulamayı geçen müşteri sipariş verebilir; aksi halde bu yol kapalı.
        $block_ok = function_exists('ghkale_sg_block_checks_active') && ghkale_sg_block_checks_active();
        if (ghkale_sg_brake_state() && !(ghkale_sg_brake_wants_challenge() && $block_ok)) {
            $reason = 'brake';
            $status = 503;
        }
        if ($reason === '' && $block_ok) {
            $extra = ghkale_sg_store_api_extra_checks($request);
            if ($extra) {
                list($reason, $status) = $extra;
            }
        }
        if ($reason === '') {
            $reason = ghkale_sg_check_ip();
            if ($reason === '') {
                $reason = ghkale_sg_check_email($email);
            }
            $status = 429;
        }
    }

    if ($reason === '') {
        return $result;
    }
    ghkale_sg_record($reason, 'store-api', $email);
    return new WP_Error('ghkale_store_guard', ghkale_sg_messages($reason), array('status' => $status));
}, 10, 3);

add_action('woocommerce_store_api_checkout_order_processed', function ($order) {
    if (ghkale_sg_exempt()) {
        return;
    }
    ghkale_sg_count_order_email($order->get_billing_email());
    ghkale_sg_brake_evaluate();
});
