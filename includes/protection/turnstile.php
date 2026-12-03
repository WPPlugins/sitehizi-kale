<?php
/**
 * Cloudflare Guard beyin fırtınasının 5. maddesi: "Cloudflare Turnstile
 * entegrasyonu" -- giriş/yorum/sepet formlarına reCAPTCHA yerine
 * Cloudflare'in kendi (ücretsiz, daha hafif, gizlilik dostu) bot
 * koruması.
 *
 * BİLEREK Cloudflare Guard'ın (cloudflare-*.php) zone-scoped API token'ından
 * TAMAMEN BAĞIMSIZ: Turnstile widget'ı (Site Key/Secret Key) Cloudflare'in
 * HESAP seviyesindeki ayrı bir ürünü -- bizim mevcut bağlantı akışımız
 * sadece zone-seviyesi izin istiyor, hesap seviyesine hiç erişmiyor. Bu
 * yüzden Site Key/Secret Key admin tarafından Cloudflare Dashboard'dan
 * (dash.cloudflare.com/?to=/:account/turnstile) ELLE alınıp buraya
 * yapıştırılır -- otomatik widget oluşturma YOK (bu, Cloudflare Guard'ın
 * izin modelini genişleten ayrı/daha büyük bir iş olurdu).
 *
 * Secret Key, Cloudflare Guard'ın kendi token şifreleme yardımcısıyla
 * (ghkale_cf_encrypt/ghkale_cf_decrypt, cloudflare-core.php) saklanır -- aynı
 * AES-256-CBC + sitenin kendi AUTH_KEY/SECURE_AUTH_KEY salt'ı deseni,
 * amaç aynı (site-özel şifreli sır saklama), tekrar kod yazmaya gerek yok.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_turnstile_site_key() {
    return (string) get_option('ghkale_turnstile_site_key', '');
}

function ghkale_turnstile_secret_key() {
    $enc = get_option('ghkale_turnstile_secret_encrypted', '');
    return $enc ? ghkale_cf_decrypt($enc) : '';
}

function ghkale_turnstile_configured() {
    return ghkale_turnstile_site_key() !== '' && ghkale_turnstile_secret_key() !== '';
}

function ghkale_turnstile_enabled_forms() {
    return (array) get_option('ghkale_turnstile_forms', array('login'));
}

function ghkale_turnstile_form_enabled($form) {
    return ghkale_turnstile_configured() && in_array($form, ghkale_turnstile_enabled_forms(), true);
}

function ghkale_turnstile_enqueue_script() {
    wp_enqueue_script('ghkale-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), null, true); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- Cloudflare Turnstile must be loaded from its exact URL, no version query
}

function ghkale_turnstile_render_widget() {
    echo '<div class="cf-turnstile" data-sitekey="' . esc_attr(ghkale_turnstile_site_key()) . '"></div>';
}

/**
 * Cloudflare'in siteverify uç noktasına token doğrulatır.
 * true = geçti, false = kesin reddedildi, null = ağ/API hatası (bilinmiyor
 * -- brief'in genel ilkesi burada da geçerli: yanlış-pozitif ile meşru bir
 * kullanıcıyı engellemek, geçici bir ağ hatasında geçirmekten daha kötü,
 * bu yüzden null durumunda ENGELLEMİYORUZ).
 */
function ghkale_turnstile_verify($token, $remote_ip) {
    if (empty($token)) {
        return false;
    }
    $r = wp_remote_post('https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
        'timeout' => 8,
        'body' => array(
            'secret' => ghkale_turnstile_secret_key(),
            'response' => $token,
            'remoteip' => $remote_ip,
        ),
    ));
    if (is_wp_error($r)) {
        return null;
    }
    $body = json_decode(wp_remote_retrieve_body($r), true);
    if (!is_array($body)) {
        return null;
    }
    return !empty($body['success']);
}

function ghkale_turnstile_current_ip() {
    return ghkale_shield_client_ip();
}

/* ---------------------------------------------------------------------
 * Giriş Formu (wp-login.php)
 * ------------------------------------------------------------------- */

add_action('login_form', function () {
    if (!ghkale_turnstile_form_enabled('login')) {
        return;
    }
    ghkale_turnstile_enqueue_script();
    ghkale_turnstile_render_widget();
});

/**
 * Öncelik 35: WordPress'in kendi parola kontrolünden (öncelik 20) VE
 * bruteforce.php'nin kilit kontrolünden (öncelik 30) SONRA çalışır --
 * BİLEREK ÖNCE değil. Gerçek testte (2026-08-30) yakalanan kritik bir
 * hata: öncelik 10'da denenince, WordPress'in kendi `wp_authenticate_
 * username_password()` fonksiyonu SADECE `$user instanceof WP_User` ise
 * erken çıkıyor -- `is_wp_error($user)` durumunda ASLA erken çıkmıyor,
 * yani parola doğruysa bu erken Turnstile reddini tamamen EZİYORDU
 * (çalıntı ama doğru bir parolayla giren bir bot Turnstile'ı tamamen
 * atlatabilirdi). Şimdi $user'ın mevcut durumu (WP_User veya WP_Error)
 * NE OLURSA OLSUN Turnstile başarısızsa üzerine yazılıyor -- doğru
 * parola dahi tarayıcı doğrulamasından geçmeyen bir isteği kurtarmıyor.
 * Not: Turnstile başarısız olursa wp_login_failed de tetiklenir (WP
 * kendi mantığı), yani bruteforce.php'nin sayacına da yansır -- bu
 * KASITLI kabul edilen küçük bir çakışma: gerçek bir bot zaten ısrarla
 * captcha'da takılıp kalacağı için ekstra kilitlenmesi yanlış değil.
 */
add_filter('authenticate', function ($user, $username, $password) {
    if (!ghkale_turnstile_form_enabled('login')) {
        return $user;
    }
    // Güvenli mod ya da uygulama parolasıyla API girişi (formu yok, doğrulama gösterilemez).
    if ((function_exists('ghkale_safe_mode') && ghkale_safe_mode()) || did_action('application_password_did_authenticate')) {
        return $user;
    }
    if (empty($username) && empty($password)) {
        return $user; // bos sayfa yuklemesi, henuz form gonderilmedi
    }
    $token = isset($_POST['cf-turnstile-response']) ? sanitize_text_field(wp_unslash($_POST['cf-turnstile-response'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the core login form submission, which has its own nonce
    $result = ghkale_turnstile_verify($token, ghkale_turnstile_current_ip());
    if ($result === false) {
        return new WP_Error('ghkale_turnstile_failed', '<strong>Hata</strong>: Bot doğrulaması başarısız. Lütfen tekrar deneyin.');
    }
    return $user; // true (gecti) veya null (ag hatasi — engelleme) durumunda dokunma, $user'in mevcut degerini koru
}, 35, 3);

/* ---------------------------------------------------------------------
 * Yorum Formu
 * ------------------------------------------------------------------- */

add_action('comment_form_after_fields', 'ghkale_turnstile_render_comment_widget');
add_action('comment_form_logged_in_after', 'ghkale_turnstile_render_comment_widget');
function ghkale_turnstile_render_comment_widget() {
    if (!ghkale_turnstile_form_enabled('comment')) {
        return;
    }
    ghkale_turnstile_enqueue_script();
    ghkale_turnstile_render_widget();
}

add_filter('preprocess_comment', function ($commentdata) {
    if (!ghkale_turnstile_form_enabled('comment')) {
        return $commentdata;
    }
    if (current_user_can('moderate_comments')) {
        return $commentdata; // yorum moderatoru/admin kendi yorumunda engellenmez
    }
    $token = isset($_POST['cf-turnstile-response']) ? sanitize_text_field(wp_unslash($_POST['cf-turnstile-response'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the core comment form submission, which has its own nonce
    $result = ghkale_turnstile_verify($token, ghkale_turnstile_current_ip());
    if ($result === false) {
        wp_die(esc_html('Bot doğrulaması başarısız. Lütfen geri dönüp tekrar deneyin.'), esc_html('Yorum Gönderilemedi'), array('response' => 403, 'back_link' => true));
    }
    return $commentdata;
});

/* ---------------------------------------------------------------------
 * WooCommerce Ödeme Formu (WooCommerce aktifse)
 * ------------------------------------------------------------------- */

/**
 * Ödeme formunda doğrulama ya ayarlardan açık olduğu için ya da Mağaza
 * Koruması'nın otomatik freni "doğrulama iste" modunda devreye girdiği için
 * istenir (bkz. store-guard.php). Yöneticiler ve daha önce ödeme yapmış
 * müşteriler frenden muaf olduğu gibi burada da muaf.
 */
function ghkale_turnstile_checkout_required() {
    if (ghkale_turnstile_form_enabled('woocommerce_checkout')) {
        return true;
    }
    return function_exists('ghkale_sg_brake_wants_challenge') && ghkale_sg_brake_wants_challenge() && !ghkale_sg_exempt();
}

/**
 * Widget sipariş özeti bölümünde duruyor; WooCommerce o bölümü her adres
 * değişikliğinde AJAX ile yeniden çiziyor ve api.js yeni gelen kutuyu
 * kendiliğinden doldurmuyor. updated_checkout'ta boş kutular yeniden
 * çizilir; hatalı gönderimden sonra (token tek kullanımlık) sıfırlanır.
 */
add_action('woocommerce_review_order_before_submit', function () {
    if (!ghkale_turnstile_checkout_required()) {
        return;
    }
    ghkale_turnstile_enqueue_script();
    ghkale_turnstile_render_widget();
    static $js = false;
    if (!$js) {
        $js = true;
        wp_add_inline_script('ghkale-turnstile', "jQuery(function($){\$(document.body).on('updated_checkout',function(){if(!window.turnstile)return;document.querySelectorAll('.woocommerce-checkout .cf-turnstile').forEach(function(el){if(!el.querySelector('iframe')){try{turnstile.render(el);}catch(e){}}});}).on('checkout_error',function(){if(window.turnstile){try{turnstile.reset();}catch(e){}}});});");
    }
});

add_action('woocommerce_checkout_process', function () {
    if (!ghkale_turnstile_checkout_required()) {
        return;
    }
    $token = isset($_POST['cf-turnstile-response']) ? sanitize_text_field(wp_unslash($_POST['cf-turnstile-response'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the WooCommerce checkout submission, which has its own nonce
    $result = ghkale_turnstile_verify($token, ghkale_turnstile_current_ip());
    if ($result === false) {
        if (function_exists('ghkale_sg_brake_state') && ghkale_sg_brake_state()) {
            ghkale_sg_record('turnstile', 'checkout', isset($_POST['billing_email']) ? sanitize_email(wp_unslash($_POST['billing_email'])) : ''); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- runs inside the WooCommerce checkout submission, which has its own nonce
        }
        wc_add_notice('Bot doğrulaması başarısız. Lütfen tekrar deneyin.', 'error');
    }
});
