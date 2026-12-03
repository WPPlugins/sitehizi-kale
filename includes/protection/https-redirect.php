<?php
/**
 * Faz 3, önlem 4/7: HTTPS yönlendirme. "Sertifikalı değilse kendiliğinden
 * devreden düşer."
 *
 * En kritik kısım GÜVENLİ BAŞARISIZLIK: bir siteyi zorla HTTPS'e
 * yönlendirmek, sertifika bozuksa/süresi dolmuşsa siteyi TAMAMEN erişilmez
 * hale getirebilir (tarayıcı SSL hatasında durur, HTTP'ye geri dönemez --
 * kendi kendine kilitlenme). Bu yüzden: (1) önlem AÇILIRKEN önce gerçek bir
 * self-request ile HTTPS'in çalıştığı doğrulanır, çalışmıyorsa açılmaz; (2)
 * saatlik bir cron ile bu kontrol TEKRARLANIR -- sertifika sonradan
 * bozulursa (süre doldu, yenileme başarısız oldu) önlem KENDİLİĞİNDEN
 * kapanır, admin panelde neden kapandığı gösterilir.
 *
 * TASARIM SAPMASI (hidden-login.php'yle aynı gerekçeyle): mimari doküman
 * ".htaccess temizliği" öngörüyordu, bunun yerine PHP hook + tek satırlık
 * ghkale_hardening_disable() kullanıldı (LiteSpeed'de öngörülemez .htaccess
 * davranışı + sözdizimi hatası riski).
 */

if (!defined('ABSPATH')) {
    exit;
}

ghkale_hardening_register('https_redirect', 'HTTPS Yönlendirme', 'Tüm ön yüz isteklerini HTTPS\'e yönlendirir. Sertifika bozulursa (saatlik kontrol) kendiliğinden kapanır — siteyi kilitleme riski yok.');

/** Gerçek bir self-request ile HTTPS'in gerçekten çalıştığını doğrular (sadece is_ssl() değil -- sertifika/bağlantı seviyesinde). */
function ghkale_https_redirect_self_check() {
    $https_url = set_url_scheme(home_url('/'), 'https');
    $response = wp_remote_get($https_url, array(
        'timeout' => 10,
        'sslverify' => true,
        'redirection' => 2,
    ));
    if (is_wp_error($response)) {
        return array('ok' => false, 'error' => $response->get_error_message());
    }
    $code = wp_remote_retrieve_response_code($response);
    if ($code < 200 || $code >= 400) {
        return array('ok' => false, 'error' => "HTTPS isteği HTTP {$code} döndürdü.");
    }
    return array('ok' => true);
}

/**
 * ghkale_hardening_undo_<key>() konvansiyonuyla eşleşen "açma" tarafı:
 * hardening-admin.php'deki genel Aç/Kapat işleyicisi, bir anahtar için
 * ghkale_hardening_try_enable_<key>() fonksiyonu VARSA onu çağırır (düz
 * ghkale_hardening_enable() yerine) -- böylece bu önlem için self-check
 * zorunlu hale gelir, admin panelindeki "Aç" butonu bunu atlayamaz.
 */
function ghkale_hardening_try_enable_https_redirect() {
    $check = ghkale_https_redirect_self_check();
    if (!$check['ok']) {
        return array('ok' => false, 'error' => 'HTTPS çalışmıyor görünüyor (' . $check['error'] . ') — önlem açılmadı, önce sertifikanızı kontrol edin.');
    }
    ghkale_hardening_enable('https_redirect');
    delete_option('ghkale_https_redirect_auto_disabled_reason');
    if (!wp_next_scheduled('ghkale_https_redirect_cron_check')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'ghkale_https_redirect_cron_check');
    }
    return array('ok' => true);
}

add_action('ghkale_https_redirect_cron_check', function () {
    if (!ghkale_hardening_is_enabled('https_redirect')) {
        return;
    }
    $check = ghkale_https_redirect_self_check();
    if (!$check['ok']) {
        ghkale_hardening_disable('https_redirect', 'ghkale_hardening_undo_https_redirect');
        update_option('ghkale_https_redirect_auto_disabled_reason', array(
            'error' => $check['error'],
            'time' => current_time('mysql'),
        ), false);
    }
});

/** Cron'u temizle -- önlem kapatılırken (elle veya otomatik) tekrar tekrar planlanmasın. */
function ghkale_hardening_undo_https_redirect() {
    $timestamp = wp_next_scheduled('ghkale_https_redirect_cron_check');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'ghkale_https_redirect_cron_check');
    }
}

add_action('template_redirect', function () {
    if (!ghkale_hardening_is_enabled('https_redirect')) {
        return;
    }
    if (is_ssl()) {
        return;
    }
    $host = isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : '';
    $uri = isset($_SERVER['REQUEST_URI']) ? wp_unslash($_SERVER['REQUEST_URI']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- passed unchanged to wp_safe_redirect(), which sanitizes the URL; sanitize_text_field() would strip percent-encoded characters
    $target = set_url_scheme('https://' . $host . $uri, 'https');
    wp_safe_redirect($target, 301);
    exit;
}, 5);
