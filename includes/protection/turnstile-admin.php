<?php
/**
 * Koruma sayfasına "Cloudflare Turnstile" ayar kartı -- TOTP/Gizli Giriş
 * Adresi gibi gerçek kimlik-bilgisi gerektiren özellikler için ayrı bir
 * bölüm (genel Sertleştirme Anahtarları Aç/Kapat tablosuna SOKULMADI,
 * çünkü o tablo salt boolean toggle'lar için -- burada Site Key/Secret
 * Key/form seçimi gibi gerçek yapılandırma var).
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_turnstile_save', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_turnstile_save');

    $site_key = isset($_POST['ghkale_turnstile_site_key']) ? sanitize_text_field(wp_unslash($_POST['ghkale_turnstile_site_key'])) : '';
    $secret_key = isset($_POST['ghkale_turnstile_secret_key']) ? sanitize_text_field(wp_unslash($_POST['ghkale_turnstile_secret_key'])) : '';
    $forms = isset($_POST['ghkale_turnstile_forms']) ? array_map('sanitize_text_field', (array) wp_unslash($_POST['ghkale_turnstile_forms'])) : array();
    $forms = array_values(array_intersect($forms, array('login', 'comment', 'woocommerce_checkout')));

    update_option('ghkale_turnstile_site_key', $site_key, false);
    if ($secret_key !== '') {
        // Bos birakilirsa mevcut Secret Key KORUNUR -- her kaydetmede yeniden
        // girmeye zorlamak (write-only sifreli alan) yerine sadece degistirmek
        // isteyince doldurulmasi yeterli.
        update_option('ghkale_turnstile_secret_encrypted', ghkale_cf_encrypt($secret_key), false);
    }
    update_option('ghkale_turnstile_forms', $forms, false);

    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_turnstile_saved=1'));
    exit;
});

function ghkale_turnstile_render_admin_section() {
    $configured = ghkale_turnstile_configured();
    $forms = ghkale_turnstile_enabled_forms();
    $wc_active = class_exists('WooCommerce');
    ?>
    <h2>Cloudflare Turnstile (Bot Koruması)</h2>
    <p style="color:var(--gh-ink-secondary,#666)">
        reCAPTCHA yerine Cloudflare'in kendi (ücretsiz, gizlilik dostu) bot koruması. Site Key ve Secret Key'i
        <a href="https://dash.cloudflare.com/?to=/:account/turnstile" target="_blank" rel="noopener">Cloudflare Dashboard → Turnstile</a>'dan
        alıp aşağıya yapıştırın — Cloudflare Guard bağlantınızdan (zone token'ından) bağımsız, ayrı bir Cloudflare özelliğidir.
    </p>
    <?php ghkale_ui_overlap_warning(ghkale_overlapping_plugins('turnstile'), 'giriş/yorum formlarına bot doğrulaması ekliyor'); ?>
    <?php if (isset($_GET['ghkale_turnstile_saved'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
        <div class="notice notice-success"><p>Kaydedildi.</p></div>
    <?php endif; ?>
    <p>Durum: <?php echo $configured ? '<span class="gh-pill ok">Yapılandırıldı</span> ' : '<span class="gh-pill low">Yapılandırılmadı</span> '; ?></p>
    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
        <?php wp_nonce_field('ghkale_turnstile_save'); ?>
        <input type="hidden" name="action" value="ghkale_turnstile_save">
        <p>
            <label>Site Key<br>
                <input type="text" name="ghkale_turnstile_site_key" value="<?php echo esc_attr(ghkale_turnstile_site_key()); ?>" style="width:400px">
            </label>
        </p>
        <p>
            <label>Secret Key <?php if ($configured): ?><span style="color:var(--gh-ink-secondary,#666);font-weight:400">(değiştirmek istemiyorsanız boş bırakın)</span><?php endif; ?><br>
                <input type="password" name="ghkale_turnstile_secret_key" style="width:400px" autocomplete="off">
            </label>
        </p>
        <p>
            <label><input type="checkbox" name="ghkale_turnstile_forms[]" value="login" <?php checked(in_array('login', $forms, true)); ?>> Giriş Formu (wp-login.php)</label><br>
            <label><input type="checkbox" name="ghkale_turnstile_forms[]" value="comment" <?php checked(in_array('comment', $forms, true)); ?>> Yorum Formu</label><br>
            <?php if ($wc_active): ?>
            <label><input type="checkbox" name="ghkale_turnstile_forms[]" value="woocommerce_checkout" <?php checked(in_array('woocommerce_checkout', $forms, true)); ?>> WooCommerce Ödeme Formu</label>
            <?php endif; ?>
        </p>
        <button type="submit" class="button button-primary">Kaydet</button>
    </form>
    <?php
}
