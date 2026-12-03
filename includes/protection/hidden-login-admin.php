<?php
/**
 * Sağlık sayfasına "Gizli Giriş Adresi" kartı: adresi göster, anahtarı
 * yenile, IP beyaz listesini yönet. Genel Aç/Kapat düğmesi zaten
 * ghkale_hardening_render_admin_section() içinde otomatik listeleniyor (bkz.
 * ghkale_hardening_register() çağrısı) -- bu kart sadece anahtar/liste
 * yönetimi için.
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_hidden_login_regenerate', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_hidden_login_regenerate');
    ghkale_hidden_login_regenerate_key();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_hl_regenerated=1'));
    exit;
});

add_action('admin_post_ghkale_hidden_login_add_ip', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_hidden_login_add_ip');
    $ip = isset($_POST['ghkale_ip']) ? sanitize_text_field(wp_unslash($_POST['ghkale_ip'])) : '';
    if ($ip) {
        ghkale_hidden_login_add_ip($ip);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik'));
    exit;
});

add_action('admin_post_ghkale_hidden_login_remove_ip', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_hidden_login_remove_ip');
    $ip = isset($_POST['ghkale_ip']) ? sanitize_text_field(wp_unslash($_POST['ghkale_ip'])) : '';
    if ($ip) {
        ghkale_hidden_login_remove_ip($ip);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik'));
    exit;
});

function ghkale_hidden_login_render_admin_section() {
    $enabled = ghkale_hardening_is_enabled('hidden_login');
    ?>
    <h2>Gizli Giriş Adresi — Ayarlar</h2>
    <?php if (isset($_GET['ghkale_hl_regenerated'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
        <div class="notice notice-success"><p>Anahtar yenilendi — eski bağlantı artık çalışmıyor.</p></div>
    <?php endif; ?>
    <?php if (!$enabled): ?>
        <p style="color:#666">Bu önlem kapalı (yukarıdaki Sertleştirme Anahtarları tablosundan açabilirsiniz). Kapalıyken wp-login.php ve wp-admin normal şekilde erişilebilir.</p>
    <?php else: ?>
        <p><strong>Giriş adresiniz</strong> (bu bağlantıyı kaydedin — oturumunuz kapandığında bu olmadan giremezsiniz):</p>
        <p><code style="font-size:13px;word-break:break-all"><?php echo esc_html(ghkale_hidden_login_url()); ?></code></p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('Anahtar yenilenecek, eski bağlantı ÇALIŞMAYACAK. Devam edilsin mi?');">
            <?php wp_nonce_field('ghkale_hidden_login_regenerate'); ?>
            <input type="hidden" name="action" value="ghkale_hidden_login_regenerate">
            <button type="submit" class="button">Anahtarı Yenile</button>
        </form>

        <p style="margin-top:16px"><strong>Kilitlenirseniz kurtarma yolu:</strong> Sunucuya SSH/FTP ya da hosting panelinin dosya yöneticisiyle bağlanıp wp-config.php dosyasına <code>define('KALE_GUVENLI_MOD', true);</code> satırını ekleyin. Gizli giriş adresi ve diğer giriş korumaları bu satırı silene kadar duraklar; panele girince satırı silin.</p>

        <h3>IP Beyaz Listesi</h3>
        <p style="color:#666">Bu IP'ler anahtar olmadan da erişebilir.</p>
        <table class="widefat striped" style="max-width:500px">
            <tbody>
            <?php foreach (ghkale_hidden_login_ip_whitelist() as $ip): ?>
                <tr>
                    <td><?php echo esc_html($ip); ?></td>
                    <td style="width:100px">
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                            <?php wp_nonce_field('ghkale_hidden_login_remove_ip'); ?>
                            <input type="hidden" name="action" value="ghkale_hidden_login_remove_ip">
                            <input type="hidden" name="ghkale_ip" value="<?php echo esc_attr($ip); ?>">
                            <button type="submit" class="button button-small">Kaldır</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:8px">
            <?php wp_nonce_field('ghkale_hidden_login_add_ip'); ?>
            <input type="hidden" name="action" value="ghkale_hidden_login_add_ip">
            <input type="text" name="ghkale_ip" placeholder="ör. 203.0.113.4" style="width:200px">
            <button type="submit" class="button">Ekle</button>
        </form>
    <?php endif; ?>
    <?php
}
