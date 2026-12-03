<?php
/**
 * Sağlık sayfasına "IP Yasak Listesi -- Ayarlar" kartı: listele, ekle,
 * kaldır. Genel Aç/Kapat düğmesi ghkale_hardening_render_admin_section()
 * içinde otomatik listeleniyor.
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_ip_ban_add', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_ip_ban_add');
    $ip = isset($_POST['ghkale_ip']) ? sanitize_text_field(wp_unslash($_POST['ghkale_ip'])) : '';
    $result = ghkale_ip_ban_add($ip);
    if (!$result['ok']) {
        set_transient('ghkale_ip_ban_error_' . get_current_user_id(), $result['error'], 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=ip'));
    exit;
});

add_action('admin_post_ghkale_ip_ban_remove', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_ip_ban_remove');
    $ip = isset($_POST['ghkale_ip']) ? sanitize_text_field(wp_unslash($_POST['ghkale_ip'])) : '';
    if ($ip) {
        ghkale_ip_ban_remove($ip);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=ip'));
    exit;
});

function ghkale_ip_ban_render_admin_section() {
    $error = get_transient('ghkale_ip_ban_error_' . get_current_user_id());
    delete_transient('ghkale_ip_ban_error_' . get_current_user_id());
    ?>
    <h2>IP Yasak Listesi — Ayarlar</h2>
    <?php if ($error): ?>
        <div class="notice notice-error"><p><?php echo esc_html($error); ?></p></div>
    <?php endif; ?>
    <p>Sizin şu anki IP adresiniz: <code><?php echo esc_html(ghkale_ip_ban_current_ip()); ?></code> (bu adresi elle yasaklayamazsınız)</p>
    <p style="color:#555;font-size:0.88rem;max-width:75ch">Bir adres 30 gün içinde 3 ayrı kez giriş kilidine takılırsa Kale onu 7 gün engeller ve size e-posta gönderir. Süre dolunca engel kendiliğinden kalkar. Elle eklediğiniz adresler siz kaldırana kadar engelli kalır.</p>
    <table class="widefat striped" style="max-width:640px">
        <tbody>
        <?php foreach (ghkale_ip_ban_list() as $ip): ?>
            <tr>
                <td><?php echo esc_html($ip); ?></td>
                <td style="color:#555;font-size:0.85rem"><?php $ghkale_until = ghkale_ip_ban_expires($ip);
                    echo $ghkale_until ? esc_html('Otomatik · ' . wp_date('d.m.Y H:i', $ghkale_until) . ' tarihine kadar') : 'Elle eklendi · süresiz'; ?></td>
                <td style="width:100px">
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <?php wp_nonce_field('ghkale_ip_ban_remove'); ?>
                        <input type="hidden" name="action" value="ghkale_ip_ban_remove">
                        <input type="hidden" name="ghkale_ip" value="<?php echo esc_attr($ip); ?>">
                        <button type="submit" class="button button-small">Kaldır</button>
                    </form>
                </td>
            </tr>
        <?php endforeach; ?>
        <?php if (!ghkale_ip_ban_list()): ?>
            <tr><td colspan="3" style="color:#666">Yasaklı IP yok.</td></tr>
        <?php endif; ?>
        </tbody>
    </table>
    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:8px">
        <?php wp_nonce_field('ghkale_ip_ban_add'); ?>
        <input type="hidden" name="action" value="ghkale_ip_ban_add">
        <input type="text" name="ghkale_ip" placeholder="ör. 203.0.113.4" style="width:200px">
        <button type="submit" class="button">Yasakla</button>
    </form>
    <?php
}
