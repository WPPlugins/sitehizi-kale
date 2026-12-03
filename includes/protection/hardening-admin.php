<?php
/**
 * Sağlık sayfasına "Sertleştirme" kartı: kayıtlı her hardening anahtarı için
 * (bkz. ghkale_hardening_register()) tek bir Aç/Kapat düğmesi. Yeni bir önlem
 * eklendiğinde (2FA, gizli giriş, ...) sadece kendi dosyasında
 * ghkale_hardening_register() çağırması yeterli, bu arayüz otomatik listeler.
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_toggle_hardening', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_toggle_hardening');
    $key = isset($_POST['ghkale_key']) ? sanitize_key($_POST['ghkale_key']) : '';
    $enable = isset($_POST['ghkale_enable']) && $_POST['ghkale_enable'] === '1';
    $registered = ghkale_hardening_all_registered();
    if ($key && isset($registered[$key])) {
        if ($enable) {
            $try_enable = 'ghkale_hardening_try_enable_' . $key;
            if (function_exists($try_enable)) {
                $result = call_user_func($try_enable);
                if (!$result['ok']) {
                    set_transient('ghkale_hardening_enable_error_' . get_current_user_id(), $result['error'], 60);
                } elseif (!empty($result['warning'])) {
                    set_transient('ghkale_hardening_enable_warning_' . get_current_user_id(), $result['warning'], 60);
                }
            } else {
                ghkale_hardening_enable($key);
            }
        } else {
            $undo = 'ghkale_hardening_undo_' . $key;
            ghkale_hardening_disable($key, function_exists($undo) ? $undo : null);
        }
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=sertlestirme&ghkale_hardening_done=1'));
    exit;
});

function ghkale_hardening_render_admin_section() {
    $enable_error = get_transient('ghkale_hardening_enable_error_' . get_current_user_id());
    delete_transient('ghkale_hardening_enable_error_' . get_current_user_id());
    $enable_warning = get_transient('ghkale_hardening_enable_warning_' . get_current_user_id());
    delete_transient('ghkale_hardening_enable_warning_' . get_current_user_id());
    ?>
    <h2>Sertleştirme Anahtarları</h2>
    <p style="color:#666">Her önlem bağımsız açılıp kapatılabilir; kapatmak ilgili durumu (ör. IP kilitlerini) da temizler.</p>
    <?php if ($enable_error): ?>
        <div class="notice notice-error"><p><?php echo esc_html($enable_error); ?></p></div>
    <?php endif; ?>
    <?php if ($enable_warning): ?>
        <div class="notice notice-warning"><p><?php echo esc_html($enable_warning); ?></p></div>
    <?php endif; ?>
    <?php $auto_disabled = get_option('ghkale_https_redirect_auto_disabled_reason'); if ($auto_disabled): ?>
        <div class="notice notice-warning"><p><strong>HTTPS Yönlendirme otomatik olarak kapatıldı</strong> (<?php echo esc_html($auto_disabled['time']); ?>): <?php echo esc_html($auto_disabled['error']); ?> — sertifikanızı kontrol edip tekrar açabilirsiniz.</p></div>
    <?php endif; ?>
    <table class="widefat striped">
        <thead><tr><th>Önlem</th><th>Açıklama</th><th style="width:130px">Durum</th></tr></thead>
        <tbody>
        <?php foreach (ghkale_hardening_all_registered() as $key => $info): $enabled = ghkale_hardening_is_enabled($key);
            $desc = $info['description'];
            $first_sentence = preg_match('/^(.+?[.!?])(\s|$)/u', $desc, $m) ? $m[1] : $desc;
        ?>
            <tr>
                <td><strong><?php echo esc_html($info['label']); ?></strong></td>
                <td>
                    <?php if ($first_sentence !== $desc): ?>
                    <details>
                        <summary class="gh-more"><?php echo esc_html($first_sentence); ?></summary>
                        <p style="margin:.5rem 0 0;color:var(--gh-ink-secondary,#666)"><?php echo esc_html($desc); ?></p>
                    </details>
                    <?php else: ?>
                        <?php echo esc_html($desc); ?>
                    <?php endif; ?>
                </td>
                <td>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="gh-switch-form">
                        <?php wp_nonce_field('ghkale_toggle_hardening'); ?>
                        <input type="hidden" name="action" value="ghkale_toggle_hardening">
                        <input type="hidden" name="ghkale_key" value="<?php echo esc_attr($key); ?>">
                        <input type="hidden" name="ghkale_enable" value="<?php echo $enabled ? '0' : '1'; ?>">
                        <button type="submit" class="gh-switch<?php echo $enabled ? ' on' : ''; ?>" role="switch" aria-checked="<?php echo $enabled ? 'true' : 'false'; ?>" aria-label="<?php echo esc_attr($info['label'] . ($enabled ? ' — kapat' : ' — aç')); ?>"><span class="gh-knob"></span></button>
                        <span class="gh-switch-label"><?php echo $enabled ? 'Açık' : 'Kapalı'; ?></span>
                    </form>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php $hlog = array_reverse((array) get_option('ghkale_hardening_log', array())); if ($hlog): $reg = ghkale_hardening_all_registered(); ?>
    <details class="gh-disc" style="margin-top:.8rem">
        <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_kses_allowed()); ?> Son değişiklikler (<?php echo count($hlog); ?>)</summary>
        <ul class="gh-flist">
            <?php foreach (array_slice($hlog, 0, 30) as $e): ?>
            <li><span><?php echo esc_html(($reg[$e['key']]['label'] ?? $e['key']) . ' · ' . ($e['on'] ? 'açıldı' : 'kapatıldı')); ?></span><span style="color:var(--gh-ink-secondary)"><?php echo esc_html($e['who'] . ' · ' . wp_date('d.m.Y H:i', $e['t'])); ?></span></li>
            <?php endforeach; ?>
        </ul>
    </details>
    <?php endif; ?>
    <?php
}
