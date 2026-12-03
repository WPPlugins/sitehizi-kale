<?php
/**
 * Plugin Name: SiteHızı Kale
 * Plugin URI: https://sitehizi.com/wordpress-guvenlik-eklentisi/
 * Description: WordPress güvenliği: zararlı dosya taraması, giriş koruması ve iki adımlı doğrulama, sertleştirme ayarları, Cloudflare ayarlarının denetimi.
 * Version: 0.9.130
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Author: sitehizi.com
 * Author URI: https://sitehizi.com/
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Gerçek bug (2026-08-30 bulundu): admin varlık enqueue'unda $ver sabit
 * "1.1.0" olarak kodlanmıştı, eklenti sürümüne HİÇ bağlı değildi -- yani
 * shield-admin.css'e ne kadar değişiklik yapılırsa yapılsın, tarayıcı
 * (ve varsa sunucu tarafı sayfa önbelleği) sorgu string'i hiç değişmediği
 * için hep AYNI eski dosyayı önbellekten okuyordu. Artık tek doğruluk
 * kaynağı burası -- yukarıdaki başlık yorumundaki "Version:" ile senkron
 * tutulmalı, enqueue kodu artık bunu kullanıyor.
 */
define('GHKALE_SHIELD_VERSION', '0.9.130');
define('GHKALE_SHIELD_PLUGIN_FILE', __FILE__);


require_once __DIR__ . '/includes/fs.php'; // 0.9.115 dosya sistemi yardımcıları
require_once __DIR__ . '/includes/secrets.php'; // 0.9.111 bağlantı sırları şifreli
require_once __DIR__ . '/includes/bridge.php';
require_once __DIR__ . '/includes/notify.php';
require_once __DIR__ . '/includes/client-ip.php';
require_once __DIR__ . '/includes/ai-bots/ai-bots.php'; // 0.9.74 yapay zekâ botları
require_once __DIR__ . '/includes/ai-bots/ai-bots-admin.php';
require_once __DIR__ . '/includes/seo-fix.php'; // 0.9.75 SEO Onarım kanalı (0.9.76 başlık/para birimi/link)
require_once __DIR__ . '/includes/scan/schema.php';
require_once __DIR__ . '/includes/scan/checksums.php';
require_once __DIR__ . '/includes/scan/known_sources.php';
require_once __DIR__ . '/includes/scan/self-integrity.php'; // 0.9.118 kendi klasörü parmak izi
require_once __DIR__ . '/includes/scan/ignores.php';
require_once __DIR__ . '/includes/scan/leftovers.php';
require_once __DIR__ . '/includes/scan/plugin-age.php'; // 0.9.128 bakımı bırakılmış/kaldırılmış eklentiler
require_once __DIR__ . '/includes/scan/plugin-usage.php'; // 0.9.129 o eklentiler sitede nerede kullanılıyor
require_once __DIR__ . '/includes/scan/ssl-expiry.php'; // 0.9.130 SSL sertifikası bitiş uyarısı
require_once __DIR__ . '/includes/scan/recent-changes.php';
require_once __DIR__ . '/includes/scan/plugin-checksums.php';
require_once __DIR__ . '/includes/scan/image-scan.php';
require_once __DIR__ . '/includes/scan/baseline.php';
require_once __DIR__ . '/includes/scan/cve.php';
require_once __DIR__ . '/includes/scan/rules.php';
require_once __DIR__ . '/includes/scan/dbrules.php';
require_once __DIR__ . '/includes/scan/dbscan.php';
require_once __DIR__ . '/includes/scan/health.php';
require_once __DIR__ . '/includes/scan/smoketest.php';
require_once __DIR__ . '/includes/scan/explain.php';
require_once __DIR__ . '/includes/scan/explain-ui.php';
require_once __DIR__ . '/includes/remediation/permissions.php';
 require_once __DIR__ . '/includes/protection/hardening-core.php';
 require_once __DIR__ . '/includes/protection/bruteforce.php';
 require_once __DIR__ . '/includes/protection/hardening-admin.php';
 require_once __DIR__ . '/includes/protection/totp.php';
 require_once __DIR__ . '/includes/protection/totp-admin.php';
 require_once __DIR__ . '/includes/protection/hidden-login.php';
 require_once __DIR__ . '/includes/protection/hidden-login-admin.php';
 require_once __DIR__ . '/includes/protection/https-redirect.php';
 require_once __DIR__ . '/includes/protection/hsts.php';
 require_once __DIR__ . '/includes/protection/core-watch.php';
 require_once __DIR__ . '/includes/protection/ip-blacklist.php';
 require_once __DIR__ . '/includes/protection/ip-blacklist-admin.php';
 require_once __DIR__ . '/includes/protection/early-gate.php'; // 0.9.97 Tarama Botu Freni
 require_once __DIR__ . '/includes/protection/turnstile.php';
 require_once __DIR__ . '/includes/protection/turnstile-admin.php';
 require_once __DIR__ . '/includes/protection/store-guard.php';
 require_once __DIR__ . '/includes/protection/store-guard-admin.php';
 require_once __DIR__ . '/includes/protection/store-guard-cleanup.php';
 require_once __DIR__ . '/includes/protection/store-guard-blocks.php';
 require_once __DIR__ . '/includes/protection/hardening-bundle.php';
require_once __DIR__ . '/includes/protection/vuln-autopatch.php';
require_once __DIR__ . '/includes/protection/uploads-php.php';
require_once __DIR__ . '/includes/protection/admin-login-policy.php';
require_once __DIR__ . '/includes/protection/admin-watch.php';
require_once __DIR__ . '/includes/protection/settings-lock.php';
require_once __DIR__ . '/includes/protection/app-passwords.php';
require_once __DIR__ . '/includes/protection/plugin-watch.php';
require_once __DIR__ . '/includes/protection/verify-watch.php';
require_once __DIR__ . '/includes/protection/session-guard.php';
require_once __DIR__ . '/includes/protection/update-blockers.php';
require_once __DIR__ . '/includes/protection/notice-watch.php';
require_once __DIR__ . '/includes/protection/outbound-watch.php';
require_once __DIR__ . '/includes/scan/link-watch.php';
require_once __DIR__ . '/includes/admin/guarantee.php';
         require_once __DIR__ . '/includes/remediation/adminreset.php';
require_once __DIR__ . '/includes/scan/rules-channel.php';
require_once __DIR__ . '/includes/reputation.php';
require_once __DIR__ . '/includes/scan/scanner.php';
require_once __DIR__ . '/includes/scan/cli.php';
require_once __DIR__ . '/includes/admin/ui.php';
require_once __DIR__ . '/includes/admin/admin-page.php';
require_once __DIR__ . '/includes/admin/dashboard.php';
require_once __DIR__ . '/includes/admin/dashboard-widget.php';
require_once __DIR__ . '/includes/admin/protection.php';
require_once __DIR__ . '/includes/panel-updates.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-core.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-permissions.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-origin.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-email.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-onboard.php'; // 0.9.98 Cloudflare'e geçiş yardımcısı
require_once __DIR__ . '/includes/cloudflare/cloudflare-strict-check.php'; // 0.9.99 strict ön kontrolü
require_once __DIR__ . '/includes/cloudflare/cloudflare-cache-rules.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-country-gate.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-attack-mode.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-traffic.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-cli.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-audit.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-fix.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-ip-sync.php';
require_once __DIR__ . '/includes/cloudflare/cloudflare-admin.php';

function ghkale_shield_activate() {
    ghkale_bridge_install_table();
    ghkale_scan_install_tables();
    ghkale_cf_audit_install_table();
    ghkale_aib_install();
}
register_activation_hook(__FILE__, 'ghkale_shield_activate');

add_action('admin_menu', function () {
    add_menu_page(
        'SiteHızı Kale',
        'SiteHızı Kale',
        'manage_options',
        'guvenhizi-dashboard',
        'ghkale_render_dashboard_page',
        'dashicons-shield',
        80
    );
    add_submenu_page('guvenhizi-dashboard', 'Panel', 'Panel', 'manage_options', 'guvenhizi-dashboard', 'ghkale_render_dashboard_page');
    add_submenu_page('guvenhizi-dashboard', 'Tarama', 'Tarama', 'manage_options', 'guvenhizi-scan', 'ghkale_render_scan_page');
    add_submenu_page('guvenhizi-dashboard', 'Sağlık', 'Sağlık', 'manage_options', 'guvenhizi-health', 'ghkale_render_health_page');
    add_submenu_page('guvenhizi-dashboard', 'Koruma', 'Koruma', 'manage_options', 'guvenhizi-protection', 'ghkale_render_protection_page');
    add_submenu_page('guvenhizi-dashboard', 'Cloudflare', 'Cloudflare', 'manage_options', 'guvenhizi-cloudflare', 'ghkale_render_cloudflare_page');
    add_submenu_page('guvenhizi-dashboard', 'Yapay zekâ botları', 'Yapay zekâ botları', 'manage_options', 'guvenhizi-ai-bots', 'ghkale_render_ai_bots_page');
    add_submenu_page('guvenhizi-dashboard', 'Bağlantı', 'Bağlantı', 'manage_options', 'guvenhizi-bridge', 'ghkale_render_settings_page');
});

/** Kale'nin kendi sayfalarında (Panel/Tarama/Sağlık/Koruma/Bağlantı) tasarım sistemi + yerel yazı tipleri. */
add_action('admin_enqueue_scripts', function ($hook_suffix) {
    if (strpos($hook_suffix, 'guvenhizi') === false) {
        return;
    }
    $ver = GHKALE_SHIELD_VERSION;
    wp_enqueue_style('ghkale-shield-fonts', plugins_url('assets/fonts/shield-fonts.css', __FILE__), array(), $ver);
    wp_enqueue_style('ghkale-shield-admin', plugins_url('assets/shield-admin.css', __FILE__), array('ghkale-shield-fonts'), $ver);
    wp_enqueue_script('ghkale-admin', plugins_url('assets/kale-admin.js', __FILE__), array(), $ver, true);
});

add_action('admin_post_ghkale_generate_secret', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_generate_secret');
    $hook_url = isset($_POST['ghkale_hook_url']) ? esc_url_raw(wp_unslash($_POST['ghkale_hook_url'])) : '';
    if (stripos($hook_url, 'https://') !== 0) {
        wp_safe_redirect(add_query_arg('ghkale_bridge_err', 'https', admin_url('admin.php?page=guvenhizi-bridge')));
        exit;
    }
    ghkale_bridge_generate_secret($hook_url);
    // Anahtar yalnız bir kez gösterilir: adresteki parametre değil, bu
    // kullanıcıya özel 10 dakikalık tek kullanımlık işaret belirler.
    set_transient('ghkale_bridge_reveal_' . get_current_user_id(), 1, 10 * MINUTE_IN_SECONDS);
    wp_safe_redirect(add_query_arg('ghkale_generated', '1', admin_url('admin.php?page=guvenhizi-bridge')));
    exit;
});

add_action('admin_post_ghkale_disconnect', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_disconnect');
    ghkale_bridge_disconnect();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge'));
    exit;
});


add_action('admin_post_ghkale_save_rules_channel', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_save_rules_channel');
    $url = isset($_POST['ghkale_rules_url']) ? esc_url_raw(wp_unslash($_POST['ghkale_rules_url'])) : '';
    ghkale_rules_channel_set($url); // 0.9.114: anahtar gerekmez, imza Ed25519 açık anahtarıyla doğrulanır
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge'));
    exit;
});

add_action('admin_post_ghkale_fetch_rules_channel', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_fetch_rules_channel');
    $result = ghkale_rules_channel_fetch();
    $arg = $result['ok'] ? array('ghkale_rules_fetch_ok' => '1') : array('ghkale_rules_fetch_error' => rawurlencode($result['error']));
    wp_safe_redirect(add_query_arg($arg, admin_url('admin.php?page=guvenhizi-bridge')));
    exit;
});

add_action('admin_post_ghkale_disconnect_rules_channel', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_disconnect_rules_channel');
    ghkale_rules_channel_disconnect();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge'));
    exit;
});





add_action('admin_post_ghkale_panel_save_token', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_panel_save_token');
    $token = isset($_POST['ghkale_panel_site_token']) ? sanitize_text_field(wp_unslash($_POST['ghkale_panel_site_token'])) : '';
    ghkale_panel_configure_site_token($token);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge&ghkale_panel_saved=1'));
    exit;
});

add_action('admin_post_ghkale_panel_disconnect', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_panel_disconnect');
    ghkale_panel_disconnect();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-bridge'));
    exit;
});

add_action('admin_post_ghkale_panel_checkin_now', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_panel_checkin_now');
    $result = ghkale_panel_checkin();
    $arg = $result['ok'] ? array('ghkale_panel_checkin_ok' => '1') : array('ghkale_panel_checkin_error' => rawurlencode($result['error']));
    wp_safe_redirect(add_query_arg($arg, admin_url('admin.php?page=guvenhizi-bridge')));
    exit;
});


function ghkale_render_settings_page() {
    $secret = ghkale_bridge_secret();
    $hook_url = ghkale_bridge_hook_url();
    $connected_since = get_option('ghkale_bridge_connected_since', 0);
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-bridge'); ?>

        <?php
        $chev = ghkale_ui_icon('chev', 14);
        $panel_connected = ghkale_panel_connected();
        ?>

        <details class="gh-disc">
            <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Gelişmiş ayarlar</summary>


        <section class="card">
            <h2>SiteHızı paneli bağlantısı</h2>
        <p>İsteğe bağlı. SiteHızı panelinde üretilen site_token'ı yapıştırırsanız site panele bağlanır ve panelin dış kontrolleri (alan adı itibarı, bağlantı izleme) bu site için çalışır. Bağlamazsanız eklentinin bütün özellikleri yine çalışır.</p>
        <?php if (isset($_GET['ghkale_panel_checkin_ok'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-success"><p>Panele bildirildi.</p></div>
        <?php elseif (isset($_GET['ghkale_panel_checkin_error'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-error"><p><?php echo esc_html(urldecode(sanitize_text_field(wp_unslash($_GET['ghkale_panel_checkin_error'])))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?></p></div>
        <?php endif; ?>
        <?php if ($panel_connected): ?>
            <p><span class="gh-pill ok">Bağlı</span></p>
            <div class="gh-actions">
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('ghkale_panel_checkin_now'); ?>
                    <input type="hidden" name="action" value="ghkale_panel_checkin_now">
                    <button type="submit" class="button">Şimdi bildir</button>
                </form>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('ghkale_panel_disconnect'); ?>
                    <input type="hidden" name="action" value="ghkale_panel_disconnect">
                    <button type="submit" class="button">Bağlantıyı kaldır</button>
                </form>
            </div>
        <?php else: ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('ghkale_panel_save_token'); ?>
                <input type="hidden" name="action" value="ghkale_panel_save_token">
                <p>
                    <label>site_token<br>
                        <input type="text" name="ghkale_panel_site_token" style="width:400px;max-width:100%" required placeholder="sm_live_...">
                    </label>
                </p>
                <button type="submit" class="button">Kaydet</button>
            </form>
        <?php endif; ?>
        </section>

        <?php if (isset($_GET['ghkale_bridge_err']) && $_GET['ghkale_bridge_err'] === 'https'): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-error"><p>Adres <code>https://</code> ile başlamalı. Bu bağlantıdan site verisi geçtiği için şifresiz (http) adres kabul edilmiyor.</p></div>
        <?php endif; ?>
        <section class="card">
            <h2>Analiz Aracı Bağlantısı</h2>
        <?php if ($secret): ?>
            <p>Bağlı — <?php echo esc_html(date_i18n('d.m.Y H:i', $connected_since)); ?> tarihinden beri.</p>
            <p>Bildirim URL: <code><?php echo esc_html($hook_url); ?></code></p>
            <?php if (isset($_GET['ghkale_generated']) && get_transient('ghkale_bridge_reveal_' . get_current_user_id())): delete_transient('ghkale_bridge_reveal_' . get_current_user_id()); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
                <div class="notice notice-success">
                    <p><strong>Bu anahtarı şimdi kopyalayıp monitor.php üzerindeki site bağlama ekranına yapıştırın — bir daha gösterilmeyecek:</strong></p>
                    <p><code><?php echo esc_html($secret); ?></code></p>
                </div>
            <?php endif; ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('ghkale_disconnect'); ?>
                <input type="hidden" name="action" value="ghkale_disconnect">
                <button type="submit" class="button">Bağlantıyı Kaldır</button>
            </form>
        <?php else: ?>
            <p>Henüz bağlı değil.</p>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('ghkale_generate_secret'); ?>
                <input type="hidden" name="action" value="ghkale_generate_secret">
                <p>
                    <label>Analiz aracı bildirim URL'i<br>
                        <input type="url" name="ghkale_hook_url" style="width:400px" required
                               placeholder="https://analiz.sitehizi.com/api/v1/guvenhizi-hook">
                    </label>
                </p>
                <button type="submit" class="button button-primary">Bağlantı Anahtarı Oluştur</button>
            </form>
        <?php endif; ?>
        </section>

        <?php ghkale_seo_fix_render_card(); ?>


        <section class="card">
            <h2>Kural Kanalı (imzalı)</h2>
        <p>Uzaktan kural güncellemeleri için imzalı bir dağıtım kanalı. İmza tutmayan veya yapısal olarak geçersiz bir yanıt <strong>hiçbir koşulda uygulanmaz</strong> — gömülü varsayılan kurallar (şu an 45 kural) her zaman devrede kalır.</p>
        <?php if (isset($_GET['ghkale_rules_fetch_ok'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-success"><p>Kanal kontrol edildi ve kurallar güncellendi.</p></div>
        <?php elseif (isset($_GET['ghkale_rules_fetch_error'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-error"><p><?php echo esc_html(urldecode(sanitize_text_field(wp_unslash($_GET['ghkale_rules_fetch_error'])))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?></p></div>
        <?php endif; ?>
        <?php
        $channel_configured = ghkale_rules_channel_configured();
        $channel_meta = get_option('ghkale_rules_channel_meta');
        ?>
        <p>Durum: <?php echo $channel_configured ? '<span class="gh-pill ok">Yapılandırılmış</span> ' : '<span class="gh-pill low">Yapılandırılmamış</span>  (sadece gömülü kurallar kullanılıyor)'; ?></p>
        <?php if ($channel_meta): ?>
            <p>Son başarılı güncelleme: <strong><?php echo esc_html($channel_meta['fetched_at']); ?></strong> — <?php echo (int) $channel_meta['rule_count']; ?> kural (sürüm: <?php echo esc_html($channel_meta['version'] ?? '?'); ?>)</p>
        <?php endif; ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_save_rules_channel'); ?>
            <input type="hidden" name="action" value="ghkale_save_rules_channel">
            <p>
                <label>Kanal URL'i<br>
                    <input type="url" name="ghkale_rules_url" style="width:400px" value="<?php echo esc_attr(ghkale_rules_channel_url()); ?>" placeholder="https://server.sitehizi.com/guvenhizi-rules.json">
                </label>
            </p>
            <p style="color:#64748b;font-size:12px">Kural setleri sitehizi.com'un imzasıyla doğrulanır; anahtar girmeniz gerekmez. Yalnız https adresi kabul edilir.</p>
            <button type="submit" class="button button-primary">Kaydet</button>
        </form>
        <?php if ($channel_configured): ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:8px">
                <?php wp_nonce_field('ghkale_fetch_rules_channel'); ?>
                <input type="hidden" name="action" value="ghkale_fetch_rules_channel">
                <button type="submit" class="button">Şimdi Kontrol Et</button>
            </form>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:8px" onsubmit="return confirm('Kanal bağlantısı kaldırılacak, kayıtlı kanal kuralları silinecek. Devam edilsin mi?');">
                <?php wp_nonce_field('ghkale_disconnect_rules_channel'); ?>
                <input type="hidden" name="action" value="ghkale_disconnect_rules_channel">
                <button type="submit" class="button">Bağlantıyı Kaldır</button>
            </form>
        <?php endif; ?>
        </section>

        </details>

    </div>
    <?php
}
