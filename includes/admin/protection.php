<?php
/**
 * Koruma sayfası — 7 aktif koruma bölümünü tek yerde toplar. Bu bölümler
 * (ghkale_*_render_admin_section) daha önce yazılmış/test edilmişti ama hepsi
 * Sağlık sayfasına sıkışmıştı (19 sağlık maddesi + yönetici araçlarıyla
 * aynı sayfada); burada kendi mantıksal grubuna taşındı, mantık DEĞİŞMEDİ.
 *
 * 2026-08-30: kullanıcı "sayfa karışık, odaklanamadım" dedi (7 kart art
 * arda, hepsi aynı görsel ağırlıkta -- WiseCP'nin Hesap Ayarları sayfası
 * referans alınarak 4 sekmeye ayrıldı, fonksiyona ait render mantığı
 * DEĞİŞMEDİ, sadece hangi sekmede göründüğü değişti). Sekme durumu ?tab=
 * GET parametresiyle tutuluyor (analiz.sitehizi.com/hesap.php'deki aynı
 * desen) -- her admin_post handler'ı kendi sekmesine geri yönlendirecek
 * şekilde ayrıca güncellendi (hardening-admin.php, totp-admin.php,
 * turnstile-admin.php, ip-blacklist-admin.php, hidden-login-admin.php,
 * rescue-admin.php, admin-page.php) -- aksi halde her işlemden sonra
 * kullanıcı hep ilk sekmeye (Sertleştirme) atılırdı.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_protection_tabs() {
    $tabs = array(
        'sertlestirme' => 'Sertleştirme',
        'kimlik' => 'Kimlik Doğrulama',
        'ip' => 'IP Yasak Listesi',
    );
    // Mağaza sekmesi yalnız WooCommerce etkinse (bkz. store-guard.php).
    if (class_exists('WooCommerce')) {
        $tabs['magaza'] = 'Mağaza';
    }
    $tabs['bakim'] = 'Bakım';
    return $tabs;
}

function ghkale_protection_active_tab() {
    $tab = isset($_GET['tab']) ? sanitize_key($_GET['tab']) : 'sertlestirme'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter
    return array_key_exists($tab, ghkale_protection_tabs()) ? $tab : 'sertlestirme';
}

function ghkale_render_protection_page() {
    $active_tab = ghkale_protection_active_tab();
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-protection'); ?>

        <?php $ghkale_origin = ghkale_cf_connected() && !ghkale_cf_token_broken() ? ghkale_cf_last_origin_check() : null; ?>
        <?php if ($ghkale_origin && $ghkale_origin['good'] === false): ?>
            <div class="notice notice-error">
                <p><strong>Cloudflare Guard:</strong> Sunucunuzun gerçek IP adresine Cloudflare atlanarak erişilebiliyor; aşağıdaki önlemler bu yoldan aşılabilir.
                    <a href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-cloudflare')); ?>">Cloudflare sayfasına git</a></p>
            </div>
        <?php endif; ?>

        <div class="gh-tabs" role="navigation" aria-label="Koruma bölümleri">
            <?php foreach (ghkale_protection_tabs() as $key => $label): ?>
                <a href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-protection&tab=' . $key)); ?>" class="<?php echo $active_tab === $key ? 'active' : ''; ?>"><?php echo esc_html($label); ?></a>
            <?php endforeach; ?>
        </div>

        <?php if ($active_tab === 'sertlestirme'): ?>
            <div class="card"><?php ghkale_hardening_render_admin_section(); ?></div>
            <div class="card"><?php ghkale_hsts_render_admin_section(); ?></div>
        <?php elseif ($active_tab === 'kimlik'): ?>
            <div class="card"><?php ghkale_totp_render_admin_section(); ?></div>
            <div class="card"><?php ghkale_turnstile_render_admin_section(); ?></div>
            <div class="card"><?php ghkale_hidden_login_render_admin_section(); ?></div>
        <?php elseif ($active_tab === 'ip'): ?>
            <div class="card"><?php ghkale_eg_render_admin_section(); ?></div>
            <div class="card"><?php ghkale_ip_ban_render_admin_section(); ?></div>
        <?php elseif ($active_tab === 'magaza'): ?>
            <div class="card"><?php ghkale_sg_render_admin_section(); ?></div>
        <?php elseif ($active_tab === 'bakim'): ?>
            <div class="card"><?php ghkale_notify_render_admin_section(); ?></div>
        <?php endif; ?>
    </div>
    <?php
}
