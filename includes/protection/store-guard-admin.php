<?php
/**
 * Koruma > Mağaza sekmesi (yalnız WooCommerce etkinse görünür). Mantık
 * store-guard.php'de; burası ayar, durum ve elle fren düğmeleri.
 *
 * Metin ilkesi: her özellik tek cümle + somut örnekle kendini anlatır,
 * ayrıntı açılır bölümde (kullanıcı geri bildirimi: "özelliği bana
 * soruyorsam ekran eksik demektir").
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!function_exists('ghkale_ui_icon_kses_tags')) {
    /** Ortak izin listesi: includes/admin/ui.php ghkale_ui_kses_allowed(). */
    function ghkale_ui_icon_kses_tags() {
        return ghkale_ui_kses_allowed();
    }
}

function ghkale_sg_admin_redirect($args = array()) {
    wp_safe_redirect(add_query_arg($args, admin_url('admin.php?page=guvenhizi-protection&tab=magaza')));
    exit;
}

function ghkale_sg_admin_guard($action) {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer($action);
}

add_action('admin_post_ghkale_sg_toggle', function () {
    ghkale_sg_admin_guard('ghkale_sg_toggle');
    $key = isset($_POST['ghkale_key']) ? sanitize_key(wp_unslash($_POST['ghkale_key'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
    if (!in_array($key, array('brake', 'rate_limit', 'honeypot', 'store_api_block'), true)) {
        ghkale_sg_admin_redirect();
    }
    $s = ghkale_sg_settings();
    $s[$key] = !empty($_POST['ghkale_enable']) ? 1 : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
    if ($key === 'store_api_block' && $s[$key] && ghkale_sg_site_uses_block_checkout()) {
        $s[$key] = 0; // blok ödeme sayfası bu uca muhtaç
    }
    update_option('ghkale_store_guard', $s, false);
    ghkale_sg_admin_redirect(array('ghkale_sg_saved' => 1));
});

add_action('admin_post_ghkale_sg_recommended', function () {
    ghkale_sg_admin_guard('ghkale_sg_recommended');
    $s = ghkale_sg_settings();
    $s['brake'] = 1;
    $s['rate_limit'] = 1;
    $s['honeypot'] = 1;
    $s['store_api_block'] = ghkale_sg_store_api_block_safe() ? 1 : 0;
    update_option('ghkale_store_guard', $s, false);
    ghkale_sg_admin_redirect(array('ghkale_sg_saved' => 1));
});

add_action('admin_post_ghkale_sg_save', function () {
    ghkale_sg_admin_guard('ghkale_sg_save');
    $s = ghkale_sg_settings();
    $ints = array(
        'brake_window' => array(5, 120), 'brake_min_orders' => array(5, 500), 'brake_unpaid_pct' => array(50, 100),
        'brake_minutes' => array(10, 1440), 'ip_max' => array(2, 100), 'ip_window' => array(1, 120),
        'email_max' => array(1, 50), 'email_window' => array(5, 1440), 'min_seconds' => array(1, 30),
    );
    foreach ($ints as $k => $range) {
        if (isset($_POST[$k])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
            $s[$k] = max($range[0], min($range[1], (int) $_POST[$k])); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
        }
    }
    $s['brake_mode'] = (isset($_POST['brake_mode']) && $_POST['brake_mode'] === 'close') ? 'close' : 'challenge'; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
    $s['closed_message'] = isset($_POST['closed_message']) ? sanitize_text_field(wp_unslash($_POST['closed_message'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
    update_option('ghkale_store_guard', $s, false);
    ghkale_sg_admin_redirect(array('ghkale_sg_saved' => 1));
});

add_action('admin_post_ghkale_sg_stop', function () {
    ghkale_sg_admin_guard('ghkale_sg_stop');
    $minutes = isset($_POST['ghkale_minutes']) ? (int) $_POST['ghkale_minutes'] : 60; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
    if (!in_array($minutes, array(60, 360, 1440, 0), true)) {
        $minutes = 60;
    }
    ghkale_sg_brake_start($minutes, 'close', true);
    ghkale_sg_admin_redirect(array('ghkale_sg_stopped' => 1));
});

add_action('admin_post_ghkale_sg_resume', function () {
    ghkale_sg_admin_guard('ghkale_sg_resume');
    ghkale_sg_brake_stop();
    ghkale_sg_admin_redirect(array('ghkale_sg_resumed' => 1));
});

add_action('admin_post_ghkale_sg_clear_log', function () {
    ghkale_sg_admin_guard('ghkale_sg_clear_log');
    delete_option('ghkale_sg_log');
    delete_option('ghkale_sg_counts');
    ghkale_sg_admin_redirect();
});

/** Ödeme kapalıyken yöneticiye her wp-admin sayfasında hatırlatma (unutulmasın). */
add_action('admin_notices', function () {
    if (!current_user_can('manage_options') || !function_exists('ghkale_sg_brake_state')) {
        return;
    }
    $b = ghkale_sg_brake_state();
    if (!$b || (isset($_GET['page']) && $_GET['page'] === 'guvenhizi-protection')) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
        return;
    }
    $what = ghkale_sg_brake_wants_challenge() ? 'ödeme adımı robot doğrulaması istiyor' : 'online ödeme kapalı';
    echo '<div class="notice notice-warning"><p><strong>SiteHızı Kale:</strong> Mağaza freni devrede, ' . esc_html($what) . '. '
        . '<a href="' . esc_url(admin_url('admin.php?page=guvenhizi-protection&tab=magaza')) . '">Ayrıntı ve aç/kapat</a></p></div>';
});

function ghkale_sg_switch($key, $label, $enabled, $disabled = false) {
    ?>
    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="gh-switch-form">
        <?php wp_nonce_field('ghkale_sg_toggle'); ?>
        <input type="hidden" name="action" value="ghkale_sg_toggle">
        <input type="hidden" name="ghkale_key" value="<?php echo esc_attr($key); ?>">
        <input type="hidden" name="ghkale_enable" value="<?php echo $enabled ? '0' : '1'; ?>">
        <button type="submit" class="gh-switch<?php echo $enabled ? ' on' : ''; ?>" role="switch" aria-checked="<?php echo $enabled ? 'true' : 'false'; ?>" aria-label="<?php echo esc_attr($label . ($enabled ? ' — kapat' : ' — aç')); ?>"<?php disabled($disabled); ?>><span class="gh-knob"></span></button>
        <span class="gh-switch-label"><?php echo $enabled ? 'Açık' : 'Kapalı'; ?></span>
    </form>
    <?php
}

function ghkale_sg_render_admin_section() {
    $s = ghkale_sg_settings();
    $brake = ghkale_sg_brake_state();
    $ts_ok = function_exists('ghkale_turnstile_configured') && ghkale_turnstile_configured();
    $block_checkout = ghkale_sg_site_uses_block_checkout();
    $dependents = ghkale_sg_store_api_dependents();
    $day = ghkale_sg_count_since(DAY_IN_SECONDS);
    $week = ghkale_sg_count_since(7 * DAY_IN_SECONDS);
    $muted = 'color:var(--gh-ink-secondary)';
    ?>
    <h2>Mağaza Koruması</h2>
    <p style="<?php echo esc_attr($muted); ?>">Çalıntı kart denemelerini ve sahte siparişleri, sipariş daha açılmadan durdurur. Kart numarası ödeme sağlayıcınızın sayfasında girildiği için Kale kartı görmez; ama botun her denemesi önce burada bir sipariş açmak zorunda.</p>

    <?php if (isset($_GET['ghkale_sg_saved'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?><div class="notice notice-success"><p>Kaydedildi.</p></div><?php endif; ?>
    <?php if (isset($_GET['ghkale_sg_stopped'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?><div class="notice notice-warning"><p>Online ödeme durduruldu.</p></div><?php endif; ?>
    <?php if (isset($_GET['ghkale_sg_resumed'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?><div class="notice notice-success"><p>Ödeme yeniden açıldı.</p></div><?php endif; ?>

    <?php if ($brake): ?>
        <div style="background:var(--gh-danger-bg);color:var(--gh-danger-ink);border-radius:10px;padding:0.9rem 1rem;line-height:1.6;margin:0.8rem 0">
            <strong><?php echo ghkale_sg_brake_wants_challenge() ? 'Fren devrede: ödeme adımı her müşteriden robot doğrulaması istiyor.' : 'Fren devrede: online ödeme kapalı.'; ?></strong><br>
            <?php
            $st = $brake['stats'] ?? array();
            if (!empty($brake['manual'])) {
                echo esc_html('Elle durduruldu (' . $brake['who'] . ', ' . wp_date('d.m.Y H:i', $brake['since']) . ').');
            } elseif ($st) {
                echo esc_html(sprintf('%s: son %d dakikada %d sipariş açıldı, %d tanesi ödenmedi.', wp_date('d.m.Y H:i', $brake['since']), $st['window'], $st['total'], $st['unpaid']));
            }
            echo ' ' . esc_html((int) $brake['until'] === PHP_INT_MAX ? 'Siz açana kadar sürer.' : 'Kendiliğinden açılış: ' . wp_date('d.m.Y H:i', $brake['until']) . '.');
            ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:.6rem">
                <?php wp_nonce_field('ghkale_sg_resume'); ?>
                <input type="hidden" name="action" value="ghkale_sg_resume">
                <button type="submit" class="button button-primary">Ödemeyi şimdi aç</button>
            </form>
        </div>
    <?php endif; ?>

    <div class="gh-tiles" style="margin:.8rem 0">
        <div class="gh-tile"><span class="gh-label">Son 24 saat</span><span class="big"><?php echo (int) $day['total']; ?> <small>deneme durduruldu</small></span></div>
        <div class="gh-tile"><span class="gh-label">Son 7 gün</span><span class="big"><?php echo (int) $week['total']; ?> <small>deneme durduruldu</small></span></div>
    </div>

    <?php if (!ghkale_sg_any_on()): ?>
        <p>Koruma şu an kapalı. Önerilen ayarlar küçük ve orta ölçekli mağazalarda gerçek müşteriye takılmayacak şekilde seçildi.</p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_sg_recommended'); ?>
            <input type="hidden" name="action" value="ghkale_sg_recommended">
            <button type="submit" class="button button-primary">Önerilen ayarlarla aç</button>
        </form>
    <?php endif; ?>

    <table class="widefat striped" style="margin-top:1rem">
        <thead><tr><th>Önlem</th><th>Ne yapar</th><th style="width:130px">Durum</th></tr></thead>
        <tbody>
        <tr>
            <td><strong>Otomatik fren</strong></td>
            <td>
                <details>
                    <summary class="gh-more"><?php echo esc_html(sprintf('Son %d dakikada en az %d sipariş açılmış ve ödenmeyenlerin oranı %%%d ya da üstündeyse ödeme adımını %d dakika kilitler, size e-posta gönderir.', $s['brake_window'], $s['brake_min_orders'], $s['brake_unpaid_pct'], $s['brake_minutes'])); ?></summary>
                    <p style="margin:.5rem 0 0;<?php echo esc_attr($muted); ?>">Kart deneme botları her seferinde başka IP adresi kullanır, tek tek IP sınırı onları durdurmaz. Fren mağazanın bütününe bakar: normal bir günde siparişlerin çoğu ödenir; saldırıda ise yüzlercesi açılıp hiçbiri ödenmez. Havale/EFT ile bekleyen siparişler ödenmemiş sayılmaz. Kilit süresi dolunca kendiliğinden açılır.</p>
                    <p style="margin:.5rem 0 0;<?php echo esc_attr($muted); ?>">Kilitliyken: <?php echo $s['brake_mode'] === 'challenge' ? ($ts_ok ? 'müşteriden robot doğrulaması (Turnstile) istenir; gerçek müşteri sipariş verebilir.' : 'Turnstile kurulu olmadığı için ödeme tamamen kapanır. Kimlik Doğrulama sekmesinden Turnstile anahtarlarını girerseniz müşteri doğrulamayla geçebilir.') : 'online ödeme tamamen kapanır, müşteriye mesajınız gösterilir.'; ?> Yöneticiler ve daha önce ödeme yapmış giriş yapmış müşteriler etkilenmez.</p>
                </details>
            </td>
            <td><?php ghkale_sg_switch('brake', 'Otomatik fren', !empty($s['brake'])); ?></td>
        </tr>
        <tr>
            <td><strong>Sipariş hız sınırı</strong></td>
            <td>
                <details>
                    <summary class="gh-more"><?php echo esc_html(sprintf('Aynı IP adresine %d dakikada en fazla %d sipariş denemesi, aynı e-postaya %d dakikada en fazla %d sipariş izni verir; fazlası durdurulur.', $s['ip_window'], $s['ip_max'], $s['email_window'], $s['email_max'])); ?></summary>
                    <p style="margin:.5rem 0 0;<?php echo esc_attr($muted); ?>">Kartı reddedilen gerçek bir müşteri birkaç kez dener; sınır bunun üstünde tutuldu. Aynı IP'yi paylaşan mobil hat kullanıcıları için de aynı nedenle düşük değil.</p>
                </details>
            </td>
            <td><?php ghkale_sg_switch('rate_limit', 'Sipariş hız sınırı', !empty($s['rate_limit'])); ?></td>
        </tr>
        <tr>
            <td><strong>Bot tuzağı</strong></td>
            <td>
                <details>
                    <summary class="gh-more"><?php echo esc_html(sprintf('Ödeme formuna görünmez bir alan ve süre kontrolü ekler: form açıldıktan sonra %d saniye dolmadan gönderilirse ya da gizli alan doldurulmuşsa istek reddedilir.', $s['min_seconds'])); ?></summary>
                    <p style="margin:.5rem 0 0;<?php echo esc_attr($muted); ?>">Müşteri hiçbir şey görmez. Ad, adres ve e-postayı yazmak bir insanın birkaç saniyesini alır; bot ise formu açtığı anda gönderir. Formu hiç açmadan doğrudan gönderilen istekler de bu yüzden reddedilir.</p>
                    <?php if ($block_checkout && $dependents): ?>
                    <p style="background:var(--gh-warn-bg);color:var(--gh-warn-ink);border-radius:8px;padding:.5rem .75rem;margin:.5rem 0 0">Siteniz blok ödeme sayfası kullanıyor ve <strong><?php echo esc_html(implode(', ', $dependents)); ?></strong> etkin. Bu eklentinin düğmeleri (ör. Apple Pay) siparişi doğrudan gönderdiği için bot tuzağı ve robot doğrulaması bu sitede uygulanmıyor; hız sınırı ve fren çalışıyor.</p>
                    <?php endif; ?>
                </details>
            </td>
            <td><?php ghkale_sg_switch('honeypot', 'Bot tuzağı', !empty($s['honeypot'])); ?></td>
        </tr>
        <tr>
            <td><strong>Arka kapı ödeme adresi</strong></td>
            <td>
                <?php if ($block_checkout): ?>
                    Siteniz blok ödeme sayfası kullanıyor; bu sayfa <code>/wp-json/wc/store/v1/checkout</code> adresiyle çalıştığı için kapatılamaz. Bot tuzağı, robot doğrulaması, hız sınırı ve fren bu adreste de çalışır.
                <?php else: ?>
                <details>
                    <summary class="gh-more">Siteniz klasik ödeme sayfası kullanıyor. WooCommerce yine de ikinci bir ödeme adresini açık tutar; bot formu hiç açmadan sipariş verebilir. Bu ayar o adresi kapatır.</summary>
                    <p style="margin:.5rem 0 0;<?php echo esc_attr($muted); ?>">Adres: <code>/wp-json/wc/store/v1/checkout</code>. Sitenizin ödeme sayfası bu adresi kullanmıyor, kapatmak müşteriyi etkilemez. Ödeme sayfasındaki doğrulama ve bot tuzağı bu adreste çalışmadığı için açık kalırsa ikisi de atlanabilir.</p>
                </details>
                <?php if ($dependents): ?>
                    <p style="background:var(--gh-warn-bg);color:var(--gh-warn-ink);border-radius:8px;padding:.5rem .75rem;margin:.5rem 0 0"><strong><?php echo esc_html(implode(', ', $dependents)); ?></strong> bu adresi kullanıyor olabilir (ör. ürün sayfasındaki Apple Pay / Google Pay düğmeleri ya da mobil uygulama). Kapatırsanız o düğmeleri deneyin.</p>
                <?php endif; ?>
                <?php endif; ?>
            </td>
            <td><?php ghkale_sg_switch('store_api_block', 'Arka kapı ödeme adresi', !empty($s['store_api_block']) && !$block_checkout, $block_checkout); ?></td>
        </tr>
        </tbody>
    </table>

    <details class="gh-disc" style="margin-top:1rem">
        <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_icon_kses_tags()); ?> Eşikleri ve müşteri mesajını değiştir</summary>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:.6rem">
            <?php wp_nonce_field('ghkale_sg_save'); ?>
            <input type="hidden" name="action" value="ghkale_sg_save">
            <p><strong>Otomatik fren</strong><br>
                Son <input type="number" name="brake_window" value="<?php echo (int) $s['brake_window']; ?>" min="5" max="120" style="width:70px"> dakikada en az
                <input type="number" name="brake_min_orders" value="<?php echo (int) $s['brake_min_orders']; ?>" min="5" max="500" style="width:70px"> sipariş açılır ve en az
                %<input type="number" name="brake_unpaid_pct" value="<?php echo (int) $s['brake_unpaid_pct']; ?>" min="50" max="100" style="width:70px"> ödenmezse
                <input type="number" name="brake_minutes" value="<?php echo (int) $s['brake_minutes']; ?>" min="10" max="1440" style="width:80px"> dakika kilitle.
            </p>
            <p>Kilitliyken:
                <label><input type="radio" name="brake_mode" value="challenge" <?php checked($s['brake_mode'], 'challenge'); ?>> Robot doğrulaması iste<?php echo $ts_ok ? ' (önerilen)' : ' (Turnstile kurulu değil, kurulana kadar ödeme kapanır)'; ?></label><br>
                <label style="margin-left:5.2rem"><input type="radio" name="brake_mode" value="close" <?php checked($s['brake_mode'], 'close'); ?>> Online ödemeyi tamamen kapat</label>
            </p>
            <p><strong>Sipariş hız sınırı</strong><br>
                Aynı IP: <input type="number" name="ip_window" value="<?php echo (int) $s['ip_window']; ?>" min="1" max="120" style="width:70px"> dakikada en fazla
                <input type="number" name="ip_max" value="<?php echo (int) $s['ip_max']; ?>" min="2" max="100" style="width:70px"> deneme.
                Aynı e-posta: <input type="number" name="email_window" value="<?php echo (int) $s['email_window']; ?>" min="5" max="1440" style="width:80px"> dakikada en fazla
                <input type="number" name="email_max" value="<?php echo (int) $s['email_max']; ?>" min="1" max="50" style="width:70px"> sipariş.
            </p>
            <p><strong>Bot tuzağı</strong><br>
                Form en az <input type="number" name="min_seconds" value="<?php echo (int) $s['min_seconds']; ?>" min="1" max="30" style="width:70px"> saniye açık kalmalı.
            </p>
            <p><label><strong>Ödeme kapalıyken müşteriye gösterilecek mesaj</strong><br>
                <input type="text" name="closed_message" value="<?php echo esc_attr($s['closed_message']); ?>" placeholder="<?php echo esc_attr(ghkale_sg_closed_message()); ?>" style="width:600px;max-width:100%"></label><br>
                <span style="<?php echo esc_attr($muted); ?>">Telefon numaranızı ya da WhatsApp hattınızı eklemeniz iyi olur.</span>
            </p>
            <button type="submit" class="button">Kaydet</button>
        </form>
    </details>

    <?php if (!$brake): ?>
    <details class="gh-disc" style="margin-top:.6rem">
        <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_icon_kses_tags()); ?> Online ödemeyi elle durdur</summary>
        <p style="<?php echo esc_attr($muted); ?>">Saldırı sürüyorsa ve beklemek istemiyorsanız. Ürünler görünmeye devam eder, yalnız sipariş tamamlanamaz; müşteriye yukarıdaki mesaj gösterilir.</p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_sg_stop'); ?>
            <input type="hidden" name="action" value="ghkale_sg_stop">
            <select name="ghkale_minutes">
                <option value="60">1 saat</option>
                <option value="360">6 saat</option>
                <option value="1440">24 saat</option>
                <option value="0">Ben açana kadar</option>
            </select>
            <button type="submit" class="button">Ödemeyi durdur</button>
        </form>
    </details>
    <?php endif; ?>

    <?php ghkale_sg_clean_render_section(); ?>

    <?php $log = array_reverse((array) get_option('ghkale_sg_log', array())); if ($log): ?>
    <details class="gh-disc" style="margin-top:.6rem">
        <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_icon_kses_tags()); ?> Son durdurulan denemeler (<?php echo count($log); ?>)</summary>
        <?php if ($day['by']): ?>
            <p style="<?php echo esc_attr($muted); ?>">Son 24 saat: <?php echo esc_html(implode(' · ', array_map(function ($r, $n) { return ghkale_sg_reason_label($r) . ' ' . $n; }, array_keys($day['by']), $day['by']))); ?></p>
        <?php endif; ?>
        <table class="widefat striped">
            <thead><tr><th>Zaman</th><th>Neden</th><th>IP</th><th>E-posta</th><th>Yol</th></tr></thead>
            <tbody>
            <?php foreach (array_slice($log, 0, 50) as $e): ?>
                <tr>
                    <td><?php echo esc_html(wp_date('d.m H:i:s', $e['t'])); ?></td>
                    <td><?php echo esc_html(ghkale_sg_reason_label($e['r'])); ?></td>
                    <td><code><?php echo esc_html($e['ip']); ?></code></td>
                    <td><?php echo esc_html($e['e']); ?></td>
                    <td><?php echo esc_html($e['p'] === 'store-api' ? 'Arka kapı adresi' : 'Ödeme sayfası'); ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:.5rem">
            <?php wp_nonce_field('ghkale_sg_clear_log'); ?>
            <input type="hidden" name="action" value="ghkale_sg_clear_log">
            <button type="submit" class="button">Kaydı temizle</button>
        </form>
    </details>
    <?php endif; ?>

    <p style="margin-top:1rem;<?php echo esc_attr($muted); ?>">Kale'nin yapamadığı: 3D Secure zorunluluğu ve kart başına deneme sınırı ödeme sağlayıcınızın (iyzico, PayTR vb.) tarafında açılır. Saldırı yaşarsanız onlara da haber verin.</p>
    <?php
}
