<?php
/**
 * Cloudflare Guard — Bağlantı sayfasına eklenen bölüm (token girişi +
 * doğrulama). Aşama 1: sadece bağlanma/kopma, henüz denetim/otomatik
 * düzeltme yok (bkz. brief'in aşamalı teslim sırası).
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_cf_connect', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_connect');

    $token = isset($_POST['ghkale_cf_token']) ? trim(sanitize_text_field(wp_unslash($_POST['ghkale_cf_token']))) : '';
    $zone_id = isset($_POST['ghkale_cf_zone_id']) ? trim(sanitize_text_field(wp_unslash($_POST['ghkale_cf_zone_id']))) : '';

    if ($token === '') {
        set_transient('ghkale_cf_error_' . get_current_user_id(), 'Token boş olamaz.', 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
        exit;
    }

    if ($zone_id === '') {
        $suggested = ghkale_cf_suggest_zone($token);
        if ($suggested) {
            $zone_id = $suggested;
        }
    }

    $verify = ghkale_cf_verify_token($token, $zone_id);
    if (!$verify['ok']) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), $verify['error'], 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
        exit;
    }

    if (!ghkale_cf_set_connection($token, $zone_id)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), 'Token şifrelenip kaydedilemedi.', 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
        exit;
    }

    if (empty($verify['zone_checked'])) {
        set_transient('ghkale_cf_warning_' . get_current_user_id(), 'Bağlandı, ama Zone ID bulunamadı/doğrulanamadı — Cloudflare sayfası zone ayarlarını okuyamayabilir. Zone ID\'yi elle girip tekrar bağlanmayı deneyin.', 60);
    } else {
        // Eksik izinler en baştan görünsün: bağlantı yine kurulur, uyarı adlarıyla verilir.
        // Denetim izinleri de yoklar (ghkale_cf_check_permissions).
        ghkale_cf_run_audit();
        $perm_state = ghkale_cf_last_permissions();
        $missing = $perm_state ? ghkale_cf_missing_permission_labels($perm_state['result']) : array();
        if ($missing) {
            set_transient('ghkale_cf_warning_' . get_current_user_id(), 'Bağlandı, ama token\'da ' . count($missing) . ' izin eksik: ' . implode(', ', $missing) . '. Bunlar olmadan ilgili kontroller okunamaz; token\'ı Cloudflare\'de düzenleyip ekleyin, değeri değişmez.', 120);
        }
    }

    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare&ghkale_cf_connected=1'));
    exit;
});

add_action('admin_post_ghkale_cf_disconnect', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_disconnect');
    // Token silindikten sonra 24 saatlik otomatik kapatma Cloudflare'e ulaşamaz -- Saldırı Modu açıksa önce kapat.
    if (ghkale_cf_attack_mode_is_on()) {
        ghkale_cf_attack_mode_disable('bağlantı kesildi');
    }
    // Hazır (kapalı) kurallar Cloudflare'de kalır -- bağlantı olmadan da Cloudflare panelinden açılabilirler.
    delete_option('ghkale_cf_attack_mode_prepared');
    delete_transient('ghkale_cf_attack_live');
    delete_transient('ghkale_cf_traffic_summary');
    ghkale_cf_disconnect();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare&ghkale_cf_disconnected=1'));
    exit;
});

add_action('admin_post_ghkale_cf_run_audit', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_run_audit');
    $result = ghkale_cf_run_audit();
    if (is_wp_error($result)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), $result->get_error_message(), 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare&ghkale_cf_audited=1'));
    exit;
});

/** Aşama 3: [Düzelt] butonu — tek bir denetim satırını düzeltir, ardından o satırın gerçek durumunu görmek için denetimi yeniden çalıştırır. */
add_action('admin_post_ghkale_cf_fix', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    $check_key = isset($_POST['ghkale_cf_check']) ? sanitize_key($_POST['ghkale_cf_check']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by check_admin_referer() on the next line (the nonce action includes this key)
    check_admin_referer('ghkale_cf_fix_' . $check_key);

    // Ülke satırı ülke kodunu da aynı formda gönderir: önce kaydet, sonra kur.
    if ($check_key === 'country_gate' && isset($_POST['ghkale_cf_country'])
        && !ghkale_cf_country_gate_set_country(sanitize_text_field(wp_unslash($_POST['ghkale_cf_country'])))) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), 'Geçersiz ülke kodu — 2 harfli ISO kodu girin (ör. TR).', 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
        exit;
    }
    $result = ghkale_cf_apply_fix($check_key);
    if (is_wp_error($result)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), $result->get_error_message(), 60);
    } elseif (!empty($result['already_exists'])) {
        set_transient('ghkale_cf_notice_' . get_current_user_id(), 'Zaten mevcut bir kuralla eşleşiyordu, yeni bir kural oluşturulmadı.', 60);
    } else {
        set_transient('ghkale_cf_notice_' . get_current_user_id(), 'Düzeltildi.', 60);
    }

    if (ghkale_cf_connected() && !ghkale_cf_token_broken()) {
        ghkale_cf_run_audit();
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare&ghkale_cf_fixed=1'));
    exit;
});

/** Aşama 5: Origin IP taramasını manuel tetikler — normalde günlük cron'da çalışır, crt.sh yavaş olabileceği için ayrı buton. */
add_action('admin_post_ghkale_cf_run_origin_check', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_run_origin_check');
    $result = ghkale_cf_run_origin_check(true);
    if (is_wp_error($result)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), $result->get_error_message(), 60);
    }
    // Sayfa satırları son denetimin kopyasından okunuyor; yeni sonucun görünmesi için denetimi tazele.
    if (ghkale_cf_connected() && !ghkale_cf_token_broken()) {
        ghkale_cf_run_audit();
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare&ghkale_cf_origin_checked=1'));
    exit;
});

/** E-posta güvenliği (SPF/DKIM/DMARC) taramasını manuel tetikler — normalde günlük cron'da çalışır, DKIM'in birden fazla seçici denemesi yavaş olabileceği için ayrı buton. */
add_action('admin_post_ghkale_cf_run_email_check', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_run_email_check');
    $result = ghkale_cf_run_email_security_check();
    if (is_wp_error($result)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), $result->get_error_message(), 60);
    }
    // Sayfa satırları son denetimin kopyasından okunuyor; yeni sonucun görünmesi için denetimi tazele.
    if (ghkale_cf_connected() && !ghkale_cf_token_broken()) {
        ghkale_cf_run_audit();
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare&ghkale_cf_email_checked=1'));
    exit;
});

/** Ülke kodunu kaydeder. Kural zaten kuruluysa (Açık) yeni kodla otomatik günceller -- eskisi kalmasın diye. */
add_action('admin_post_ghkale_cf_country_gate_save', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_country_gate_save');
    $code = isset($_POST['ghkale_cf_country']) ? sanitize_text_field(wp_unslash($_POST['ghkale_cf_country'])) : '';
    if (!ghkale_cf_country_gate_set_country($code)) {
        set_transient('ghkale_cf_error_' . get_current_user_id(), 'Geçersiz ülke kodu — 2 harfli ISO kodu girin (ör. TR).', 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
        exit;
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if ($token && $zone_id && ghkale_cf_country_gate_status($token, $zone_id) === true) {
        ghkale_cf_country_gate_apply($token, $zone_id, ghkale_cf_country_gate_country());
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

add_action('admin_post_ghkale_cf_country_gate_remove', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_country_gate_remove');
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if ($token && $zone_id) {
        $r = ghkale_cf_country_gate_remove($token, $zone_id);
        if (!$r['ok']) {
            set_transient('ghkale_cf_error_' . get_current_user_id(), 'Kural kaldırılamadı: ' . $r['error'], 60);
        }
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

add_action('admin_post_ghkale_cf_attack_mode_on', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_attack_mode_on');
    $r = ghkale_cf_attack_mode_enable();
    $uid = get_current_user_id();
    if (!$r['ok']) {
        set_transient('ghkale_cf_error_' . $uid, 'Saldırı Modu açılamadı: ' . $r['error'], 60);
    } elseif (!$r['waf'] || !$r['cache']) {
        set_transient('ghkale_cf_error_' . $uid, 'Saldırı Modu kısmen açıldı — ayrıntı aşağıdaki Saldırı Modu bölümünde.', 60);
    } else {
        set_transient('ghkale_cf_notice_' . $uid, 'Saldırı Modu açıldı. 24 saat sonra kendiliğinden kapanacak.', 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

add_action('admin_post_ghkale_cf_attack_mode_off', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_attack_mode_off');
    $r = ghkale_cf_attack_mode_disable();
    $uid = get_current_user_id();
    if (!$r['ok']) {
        set_transient('ghkale_cf_error_' . $uid, 'Saldırı Modu kapatılamadı: ' . $r['error'], 60);
    } else {
        set_transient('ghkale_cf_notice_' . $uid, ghkale_cf_attack_is_prepared() ? 'Saldırı Modu kapatıldı; kurallar Cloudflare\'de hazır (kapalı) bekliyor.' : 'Saldırı Modu kapatıldı, kurallar Cloudflare\'den kaldırıldı.', 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

add_action('admin_post_ghkale_cf_attack_mode_prepare', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_attack_mode_prepare');
    $r = ghkale_cf_attack_mode_prepare();
    $uid = get_current_user_id();
    if (!$r['ok']) {
        set_transient('ghkale_cf_error_' . $uid, 'Hazırlanamadı: ' . $r['error'], 60);
    } else {
        set_transient('ghkale_cf_notice_' . $uid, 'Saldırı Modu hazır: kurallar Cloudflare\'e kapalı olarak kuruldu.', 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

add_action('admin_post_ghkale_cf_attack_mode_unprepare', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_attack_mode_unprepare');
    $r = ghkale_cf_attack_mode_unprepare();
    $uid = get_current_user_id();
    if (!$r['ok']) {
        set_transient('ghkale_cf_error_' . $uid, 'Hazırlık kaldırılamadı: ' . $r['error'], 60);
    } else {
        set_transient('ghkale_cf_notice_' . $uid, 'Hazır kurallar Cloudflare\'den kaldırıldı.', 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});

function ghkale_cf_status_class($good) {
    if ($good === null) {
        return 'unknown';
    }
    return $good ? 'good' : 'bad';
}

/** Bir denetim anahtarı otomatik düzeltmeyi destekliyor mu (info_only satırlar hariç). */
function ghkale_cf_fixable_keys() {
    return array('ssl', 'https_redirect', 'dev_mode', 'security_level', 'bot_fight_mode', 'login_rate_limit', 'xmlrpc_rate_limit', 'managed_waf', 'country_gate');
}

/** Denetim satırı okunamadı mı: ham değer null ya da good null. Okunamayan satır "eksik" sayılmaz. */
function ghkale_cf_check_unknown($c) {
    return (array_key_exists('raw', $c) && ($c['raw'] === null || $c['raw'] === 'unknown')) || $c['good'] === null;
}

/**
 * İsteğe bağlı ayarlar: kapalı olması eksik sayılmaz (rozet/özet saymaz).
 * Bot Mücadele Modu ücretsiz planda istisna tanımlanamadığı için uptime
 * izleme, ödeme bildirimleri, dış servisleri engelleyebilir -- her site
 * için doğru değil, karar kullanıcının.
 */
function ghkale_cf_optional_keys() {
    return array('bot_fight_mode');
}

function ghkale_cf_summary_counts($checks) {
    $good = 0; $bad = 0; $unknown = 0; $info = 0;
    foreach ($checks as $key => $c) {
        if (!empty($c['info_only'])) { $info++; continue; }
        if (ghkale_cf_check_unknown($c)) { $unknown++; }
        elseif ($c['good'] === true) { $good++; }
        elseif (in_array($key, ghkale_cf_optional_keys(), true)) { $info++; }
        else { $bad++; }
    }
    return array('good' => $good, 'bad' => $bad, 'unknown' => $unknown, 'info' => $info);
}

/**
 * Düzeltilebilir satırların sayfadaki dili: başlık, neden önemli, önerilen
 * değer. Denetimin kendi label/desc'i teknik kalıyor (CLI ve geçmiş kayıtlar
 * onu kullanıyor), sayfa bunu gösteriyor.
 */
function ghkale_cf_fix_meta() {
    return array(
        'ssl' => array('SSL/TLS modu', 'Cloudflare ile sunucu arasındaki sertifika doğrulanmıyor; araya girilebilir.', 'Full (strict)'),
        'https_redirect' => array('Her isteği HTTPS\'e yönlendir', 'http:// ile gelen ziyaretçi şifresiz sayfa görebilir.', 'Açık'),
        'dev_mode' => array('Geliştirici modu', 'Açık kaldıkça Cloudflare önbelleği devre dışı kalır.', 'Kapalı'),
        'security_level' => array('Güvenlik seviyesi', 'Şüpheli IP\'lere doğrulama gösterme eşiği.', 'medium'),
        'bot_fight_mode' => array('Bot Mücadele Modu', 'Bilinen otomatik bot trafiği Cloudflare\'de durdurulur.', 'Açık'),
        'login_rate_limit' => array('Giriş sayfası hız sınırı', 'wp-login.php\'ye kısa sürede çok deneme yapan IP\'ler yavaşlatılır.', 'Kural ekle'),
        'xmlrpc_rate_limit' => array('XML-RPC hız sınırı', 'xmlrpc.php üzerinden toplu parola denemesi sınırlanır.', 'Kural ekle'),
        'managed_waf' => array('Hazır saldırı kuralları (Yönetilen WAF)', 'Bilinen saldırı kalıpları istek WordPress\'e ulaşmadan durur. Ücretsiz planda da var.', 'Açık'),
        'country_gate' => array('Yurt dışından girişe doğrulama', 'İzin verilen ülkeler dışından wp-admin ve giriş sayfasına gelen isteklere Cloudflare doğrulaması gösterilir. Doğru parolayı engellemez.', 'Açık'),
    );
}

/** Okunamayan satır için çoğunlukla eksik olan token izni. */
function ghkale_cf_unknown_permission($key) {
    $map = array(
        'ssl' => 'Zone Settings', 'https_redirect' => 'Zone Settings', 'dev_mode' => 'Zone Settings', 'security_level' => 'Zone Settings',
        'bot_fight_mode' => 'Bot Management: Edit',
        'login_rate_limit' => 'WAF: Edit', 'xmlrpc_rate_limit' => 'WAF: Edit', 'managed_waf' => 'WAF: Edit', 'country_gate' => 'WAF: Edit',
        'dns_proxy' => 'DNS: Read',
    );
    return $map[$key] ?? null;
}

function ghkale_render_cloudflare_page() {
    $error = get_transient('ghkale_cf_error_' . get_current_user_id());
    delete_transient('ghkale_cf_error_' . get_current_user_id());
    $notice = get_transient('ghkale_cf_notice_' . get_current_user_id());
    delete_transient('ghkale_cf_notice_' . get_current_user_id());
    $connected = ghkale_cf_connected() && !ghkale_cf_token_broken();
    $chev = ghkale_ui_icon('chev', 14);
    $post = esc_url(admin_url('admin-post.php'));
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-cloudflare'); ?>

        <?php if (isset($_GET['ghkale_cf_audited'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-success"><p>Denetim tamamlandı.</p></div>
        <?php endif; ?>
        <?php if (isset($_GET['ghkale_cf_origin_checked'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-success"><p>Sunucu IP taraması tamamlandı.</p></div>
        <?php endif; ?>
        <?php if (isset($_GET['ghkale_cf_email_checked'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-success"><p>E-posta güvenliği taraması tamamlandı.</p></div>
        <?php endif; ?>
        <?php if ($notice): ?>
            <div class="notice notice-success"><p><?php echo esc_html($notice); ?></p></div>
        <?php endif; ?>
        <?php if ($error): ?>
            <div class="notice notice-error"><p><?php echo esc_html($error); ?></p></div>
        <?php endif; ?>

        <?php if (!$connected): ?>
            <?php ghkale_cf_onboard_render_status_card(); ?>
            <div class="card">
                <?php ghkale_cf_render_admin_section(); ?>
            </div>
            <div class="card">
                <h2>Bağlanınca Neler Denetlenir</h2>
                <ul style="list-style:disc;margin:0.75rem 0 0;padding-left:1.25rem;color:var(--gh-ink-secondary);font-size:0.85rem;line-height:1.75">
                    <li>SSL modu, HTTPS zorunluluğu, güvenlik seviyesi</li>
                    <li>Gerçek zamanlı Yönetilen WAF <span style="opacity:0.75">(ücretsiz planda dahi)</span></li>
                    <li>Giriş/XML-RPC hız sınırlaması, bot mücadelesi</li>
                    <li>DNS proxy ve origin IP sızıntı kontrolü</li>
                    <li>E-posta güvenliği (SPF/DKIM/DMARC) denetimi</li>
                </ul>
            </div>
        <?php else:
            $checks = ghkale_cf_last_audit();
            $last_run = ghkale_cf_last_audit_time();
            $fix_meta = ghkale_cf_fix_meta();
            $fixable_keys = ghkale_cf_fixable_keys();

            // Satırları kovalara ayır: düzeltilecek / okunamayan / elle bakılacak / iyi.
            $to_fix = $optional = $perm_unknown = $other_unknown = $manual = $fine = array();
            foreach ($checks as $key => $c) {
                if (ghkale_cf_check_unknown($c)) {
                    if (ghkale_cf_unknown_permission($key) && empty($c['note'])) {
                        $perm_unknown[$key] = $c;
                    } else {
                        $other_unknown[$key] = $c;
                    }
                } elseif ($c['good'] === true) {
                    $fine[$key] = $c;
                } elseif (!empty($c['strict_blocked'])) {
                    $manual[$key] = $c; // strict önce hazırlık ister (cloudflare-strict-check.php)
                } elseif (in_array($key, ghkale_cf_optional_keys(), true)) {
                    $optional[$key] = $c;
                } elseif (empty($c['info_only']) && in_array($key, $fixable_keys, true)) {
                    $to_fix[$key] = $c;
                } else {
                    $manual[$key] = $c;
                }
            }
            $unknown_n = count($perm_unknown) + count($other_unknown);
            $perm_state = ghkale_cf_last_permissions();
            $missing = $perm_state ? ghkale_cf_missing_permission_labels($perm_state['result']) : array();
        ?>

        <?php // Özet: tek cümle + tek ana eylem. ?>
        <div class="gh-card gh-verdict">
            <div class="gh-verdict-text">
                <p style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.45rem">
                    <span class="gh-pill ok">Cloudflare bağlı</span>
                    <span class="gh-pill low"><?php echo $last_run ? 'Son kontrol ' . esc_html(human_time_diff($last_run)) . ' önce' : 'Henüz kontrol edilmedi'; ?></span>
                </p>
                <h2><?php
                    if (!$checks) {
                        echo 'Ayarlar henüz denetlenmedi.';
                    } elseif ($to_fix) {
                        echo esc_html(count($to_fix) . ' ayar tek tıkla güçlendirilebilir.');
                    } else {
                        echo 'Önerilen ayarların hepsi uygulanmış.';
                    }
                    if ($unknown_n) {
                        echo ' ' . esc_html($unknown_n . ' kontrol okunamadı, nedenleri aşağıda.');
                    }
                ?></h2>
            </div>
            <form method="post" action="<?php echo esc_url($post); ?>">
                <?php wp_nonce_field('ghkale_cf_run_audit'); ?>
                <input type="hidden" name="action" value="ghkale_cf_run_audit">
                <button type="submit" class="button gh-b <?php echo $checks ? 'sec' : 'pri'; ?>">Şimdi kontrol et</button>
            </form>
        </div>

        <?php ghkale_cf_onboard_render_compare_card(); ?>

        <?php
        // Saldırı Modu: saldırı anında bu sayfayı açan kişi önce bunu arar.
        $prepared = ghkale_cf_attack_is_prepared();
        $live = null;
        if ($prepared || ghkale_cf_attack_mode_is_on()) {
            $live = ghkale_cf_attack_live_status();
            ghkale_cf_attack_mode_sync($live);
        }
        $attack = ghkale_cf_attack_mode_state();
        $prep_missing = $prepared && $live && ($live['waf'] === 'missing' || $live['cache'] === 'missing');
        ?>
        <div class="gh-block">
        <div class="gh-card">
            <?php if (!empty($attack['on_at'])): $left = max(0, $attack['on_at'] + GHKALE_CF_ATTACK_DURATION - time()); ?>
                <div class="gh-row">
                    <div class="gh-row-main">
                        <div class="gh-row-title"><h2 class="gh-h2">Saldırı Modu</h2><span class="gh-pill high">Açık</span></div>
                        <p><?php echo esc_html(wp_date('d.m.Y H:i', $attack['on_at'])); ?> tarihinden beri açık<?php echo ($attack['source'] ?? '') === 'cloudflare' ? ' (Cloudflare panelinden açıldı)' : ''; ?>. Yaklaşık <?php echo esc_html(ceil($left / HOUR_IN_SECONDS)); ?> saat sonra kendiliğinden kapanacak.</p>
                        <span class="gh-meta">Veri merkezi doğrulaması: <?php echo !empty($attack['waf']) ? 'açık' : esc_html('kapalı — ' . $attack['waf_error']); ?> · Ziyaretçi önbelleği: <?php echo !empty($attack['cache']) ? 'açık' : esc_html('kapalı — ' . $attack['cache_error']); ?></span>
                        <?php if (($attack['source'] ?? '') !== 'cloudflare' && empty($attack['server_ip'])): ?>
                            <p class="gh-c-warn">Sunucu IP'si bulunamadı, istisna eklenemedi: sunucunun kendine attığı istekler (wp-cron) doğrulamaya takılabilir.</p>
                        <?php endif; ?>
                    </div>
                    <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm(<?php echo esc_attr(wp_json_encode($prepared ? 'Saldırı Modu kapatılacak; kurallar Cloudflare\'de kapalı (hazır) olarak kalacak. Devam edilsin mi?' : 'Saldırı Modu kapatılacak ve kurallar Cloudflare\'den kaldırılacak. Devam edilsin mi?')); ?>);">
                        <?php wp_nonce_field('ghkale_cf_attack_mode_off'); ?>
                        <input type="hidden" name="action" value="ghkale_cf_attack_mode_off">
                        <button type="submit" class="button gh-b pri">Saldırı Modunu kapat</button>
                    </form>
                </div>
            <?php else: $ready = $prepared && !$prep_missing; ?>
                <div class="gh-row" style="padding-bottom:0.4rem">
                    <div class="gh-row-main">
                        <div class="gh-row-title"><h2 class="gh-h2">Saldırı Modu</h2>
                            <?php if ($prep_missing): ?><span class="gh-pill mid">Hazır kurallar silinmiş</span>
                            <?php elseif ($ready): ?><span class="gh-pill ok">Hazır · kapalı bekliyor</span>
                            <?php else: ?><span class="gh-pill low">Hazırlanmadı</span><?php endif; ?>
                        </div>
                        <p>Site bot saldırısı altındayken siteyi ayakta tutar. Gerçek ziyaretçiler normal girer, saldırı trafiği Cloudflare'de durur.</p>
                    </div>
                </div>

                <div class="gh-steps">
                    <div class="gh-step<?php echo $ready ? ' done' : ''; ?>">
                        <span class="gh-eyebrow">1 · Şimdi, site sağlıklıyken</span>
                        <strong>Kuralları hazırla</strong>
                        <?php if ($ready): ?>
                            <p><span class="gh-res ok"><?php echo wp_kses(ghkale_ui_icon('ok', 14), ghkale_cf_svg_allowed()); ?> Hazır.</span> Kurallar Cloudflare hesabınızda kapalı bekliyor. Siz açana kadar sitenize hiçbir etkisi yok.</p>
                            <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Hazır kurallar Cloudflare\'den kaldırılacak. Devam edilsin mi?');">
                                <?php wp_nonce_field('ghkale_cf_attack_mode_unprepare'); ?>
                                <input type="hidden" name="action" value="ghkale_cf_attack_mode_unprepare">
                                <button type="submit" class="button gh-b sm ghost">Hazırlığı kaldır</button>
                            </form>
                        <?php else: ?>
                            <p>Saldırı Modu'nun kuralları Cloudflare hesabınıza <strong>kapalı</strong> olarak eklenir. Siz açana kadar sitenize hiçbir etkisi olmaz.</p>
                            <p>Neden önceden? Saldırı anında sunucu yanıt veremez; bu panel de açılmaz. Kurallar hazırsa Cloudflare'den açabilirsiniz.</p>
                            <?php if ($prep_missing): ?><p class="gh-c-warn">Önceden hazırlanan kurallar Cloudflare'de bulunamadı (oradan silinmiş olabilir). Yeniden kurun.</p><?php endif; ?>
                            <form method="post" action="<?php echo esc_url($post); ?>">
                                <?php wp_nonce_field('ghkale_cf_attack_mode_prepare'); ?>
                                <input type="hidden" name="action" value="ghkale_cf_attack_mode_prepare">
                                <button type="submit" class="button gh-b pri">Kuralları şimdiden kur (kapalı)</button>
                            </form>
                        <?php endif; ?>
                    </div>

                    <div class="gh-step">
                        <span class="gh-eyebrow">2 · Saldırı anında</span>
                        <strong>Saldırı Modunu aç</strong>
                        <p>Bu panel açılıyorsa buradan açın.</p>
                        <?php if ($ready): ?>
                            <p>Site açılmıyorsa Cloudflare'den açın (bilgisayar ya da Cloudflare mobil uygulaması):</p>
                            <ol>
                                <li>dash.cloudflare.com → sitenizi seçin.</li>
                                <li><strong>Security → Security rules</strong> → <em><?php echo esc_html(GHKALE_CF_ATTACK_WAF_DESC); ?></em> → ⋯ → <strong>Enable</strong>.</li>
                                <li><strong>Caching → Cache Rules</strong> → <em><?php echo esc_html(GHKALE_CF_ATTACK_CACHE_DESC); ?></em> → ⋯ → <strong>Enable</strong>.</li>
                            </ol>
                        <?php else: ?>
                            <p>Site açılmıyorsa ancak 1. adım yapıldıysa Cloudflare'den açılabilir.</p>
                        <?php endif; ?>
                        <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Saldırı Modu şimdi açılacak. Devam edilsin mi?');">
                            <?php wp_nonce_field('ghkale_cf_attack_mode_on'); ?>
                            <input type="hidden" name="action" value="ghkale_cf_attack_mode_on">
                            <button type="submit" class="button gh-b sec">Şimdi aç</button>
                        </form>
                    </div>
                </div>

                <details class="gh-disc">
                    <summary><?php echo wp_kses($chev, ghkale_cf_svg_allowed()); ?> Açıkken ne olur?</summary>
                    <div class="gh-prose gh-spaced">
                        <p><strong>Doğrulama:</strong> Bulut ve VPS sağlayıcılarından (AWS, Google Cloud, Hetzner, OVH, DigitalOcean…) gelen ve tarayıcı bilgisi göndermeyen isteklere doğrulama ekranı gösterilir. Google gibi doğrulanmış botlar ve Google'ın kullanıcı adına siteyi gezen yapay zekâ ajanı (Google-Agent) etkilenmez.</p>
                        <p><strong>Önbellek:</strong> Giriş yapmamış ziyaretçilerin sayfaları Cloudflare'den sunulur, sunucuya yük binmez. Giriş yapmış kullanıcılar, sepet ve yönetim paneli hariç.</p>
                        <p><strong>Süre:</strong> 24 saat sonra kendiliğinden kapanır. Saldırı daha önce biterse buradan kapatın.</p>
                        <p><strong>Dikkat:</strong> Açıkken bazı ödeme/kargo bildirimleri, dış servisler ve uptime izleme doğrulamaya takılabilir. WooCommerce ödeme bildirimleri hariç tutulur.</p>
                        <p><strong>Gerçek IP:</strong> Sunucunuzun gerçek IP adresi biliniyorsa saldırgan Cloudflare'i atlayabilir. Aşağıdaki "Gerçek sunucu IP'si" kontrolüne bakın.</p>
                    </div>
                </details>
            <?php endif; ?>
        </div>
        </div>


        <?php if ($to_fix): ?>
        <div class="gh-block">
            <div class="gh-block-head">
                <h2 class="gh-h2">Güçlendirilecek ayarlar <span class="gh-pill mid"><?php echo (int) count($to_fix); ?></span></h2>
                <p>Her biri Cloudflare'de tek ayar değiştirir.</p>
            </div>
            <div class="gh-card">
                <?php foreach ($to_fix as $key => $c): $m = $fix_meta[$key] ?? array($c['label'], $c['desc'], ''); ?>
                    <form class="gh-row" method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Cloudflare ayarınızda değişiklik yapılacak. Devam edilsin mi?');">
                        <div class="gh-row-main">
                            <div class="gh-row-title"><?php echo esc_html($m[0]); ?></div>
                            <p><?php echo esc_html($m[1]); ?></p>
                            <?php if ($key === 'country_gate'): ?>
                                <label style="display:flex;align-items:center;gap:0.5rem;font-size:0.84rem;color:#3D3C37">İzin verilen ülke (2 harf)
                                    <input type="text" name="ghkale_cf_country" value="<?php echo esc_attr(ghkale_cf_country_gate_country()); ?>" maxlength="2" style="width:56px;text-transform:uppercase;font-family:var(--gh-font-mono)">
                                </label>
                            <?php else: ?>
                                <span class="gh-meta">Şu an: <?php echo esc_html(in_array($key, array('login_rate_limit', 'xmlrpc_rate_limit'), true) ? 'kural yok' : $c['status_label']); ?> → Önerilen: <?php echo esc_html($m[2]); ?></span>
                            <?php endif; ?>
                        </div>
                        <?php wp_nonce_field('ghkale_cf_fix_' . $key); ?>
                        <input type="hidden" name="action" value="ghkale_cf_fix">
                        <input type="hidden" name="ghkale_cf_check" value="<?php echo esc_attr($key); ?>">
                        <button type="submit" class="button gh-b pri">Düzelt</button>
                    </form>
                <?php endforeach; ?>
            </div>
        </div>
        <?php endif; ?>

        <?php if (isset($optional['bot_fight_mode'])): ?>
        <div class="gh-block">
            <div class="gh-block-head">
                <h2 class="gh-h2">İsteğe bağlı</h2>
                <p>Her site için doğru değil; okuyup siz karar verin.</p>
            </div>
            <div class="gh-card">
                <div class="gh-row">
                    <div class="gh-row-main">
                        <div class="gh-row-title">Bot Mücadele Modu <span class="gh-pill low">Kapalı</span></div>
                    </div>
                </div>
                <div class="gh-prose gh-spaced">
                    <p><strong>Ne yapar:</strong> Cloudflare'in "otomatik" saydığı istekleri (betikler, kimliksiz istemciler, bazı tarayıcı botları) doğrulamaya düşürür ya da engeller. Google, Bing gibi doğrulanmış botlar etkilenmez.</p>
                    <p><strong>Neyi bozabilir:</strong> Ücretsiz planda hiçbir istisna tanımlanamaz. Uptime izleme servisleri, ödeme ve kargo bildirimleri (webhook), sitenize bağlanan dış servisler, sunucudan sunucuya istekler ve Google'ın kullanıcı adına siteyi gezen yapay zekâ ajanı (Google-Agent) da engellenebilir.</p>
                    <p><strong>Ne zaman açılmalı:</strong> Sitenize bağlanan böyle bir dış servis yoksa ya da bot trafiği sunucuyu yoruyorsa. Açtıktan sonra izleme ve ödeme bildirimlerinin çalıştığını kontrol edin; sorun olursa Cloudflare'de Security → Bots ekranından kapatın.</p>
                    <p><strong>Saldırı anında</strong> bunun yerine yukarıdaki Saldırı Modu daha uygundur: yalnız saldırı süresince açılır, ödeme bildirimlerini hariç tutar.</p>
                    <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Bot Mücadele Modu açılacak. Uptime izleme, ödeme bildirimleri ve dış servisler engellenebilir; ücretsiz planda istisna tanımlanamaz. Devam edilsin mi?');">
                        <?php wp_nonce_field('ghkale_cf_fix_bot_fight_mode'); ?>
                        <input type="hidden" name="action" value="ghkale_cf_fix">
                        <input type="hidden" name="ghkale_cf_check" value="bot_fight_mode">
                        <button type="submit" class="button gh-b sec">Bot Mücadele Modunu aç</button>
                    </form>
                </div>
            </div>
        </div>
        <?php endif; ?>

        <?php if ($manual): ?>
        <div class="gh-block">
            <div class="gh-block-head">
                <h2 class="gh-h2">Elle bakılacaklar <span class="gh-pill mid"><?php echo (int) count($manual); ?></span></h2>
                <p>Kale bunları kendisi değiştirmez.</p>
            </div>
            <div class="gh-card">
                <?php foreach ($manual as $key => $c): ?>
                    <div class="gh-row">
                        <div class="gh-row-main">
                            <div class="gh-row-title"><?php echo esc_html($c['label']); ?> <span class="gh-pill mid"><?php echo esc_html($c['status_label']); ?></span></div>
                            <p><?php echo esc_html(!empty($c['note']) ? $c['note'] : $c['desc']); ?></p>
                            <?php if ($key === 'ssl' && function_exists('ghkale_cf_strict_render_prep')) { ghkale_cf_strict_render_prep(); } ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php endif; ?>

        <?php if ($unknown_n || $missing): ?>
        <div class="gh-block">
            <div class="gh-block-head">
                <h2 class="gh-h2">Okunamayan kontroller <span class="gh-pill low"><?php echo (int) $unknown_n; ?></span></h2>
                <p>Bunlar sorun demek değil; Kale durumu göremiyor.</p>
            </div>
            <div class="gh-card">
                <?php if ($missing): $specs = ghkale_cf_permission_specs(); ?>
                    <div class="gh-row">
                        <div class="gh-row-main">
                            <div class="gh-row-title">Token'da <?php echo (int) count($missing); ?> izin eksik</div>
                            <p><?php echo wp_kses(implode('<br>', array_map(function ($k) use ($missing, $specs) { return '<strong>' . esc_html($missing[$k]) . '</strong> — ' . esc_html($specs[$k]['for']); }, array_keys($missing))), array('br' => array(), 'strong' => array())); ?></p>
                            <p>Cloudflare'de <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">My Profile → API Tokens</a> → token → Edit ile ekleyin; token'ın değeri değişmez.</p>
                        </div>
                        <form method="post" action="<?php echo esc_url($post); ?>">
                            <?php wp_nonce_field('ghkale_cf_run_audit'); ?>
                            <input type="hidden" name="action" value="ghkale_cf_run_audit">
                            <button type="submit" class="button gh-b sec">Ekledim, tekrar kontrol et</button>
                        </form>
                    </div>
                <?php elseif ($perm_unknown):
                    $perms = array_values(array_unique(array_map('ghkale_cf_unknown_permission', array_keys($perm_unknown))));
                    $labels = array_map(function ($k) use ($fix_meta, $perm_unknown) { return $fix_meta[$k][0] ?? $perm_unknown[$k]['label']; }, array_keys($perm_unknown));
                ?>
                    <div class="gh-row">
                        <div class="gh-row-main">
                            <div class="gh-row-title"><?php echo esc_html(implode(' · ', $labels)); ?></div>
                            <p>Token'da büyük ihtimalle şu izin<?php echo count($perms) > 1 ? 'ler' : ''; ?> eksik: <strong><?php echo esc_html(implode(', ', array_map(function ($p) { return 'Zone → ' . $p; }, $perms))); ?></strong>. Cloudflare'de My Profile → API Tokens → token → Edit ile ekleyin; token'ın değeri değişmez.</p>
                        </div>
                        <form method="post" action="<?php echo esc_url($post); ?>">
                            <?php wp_nonce_field('ghkale_cf_run_audit'); ?>
                            <input type="hidden" name="action" value="ghkale_cf_run_audit">
                            <button type="submit" class="button gh-b sec">Ekledim, tekrar kontrol et</button>
                        </form>
                    </div>
                <?php endif; ?>
                <?php foreach ($other_unknown as $key => $c):
                    $retry = $key === 'origin_ip' ? 'ghkale_cf_run_origin_check' : (in_array($key, array('spf', 'dmarc', 'dkim'), true) ? 'ghkale_cf_run_email_check' : null);
                    $title = $key === 'origin_ip' ? 'Gerçek sunucu IP\'si gizli mi' : $c['label'];
                ?>
                    <div class="gh-row">
                        <div class="gh-row-main">
                            <div class="gh-row-title"><?php echo esc_html($title); ?></div>
                            <p><?php echo esc_html(!empty($c['note']) ? $c['note'] : $c['desc']); ?></p>
                        </div>
                        <?php if ($retry): ?>
                            <form method="post" action="<?php echo esc_url($post); ?>">
                                <?php wp_nonce_field($retry); ?>
                                <input type="hidden" name="action" value="<?php echo esc_attr($retry); ?>">
                                <button type="submit" class="button gh-b sec">Şimdi dene</button>
                            </form>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php endif; ?>

        <?php if ($fine): ?>
        <div class="gh-block">
            <div class="gh-card">
                <details class="gh-disc" style="border-top:0">
                    <summary><?php echo wp_kses($chev, ghkale_cf_svg_allowed()); ?> Durumu iyi olan <?php echo (int) count($fine); ?> ayar <span class="gh-pill ok" style="margin-left:0.3rem">Tamam</span></summary>
                    <ul class="gh-flist" style="font-family:var(--gh-font-ui);font-size:0.82rem">
                        <?php foreach ($fine as $key => $c): ?>
                            <li><span><?php echo esc_html($fix_meta[$key][0] ?? $c['label']); ?></span><span class="gh-meta"><?php echo esc_html($c['status_label']); ?></span></li>
                        <?php endforeach; ?>
                    </ul>
                </details>
            </div>
        </div>
        <?php endif; ?>

        <?php ghkale_cf_render_traffic_section(); ?>

        <?php $ip_sync_enabled = ghkale_cf_ip_sync_enabled(); $ip_sync_map = ghkale_cf_ip_sync_map(); $ip_ban_list = function_exists('ghkale_ip_ban_list') ? ghkale_ip_ban_list() : array(); ?>
        <div class="gh-block">
        <div class="gh-card">
            <details class="gh-disc" style="border-top:0">
                <summary><?php echo wp_kses($chev, ghkale_cf_svg_allowed()); ?> Bağlantı ve senkron ayarları</summary>
                <div class="gh-prose" style="display:flex;flex-direction:column;gap:0.9rem">
                    <div style="display:flex;flex-wrap:wrap;gap:0.6rem 1.2rem;align-items:center">
                        <span>Token bu sitede şifreli saklanıyor, merkezi bir sunucuya gönderilmez. <?php echo esc_html(wp_date('d.m.Y H:i', (int) get_option('ghkale_cf_connected_since'))); ?>'den beri bağlı<?php $zid = ghkale_cf_zone_id(); if ($zid): ?> · <span class="gh-meta">Zone <?php echo esc_html($zid); ?></span><?php endif; ?></span>
                        <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Cloudflare bağlantısı kaldırılacak. Devam edilsin mi?');">
                            <?php wp_nonce_field('ghkale_cf_disconnect'); ?>
                            <input type="hidden" name="action" value="ghkale_cf_disconnect">
                            <button type="submit" class="button gh-b sm sec">Bağlantıyı kaldır</button>
                        </form>
                    </div>

                    <?php if ($perm_state): $specs = ghkale_cf_permission_specs(); ?>
                    <div>
                        <strong style="color:var(--gh-ink)">Token izinleri</strong> <span class="gh-meta">(<?php echo esc_html(human_time_diff($perm_state['checked_at'])); ?> önce denendi)</span>
                        <ul style="list-style:none;padding:0;margin:0.4rem 0 0;display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:0.25rem 1rem">
                            <?php foreach ($specs as $k => $sp): $ok = $perm_state['result'][$k] ?? null; ?>
                                <li style="display:flex;gap:0.4rem;align-items:center;margin:0"><span class="gh-res <?php echo $ok === true ? 'ok' : ($ok === false ? 'bad' : ''); ?>"><?php echo wp_kses(ghkale_ui_icon($ok === true ? 'ok' : ($ok === false ? 'x' : 'warn'), 14), ghkale_cf_svg_allowed()); ?></span><?php echo esc_html($sp['label'] . ': ' . $sp['type']); ?></li>
                            <?php endforeach; ?>
                        </ul>
                        <?php if (isset($perm_state['optional'])): ?>
                        <div style="margin-top:0.5rem"><span class="gh-meta">İsteğe bağlı (yalnız SSL strict hazırlık düğmeleri için):</span>
                        <ul style="list-style:none;padding:0;margin:0.25rem 0 0;display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:0.25rem 1rem">
                            <?php foreach (ghkale_cf_optional_permission_specs() as $k => $sp): $ok = $perm_state['optional'][$k] ?? null; ?>
                                <li style="display:flex;gap:0.4rem;align-items:center;margin:0"><span class="gh-res <?php echo $ok === true ? 'ok' : ''; ?>"><?php echo wp_kses(ghkale_ui_icon($ok === true ? 'ok' : 'warn', 14), ghkale_cf_svg_allowed()); ?></span><?php echo esc_html($sp['label'] . ': ' . $sp['type'] . ($ok === true ? '' : ' — yok')); ?></li>
                            <?php endforeach; ?>
                        </ul></div>
                        <?php endif; ?>
                        <p style="margin:0.4rem 0 0" class="gh-meta">Edit gereken izinlerde yalnızca okuma denenebilir; düzenleme yetkisi ilk Düzelt'te belli olur.</p>
                    </div>
                    <?php endif; ?>

                    <?php if (function_exists('ghkale_cf_strict_render_deleted') && get_option('ghkale_cf_dns_deleted')): ?>
                    <div><?php ghkale_cf_strict_render_deleted($post); ?></div>
                    <?php endif; ?>

                    <?php if (isset($fine['country_gate'])): ?>
                    <div style="display:flex;flex-wrap:wrap;gap:0.6rem;align-items:center">
                        <form method="post" action="<?php echo esc_url($post); ?>" style="display:flex;gap:0.5rem;align-items:center;margin:0">
                            <?php wp_nonce_field('ghkale_cf_country_gate_save'); ?>
                            <input type="hidden" name="action" value="ghkale_cf_country_gate_save">
                            <label>Yurt dışından girişe doğrulama — izin verilen ülke
                                <input type="text" name="ghkale_cf_country" value="<?php echo esc_attr(ghkale_cf_country_gate_country()); ?>" maxlength="2" style="width:56px;text-transform:uppercase;font-family:var(--gh-font-mono)">
                            </label>
                            <button type="submit" class="button gh-b sm sec">Kaydet</button>
                        </form>
                        <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Yurt dışından girişe doğrulama kaldırılacak. Devam edilsin mi?');" style="margin:0">
                            <?php wp_nonce_field('ghkale_cf_country_gate_remove'); ?>
                            <input type="hidden" name="action" value="ghkale_cf_country_gate_remove">
                            <button type="submit" class="button gh-b sm ghost">Kaldır</button>
                        </form>
                    </div>
                    <?php endif; ?>

                    <form method="post" action="<?php echo esc_url($post); ?>" style="margin:0">
                        <?php wp_nonce_field('ghkale_cf_ip_sync_toggle'); ?>
                        <input type="hidden" name="action" value="ghkale_cf_ip_sync_toggle">
                        <label style="display:flex;align-items:center;gap:0.5rem;cursor:pointer">
                            <input type="checkbox" name="ghkale_cf_ip_sync_enabled" value="1" onchange="this.form.submit()" <?php checked($ip_sync_enabled); ?>>
                            Kale'de yasaklanan IP'leri Cloudflare'e de gönder (istek sunucuya hiç ulaşmaz)
                        </label>
                    </form>
                    <?php if ($ip_ban_list): ?>
                        <div style="display:flex;flex-wrap:wrap;gap:0.4rem 1rem;align-items:center">
                            <span><?php echo (int) count($ip_ban_list); ?> yasaklı IP, <?php echo (int) count(array_intersect($ip_ban_list, array_keys($ip_sync_map))); ?> tanesi Cloudflare'de.</span>
                            <form method="post" action="<?php echo esc_url($post); ?>" style="margin:0">
                                <?php wp_nonce_field('ghkale_cf_ip_sync_backfill'); ?>
                                <input type="hidden" name="action" value="ghkale_cf_ip_sync_backfill">
                                <button type="submit" class="button gh-b sm sec">Listeyi şimdi gönder</button>
                            </form>
                        </div>
                    <?php else: ?>
                        <span>Şu an yasak listesinde IP yok. <a href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-protection')); ?>">Koruma → IP Yasak Listesi</a></span>
                    <?php endif; ?>
                </div>
            </details>
        </div>
        </div>
        <?php endif; ?>
    </div>
    <?php
}

/**
 * Bağlantı formu -- CONNECTION bölümü. Tek çağrı yeri ghkale_render_cloudflare_page()
 * (o zaten kendi $error/$notice transient'larını üstte gösteriyor, burada
 * TEKRAR gösterilmiyor -- sadece bu bölüme özgü $warning/bağlantı durumu).
 */
function ghkale_cf_render_admin_section() {
    $warning = get_transient('ghkale_cf_warning_' . get_current_user_id());
    delete_transient('ghkale_cf_warning_' . get_current_user_id());
    $connected = ghkale_cf_connected();
    $broken = ghkale_cf_token_broken();
    ?>
    <h2>Bağlantı</h2>
    <p style="color:var(--gh-ink-secondary,#666)">Token sadece bu sitede, şifreli olarak saklanır — merkezi bir sunucuya gönderilmez.</p>

    <?php if (isset($_GET['ghkale_cf_connected'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
        <div class="notice notice-success"><p>Cloudflare bağlandı.</p></div>
    <?php endif; ?>
    <?php if (isset($_GET['ghkale_cf_disconnected'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
        <div class="notice notice-success"><p>Cloudflare bağlantısı kaldırıldı.</p></div>
    <?php endif; ?>
    <?php if ($warning): ?>
        <div class="notice notice-warning"><p><?php echo esc_html($warning); ?></p></div>
    <?php endif; ?>

    <?php if ($broken): ?>
        <div class="notice notice-error"><p><strong>Token çözülemedi</strong> — muhtemelen sitenin güvenlik anahtarları (AUTH_KEY/SECURE_AUTH_KEY) değişti. Lütfen yeniden bağlanın.</p></div>
    <?php endif; ?>

    <?php if ($connected && !$broken): ?>
        <p>
            ●●●● Bağlı ✓ — <?php echo esc_html(wp_date('d.m.Y H:i', (int) get_option('ghkale_cf_connected_since'))); ?> tarihinden beri.
            <?php $zid = ghkale_cf_zone_id(); if ($zid): ?><br>Zone ID: <code><?php echo esc_html($zid); ?></code><?php endif; ?>
        </p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_cf_disconnect'); ?>
            <input type="hidden" name="action" value="ghkale_cf_disconnect">
            <button type="submit" class="button">Bağlantıyı Kaldır</button>
        </form>
    <?php else: ?>
        <ol style="padding-left:1.3rem;margin:0.5rem 0 0.9rem;line-height:1.7;color:var(--gh-ink-secondary)">
            <li><a class="button gh-b pri" href="<?php echo esc_url(ghkale_cf_token_template_url()); ?>" target="_blank" rel="noopener">Cloudflare'de token oluştur</a> — gereken izinler hazır seçili gelir. Cloudflare önce giriş yapmanızı isterse izinler boş gelebilir; giriş yaptıktan sonra bu düğmeye bir kez daha basın ya da aşağıdaki listeden elle seçin.</li>
            <li><strong>Zone Resources</strong> bölümünde yalnızca bu siteyi seçin, <strong>Continue to summary → Create Token</strong>.</li>
            <li>Çıkan token'ı aşağıya yapıştırıp <strong>Bağlan</strong>'a basın. Eksik izin kalırsa Kale adıyla söyler.</li>
        </ol>
        <details style="margin:0.75rem 0">
            <summary style="cursor:pointer;font-weight:600">İzinler seçili gelmediyse: elle seçilecek liste</summary>
            <p style="margin-top:0.5rem">Cloudflare panelinde <strong>My Profile → API Tokens → Create Custom Token</strong> ekranında şu izinleri seçin:</p>
            <ul style="list-style:disc;padding-left:1.5rem">
                <?php // Tek kaynak: bağlantıdaki ve denetimdeki izinlerle aynı liste (cloudflare-permissions.php). ?>
                <?php foreach (ghkale_cf_permission_specs() as $spec): ?>
                    <li>Zone → <?php echo esc_html($spec['label'] === 'Zone WAF' ? 'WAF' : $spec['label']); ?>: <strong><?php echo esc_html($spec['type']); ?></strong> <span style="color:var(--gh-ink-secondary,#666);font-weight:400">(<?php echo esc_html($spec['for']); ?>)</span></li>
                <?php endforeach; ?>
            </ul>
        </details>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_cf_connect'); ?>
            <input type="hidden" name="action" value="ghkale_cf_connect">
            <p>
                <label>Cloudflare API Token<br>
                    <input type="password" name="ghkale_cf_token" style="width:400px" required autocomplete="off">
                </label>
            </p>
            <p>
                <label>Zone ID <span style="color:var(--gh-ink-secondary,#666);font-weight:400">(boş bırakırsanız token doğrulanınca otomatik bulunur)</span><br>
                    <input type="text" name="ghkale_cf_zone_id" style="width:400px" placeholder="otomatik doldurulacak">
                </label>
            </p>
            <button type="submit" class="button button-primary">Bağlan</button>
        </form>
    <?php endif; ?>
    <?php
}
