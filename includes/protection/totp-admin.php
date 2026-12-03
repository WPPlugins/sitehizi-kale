<?php
/**
 * Sağlık sayfasına "İki Faktörlü Doğrulama (2FA)" kartı -- mevcut oturum
 * açmış kullanıcıya özel (2FA site-geneli bir anahtar değil, kişiseldir).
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

/**
 * E-posta onayı (0.9.113): "Yöneticilere 2FA zorunlu" süresi dolmuş ve 2FA'sı
 * olmayan hesap, kuruluma yalnız hesabın e-postasına gelen kodla başlayabilir.
 * Öncesinde parolayı ele geçiren biri 2FA'yı kendi telefonuna kurup hesabı
 * tamamen sahiplenebiliyordu. Süre dolmadan (ya da kural kapalıyken) kurulum
 * eskisi gibi doğrudan başlar.
 */
function ghkale_totp_mail_required() {
    return function_exists('ghkale_admin_2fa_locked') && ghkale_admin_2fa_locked();
}

add_action('admin_post_ghkale_totp_mail_code', function () {
    if (!is_user_logged_in()) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_totp_mail_code');
    $uid = get_current_user_id();
    $sent_key = 'ghkale_totp_mail_sent_' . $uid;
    $sent = (int) get_transient($sent_key);
    if ($sent >= 3) {
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_mail=limit#gh-totp'));
        exit;
    }
    $code = (string) random_int(100000, 999999);
    set_transient('ghkale_totp_mail_' . $uid, array('h' => wp_hash_password($code), 'tries' => 0), 15 * MINUTE_IN_SECONDS);
    set_transient($sent_key, $sent + 1, 15 * MINUTE_IN_SECONDS);
    $user = wp_get_current_user();
    $host = wp_parse_url(home_url(), PHP_URL_HOST);
    $ok = wp_mail($user->user_email, $host . ' — iki adımlı doğrulama kurulum kodu', implode("\n", array(
        'Merhaba,',
        '',
        $host . ' sitesinde "' . $user->user_login . '" hesabı için iki adımlı doğrulama kurulumu başlatıldı.',
        'Kurulum kodunuz: ' . $code,
        '',
        'Kod 15 dakika geçerlidir.',
        'Bu işlemi siz başlatmadıysanız hesabınızın parolası başkasının elinde olabilir: parolanızı hemen değiştirin ve site yöneticisine haber verin.',
    )));
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_mail=' . ($ok ? 'sent' : 'fail') . '#gh-totp'));
    exit;
});

add_action('admin_post_ghkale_totp_begin', function () {
    if (!is_user_logged_in()) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_totp_begin');
    if (ghkale_totp_mail_required()) {
        $uid = get_current_user_id();
        $m = get_transient('ghkale_totp_mail_' . $uid);
        $code = isset($_POST['ghkale_mail_code']) ? preg_replace('/\D/', '', (string) wp_unslash($_POST['ghkale_mail_code'])) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to digits by preg_replace, compared with wp_check_password
        $valid = is_array($m) && (int) $m['tries'] < 5 && $code !== '' && wp_check_password($code, $m['h']);
        if (!$valid) {
            if (is_array($m)) {
                $m['tries'] = (int) $m['tries'] + 1;
                set_transient('ghkale_totp_mail_' . $uid, $m, 15 * MINUTE_IN_SECONDS);
            }
            wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_mail=bad#gh-totp'));
            exit;
        }
        delete_transient('ghkale_totp_mail_' . $uid);
    }
    $setup = ghkale_totp_setup_begin(get_current_user_id());
    set_transient('ghkale_totp_setup_display_' . get_current_user_id(), $setup, 30 * MINUTE_IN_SECONDS);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_step=confirm'));
    exit;
});

add_action('admin_post_ghkale_totp_confirm', function () {
    if (!is_user_logged_in()) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_totp_confirm');
    $code = isset($_POST['ghkale_totp_code']) ? preg_replace('/\\s+/', '', sanitize_text_field(wp_unslash($_POST['ghkale_totp_code']))) : '';
    $result = ghkale_totp_setup_confirm(get_current_user_id(), $code);
    if ($result['ok']) {
        set_transient('ghkale_totp_backup_codes_reveal_' . get_current_user_id(), $result['backup_codes'], 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_step=done'));
    } else {
        set_transient('ghkale_totp_confirm_error_' . get_current_user_id(), $result['error'], 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_step=confirm'));
    }
    exit;
});

add_action('admin_post_ghkale_totp_disable', function () {
    if (!is_user_logged_in()) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_totp_disable');
    // Kapatmak için güncel kod ya da yedek kod şart (0.9.108): yalnız
    // oturum çerezini çalan biri 2FA'yı sessizce kapatamasın.
    $uid = get_current_user_id();
    $code = isset($_POST['ghkale_totp_code']) ? sanitize_text_field(wp_unslash($_POST['ghkale_totp_code'])) : '';
    if (ghkale_totp_user_attempts($uid) >= GHKALE_TOTP_USER_MAX_ATTEMPTS
        || !(ghkale_totp_verify_for_user($uid, $code) || ghkale_totp_consume_backup_code($uid, $code))) {
        ghkale_totp_user_attempt_failed($uid);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_off_err=1'));
        exit;
    }
    ghkale_totp_disable_for_user($uid);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=kimlik&ghkale_totp_off=1'));
    exit;
});

function ghkale_totp_render_admin_section() {
    $uid = get_current_user_id();
    $enabled = ghkale_totp_is_enabled_for_user($uid);
    $step = isset($_GET['ghkale_totp_step']) ? sanitize_key($_GET['ghkale_totp_step']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter
    $post = admin_url('admin-post.php');
    ?>
    <section id="gh-totp" class="gh-card gh-block">
        <div class="gh-row">
            <div class="gh-row-main">
                <div class="gh-row-title">
                    <span class="gh-pill <?php echo $enabled ? 'ok' : 'low'; ?>"><?php echo $enabled ? 'Açık' : 'Kapalı'; ?></span>
                    İki adımlı doğrulama (2FA) · <?php echo esc_html(wp_get_current_user()->user_login); ?>
                </div>
                <p>Parolanız çalınsa bile hesabınıza girilemez: girişte, telefonunuzdaki doğrulama uygulamasının o an gösterdiği 6 haneli kod da istenir. Yalnız sizin hesabınız için geçerlidir; diğer yöneticiler kendi hesaplarından ayrıca kurar.</p>
            </div>
        </div>

    <?php if ($step === 'done'):
        $codes = get_transient('ghkale_totp_backup_codes_reveal_' . $uid);
        delete_transient('ghkale_totp_backup_codes_reveal_' . $uid);
        if ($codes): ?>
        <div class="gh-row"><div class="gh-row-main">
            <div class="gh-row-title"><span class="gh-pill ok">Kuruldu</span>Yedek kodlarınızı şimdi kaydedin</div>
            <p>Telefonunuzu kaybeder ya da değiştirirseniz girişte 6 haneli kod yerine bunlardan birini yazarsınız. Her kod bir kez kullanılır. <b>Bu sayfadan çıkınca bir daha gösterilmez</b>; parola yöneticinize ya da güvenli bir yere kaydedin.</p>
            <pre id="gh-totp-backup" style="margin:.5rem 0 0;padding:.9rem 1rem;background:var(--gh-bg);border:1px solid var(--gh-border);border-radius:10px;font:15px/1.9 var(--gh-font-mono);white-space:pre-wrap"><?php echo esc_html(implode("\n", array_map(function ($pair) { return implode('     ', $pair); }, array_chunk($codes, 2)))); ?></pre>
            <p><button type="button" class="button gh-b sec sm" data-gh-copy="gh-totp-backup">Kodları kopyala</button></p>
        </div></div>
        <?php endif; ?>
    <?php endif; ?>

    <?php if (isset($_GET['ghkale_totp_off_err'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
        <div class="gh-row"><div class="gh-row-main"><p style="color:#b91c1c">Kod doğrulanamadı, 2FA açık kaldı. Telefonunuzdaki güncel 6 haneli kodu ya da yedek kodlardan birini girin.</p></div></div>
    <?php endif; ?>
    <?php if (isset($_GET['ghkale_totp_off'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
        <div class="gh-row"><div class="gh-row-main"><p>2FA kapatıldı. Bundan sonra girişte yalnız parola istenir.</p></div></div>
    <?php endif; ?>

    <?php if ($enabled): ?>
        <div class="gh-row">
            <div class="gh-row-main">
                <p><b>Telefon değiştirirseniz:</b> önce burada 2FA'yı kapatın, sonra yeni telefonla yeniden kurun. Eski telefon elinizde değilse girişte yedek kodlardan birini kullanın.</p>
            </div>
            <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('2FA kapatılacak; girişte yalnız parola istenecek. Devam edilsin mi?');">
                <?php wp_nonce_field('ghkale_totp_disable'); ?>
                <input type="hidden" name="action" value="ghkale_totp_disable">
                <input type="text" name="ghkale_totp_code" inputmode="numeric" autocomplete="one-time-code" required placeholder="Güncel kod ya da yedek kod" style="width:190px">
                <button type="submit" class="button gh-b ghost">2FA'yı kapat</button>
            </form>
        </div>
    </section>
    <?php return; endif; ?>

    <?php if ($step === 'confirm'):
        $setup = get_transient('ghkale_totp_setup_display_' . $uid);
        $confirm_error = get_transient('ghkale_totp_confirm_error_' . $uid);
        delete_transient('ghkale_totp_confirm_error_' . $uid);
        if ($setup):
            $grouped = trim(chunk_split($setup['secret'], 4, ' '));
            $account = wp_get_current_user()->user_login . ' (' . preg_replace('~^www\.~', '', (string) wp_parse_url(home_url(), PHP_URL_HOST)) . ')';
            wp_enqueue_script('ghkale-qrcode', plugins_url('assets/vendor/qrcode.min.js', GHKALE_SHIELD_PLUGIN_FILE), array(), '1.4.4', true);
            wp_add_inline_script('ghkale-qrcode', 'document.addEventListener("DOMContentLoaded",function(){var el=document.getElementById("gh-totp-qr");if(!el||typeof qrcode!=="function")return;var q=qrcode(0,"M");q.addData(el.getAttribute("data-uri"));q.make();el.innerHTML=q.createSvgTag({cellSize:5,margin:2,scalable:true});});');
        ?>
        <?php if ($confirm_error): ?><div class="gh-row"><div class="gh-row-main"><p class="gh-c-warn"><?php echo esc_html($confirm_error); ?></p></div></div><?php endif; ?>
        <div class="gh-steps">
            <div class="gh-step">
                <strong>1. Uygulamayı kurun</strong>
                <p>Telefonunuza ücretsiz bir doğrulama uygulaması yükleyin: <b>Google Authenticator</b> ya da <b>Microsoft Authenticator</b> (App Store / Google Play). Zaten varsa bu adımı geçin.</p>
            </div>
            <div class="gh-step">
                <strong>2. QR kodu okutun</strong>
                <p>Uygulamada <b>+</b> → <b>QR kodu tara</b> deyip bu kodu kameraya gösterin.</p>
                <div id="gh-totp-qr" data-uri="<?php echo esc_attr($setup['uri']); ?>" style="width:180px;height:180px;background:#fff;border:1px solid var(--gh-border);border-radius:8px;padding:4px"></div>
                <details class="gh-disc" style="width:100%">
                    <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_icon_kses_tags()); ?> QR okutamıyor musunuz?</summary>
                    <div style="padding:0 0 .5rem">
                        <p>Uygulamada <b>+</b> → <b>Kurulum anahtarı gir</b> deyin ve şunları yazın:</p>
                        <p>Hesap adı: <code><?php echo esc_html($account); ?></code> (istediğiniz bir ad olabilir)</p>
                        <p>Anahtar: <code id="gh-totp-secret" style="font-size:14px;letter-spacing:.04em"><?php echo esc_html($grouped); ?></code>
                            <button type="button" class="button gh-b sec sm" data-gh-copy="gh-totp-secret">Kopyala</button></p>
                        <p>Anahtar türü: <b>Zamana dayalı</b> → <b>Ekle</b>. Boşlukları yazmasanız da olur.</p>
                    </div>
                </details>
            </div>
            <div class="gh-step">
                <strong>3. Kodu yazın</strong>
                <p>Uygulamada bu site için 6 haneli bir kod belirdi (her 30 saniyede değişir). O anki kodu yazıp onaylayın.</p>
                <form method="post" action="<?php echo esc_url($post); ?>" style="display:flex;gap:.5rem;flex-wrap:wrap">
                    <?php wp_nonce_field('ghkale_totp_confirm'); ?>
                    <input type="hidden" name="action" value="ghkale_totp_confirm">
                    <input type="text" name="ghkale_totp_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="123456" style="width:130px;font:18px var(--gh-font-mono);letter-spacing:.15em" required autofocus>
                    <button type="submit" class="button gh-b pri">Onayla ve aç</button>
                </form>
                <p style="color:var(--gh-ink-secondary);font-size:12px">Kurulum 30 dakika içinde tamamlanmalı; süre dolarsa yeniden başlatın.</p>
            </div>
        </div>
    </section>
        <?php return; endif; ?>
        <div class="gh-row"><div class="gh-row-main"><p class="gh-c-warn">Kurulum süresi doldu. Aşağıdan yeniden başlatın.</p></div></div>
    <?php endif; ?>

        <div class="gh-row">
            <div class="gh-row-main">
                <p><b>Ne gerekiyor:</b> telefonunuzda Google Authenticator ya da Microsoft Authenticator (ücretsiz). Kurulum yaklaşık 2 dakika: QR kodu okutup uygulamanın gösterdiği kodu yazacaksınız.</p>
            </div>
            <form method="post" action="<?php echo esc_url($post); ?>">
                <?php wp_nonce_field('ghkale_totp_begin'); ?>
                <input type="hidden" name="action" value="ghkale_totp_begin">
                <?php if (ghkale_totp_mail_required()): ?>
                    <input type="text" name="ghkale_mail_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required placeholder="E-postadaki kod" style="width:150px">
                <?php endif; ?>
                <button type="submit" class="button gh-b pri">Kurulumu başlat</button>
            </form>
        </div>
        <?php if (ghkale_totp_mail_required()):
            $mail_state = isset($_GET['ghkale_totp_mail']) ? sanitize_key($_GET['ghkale_totp_mail']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter
            $mail_text = array(
                'sent'  => 'Kod e-posta adresinize gönderildi. Gelen 6 haneli kodu yukarıya yazıp kurulumu başlatın.',
                'bad'   => 'Kod tutmadı ya da süresi doldu. Yeni kod isteyin.',
                'limit' => 'Çok sayıda kod istendi. 15 dakika sonra yeniden deneyin.',
                'fail'  => 'E-posta gönderilemedi. Sitenin e-posta ayarlarını kontrol edin ya da site yöneticisine başvurun.',
            );
        ?>
        <div class="gh-row">
            <div class="gh-row-main">
                <p><b>Önce e-posta onayı:</b> Bu sitede yöneticilere 2FA zorunlu ve kurulum süreniz doldu. Kurulumu yalnız hesabınızın e-postasına (<?php echo esc_html(preg_replace('/(?<=.).(?=[^@]*@)/u', '•', wp_get_current_user()->user_email)); ?>) gelen kodla başlatabilirsiniz; parolanızı ele geçiren biri 2FA'yı kendi telefonuna kuramasın diye.</p>
                <?php if (isset($mail_text[$mail_state])): ?><p class="<?php echo $mail_state === 'sent' ? '' : 'gh-c-warn'; ?>"><?php echo esc_html($mail_text[$mail_state]); ?></p><?php endif; ?>
            </div>
            <form method="post" action="<?php echo esc_url($post); ?>">
                <?php wp_nonce_field('ghkale_totp_mail_code'); ?>
                <input type="hidden" name="action" value="ghkale_totp_mail_code">
                <button type="submit" class="button gh-b sec">E-postama kod gönder</button>
            </form>
        </div>
        <?php endif; ?>
    </section>
    <?php
}
