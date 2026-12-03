<?php
/**
 * Kale e-postaları tek yerden gider (0.9.95).
 *
 * Önceden on kadar dosya doğrudan wp_mail çağırıyordu: aynı olay
 * tekrarlanınca (saldırı sırasında oturum uyarısı, peş peşe engel) e-posta
 * kutusu doluyordu; gönderim başarısız olunca da kimse fark etmiyordu.
 *
 * Kurallar:
 * - Aynı uyarı (aynı konu satırı ya da aynı 'kind') kısma süresi içinde
 *   yeniden gelirse gönderilmez, sayılır. Bir sonraki e-postanın başına
 *   "bu arada N kez daha oldu" yazılır; yeni olay gelmezse saatlik özet
 *   bekleyenleri gönderir. Varsayılan süre 15 dakika.
 * - Her deneme (gönderildi / gönderilemedi / bekletildi) son 40 kayıtta
 *   tutulur; gönderilemediyse sunucunun hatası da yazılır (wp_mail_failed).
 * - Koruma > Bakım'daki "Test gönder" kısmaya takılmaz.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_NOTIFY_STATE', 'ghkale_notify_state');
define('GHKALE_NOTIFY_LOG', 'ghkale_notify_log');
define('GHKALE_NOTIFY_DEFAULT_WINDOW', 15 * MINUTE_IN_SECONDS);

function ghkale_notify_state() {
    $s = get_option(GHKALE_NOTIFY_STATE, array());
    return is_array($s) ? $s : array();
}

/**
 * Kale uyarısı gönderir. $args: to (varsayılan admin_email), window (saniye,
 * 0 = kısma yok), kind (kısma anahtarı; boşsa konu satırı).
 * Dönüş: gönderildiyse ya da kısma yüzünden bekletildiyse true.
 */
function ghkale_notify($subject, $lines, $args = array()) {
    $args = wp_parse_args($args, array(
        'to' => get_option('admin_email'),
        'window' => GHKALE_NOTIFY_DEFAULT_WINDOW,
        'kind' => '',
    ));
    $to = $args['to'];
    $body = is_array($lines) ? implode("\n", $lines) : (string) $lines;
    $window = (int) $args['window'];

    if ($window > 0) {
        $key = md5($args['kind'] !== '' ? (string) $args['kind'] : $subject);
        $state = ghkale_notify_state();
        $s = isset($state[$key]) && is_array($state[$key]) ? $state[$key] : null;
        if ($s && time() - (int) $s['last'] < $window) {
            $state[$key]['held'] = (int) ($s['held'] ?? 0) + 1;
            $state[$key]['held_subject'] = $subject;
            $state[$key]['held_body'] = $body;
            $state[$key]['held_to'] = $to;
            $state[$key]['window'] = $window;
            update_option(GHKALE_NOTIFY_STATE, $state, false);
            ghkale_notify_log_add($subject, $to, 'held', '');
            return true;
        }
        $held = $s ? (int) ($s['held'] ?? 0) : 0;
        if ($held > 0) {
            $body = sprintf('Not: Önceki e-postadan bu yana aynı uyarı %d kez daha oluştu. E-posta kutunuz dolmasın diye her biri ayrı gönderilmedi.', $held) . "\n\n" . $body;
        }
        $state[$key] = array('last' => time(), 'held' => 0, 'window' => $window);
        update_option(GHKALE_NOTIFY_STATE, $state, false);
    }

    return ghkale_notify_send($to, $subject, $body);
}

/** Kısmasız gönderim + sonuç kaydı. */
function ghkale_notify_send($to, $subject, $body) {
    $GLOBALS['ghkale_notify_last_error'] = '';
    $catch = function ($wp_error) {
        if (is_wp_error($wp_error)) {
            $GLOBALS['ghkale_notify_last_error'] = $wp_error->get_error_message();
        }
    };
    add_action('wp_mail_failed', $catch);
    $sent = (bool) wp_mail($to, $subject, $body);
    remove_action('wp_mail_failed', $catch);
    $error = '';
    if (!$sent) {
        $error = (string) $GLOBALS['ghkale_notify_last_error'];
        if ($error === '') {
            $error = 'WordPress e-postayı gönderemedi; sunucunun e-posta gönderimi kapalı olabilir.';
        }
    }
    ghkale_notify_log_add($subject, $to, $sent ? 'sent' : 'failed', $error);
    return $sent;
}

function ghkale_notify_log_add($subject, $to, $result, $error) {
    $log = get_option(GHKALE_NOTIFY_LOG, array());
    $log = is_array($log) ? $log : array();
    array_unshift($log, array(
        'at' => time(),
        'subject' => mb_substr((string) $subject, 0, 160),
        'to' => is_array($to) ? implode(', ', $to) : (string) $to,
        'result' => $result,
        'error' => mb_substr((string) $error, 0, 300),
    ));
    update_option(GHKALE_NOTIFY_LOG, array_slice($log, 0, 40), false);
}

/** Saatlik: süresi dolmuş ama bekleyen uyarısı olan konular için özet gönderir. */
add_action('ghkale_notify_flush', 'ghkale_notify_flush');
function ghkale_notify_flush() {
    $state = ghkale_notify_state();
    $changed = false;
    foreach ($state as $key => $s) {
        if (!is_array($s)) {
            unset($state[$key]);
            $changed = true;
            continue;
        }
        $window = (int) ($s['window'] ?? GHKALE_NOTIFY_DEFAULT_WINDOW);
        $age = time() - (int) ($s['last'] ?? 0);
        $held = (int) ($s['held'] ?? 0);
        if ($held > 0 && $age >= $window) {
            $body = sprintf('Son e-postadan bu yana aynı uyarı %d kez daha oluştu. En sonuncusunun ayrıntısı aşağıda.', $held) . "\n\n" . (string) ($s['held_body'] ?? '');
            ghkale_notify_send($s['held_to'] ?? get_option('admin_email'), 'Özet: ' . (string) ($s['held_subject'] ?? 'SiteHızı Kale uyarısı'), $body);
            $state[$key] = array('last' => time(), 'held' => 0, 'window' => $window);
            $changed = true;
        } elseif ($held === 0 && $age > 7 * DAY_IN_SECONDS) {
            unset($state[$key]);
            $changed = true;
        }
    }
    if ($changed) {
        update_option(GHKALE_NOTIFY_STATE, $state, false);
    }
}

add_action('init', function () {
    if (!wp_next_scheduled('ghkale_notify_flush')) {
        wp_schedule_event(time() + 600, 'hourly', 'ghkale_notify_flush');
    }
});

/* ---------------------------------------------------------------------
 * Koruma > Bakım: alıcı, Test gönder, son gönderimler
 * ------------------------------------------------------------------- */

add_action('admin_post_ghkale_notify_test', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_notify_test');
    $to = get_option('admin_email');
    $ok = ghkale_notify_send($to, 'SiteHızı Kale: Deneme e-postası', implode("\n", array(
        'Bu e-posta SiteHızı Kale\'nin bildirim ayarını denemek için gönderildi.',
        'Bunu okuyabiliyorsanız güvenlik uyarıları size ulaşıyor demektir.',
        '',
        'Site: ' . home_url(),
        'Zaman: ' . wp_date('d.m.Y H:i'),
    )));
    $log = get_option(GHKALE_NOTIFY_LOG, array());
    set_transient('ghkale_notify_test_' . get_current_user_id(), array(
        'ok' => $ok,
        'to' => $to,
        'error' => $ok ? '' : (string) ($log[0]['error'] ?? ''),
    ), 120);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=bakim#gh-notify'));
    exit;
});

function ghkale_notify_render_admin_section() {
    $uid = get_current_user_id();
    $test = get_transient('ghkale_notify_test_' . $uid);
    delete_transient('ghkale_notify_test_' . $uid);
    $log = get_option(GHKALE_NOTIFY_LOG, array());
    $log = is_array($log) ? array_slice($log, 0, 10) : array();
    $labels = array('sent' => array('ok', 'Gönderildi'), 'failed' => array('low', 'Gönderilemedi'), 'held' => array('mid', 'Özete eklendi'));
    ?>
    <h2 id="gh-notify" style="margin-top:0">E-posta Uyarıları</h2>
    <p style="font-size:0.9rem;line-height:1.6;color:#3D3C37;max-width:75ch">Kale'nin uyarıları sitenin yönetici e-posta adresine gider: <strong><?php echo esc_html(get_option('admin_email')); ?></strong> (Ayarlar → Genel'den değişir). Aynı uyarı 15 dakika içinde tekrarlanırsa ayrı e-posta gönderilmez; kaç kez tekrarlandığı bir sonraki e-postada ya da saatlik özette yazılır.</p>

    <?php if (is_array($test)): ?>
        <?php if ($test['ok']): ?>
            <p style="background:var(--gh-muted-bg);color:var(--gh-success);border-radius:10px;padding:0.75rem 1rem">Deneme e-postası <strong><?php echo esc_html($test['to']); ?></strong> adresine gönderildi. Birkaç dakika içinde gelen kutusunda (gelmezse istenmeyen klasöründe) görünmeli.</p>
        <?php else: ?>
            <p style="background:var(--gh-danger-bg);color:var(--gh-danger-ink);border-radius:10px;padding:0.75rem 1rem"><strong>Deneme e-postası gönderilemedi.</strong> Sunucunun cevabı: <?php echo esc_html($test['error']); ?><br>Sunucunuz e-postayı doğrudan gönderemiyor olabilir. Bir SMTP eklentisiyle (FluentSMTP, WP Mail SMTP) e-postayı hosting ya da Gmail/Yandex hesabınız üzerinden göndermek çoğu zaman çözer.</p>
        <?php endif; ?>
    <?php endif; ?>

    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin:0.4rem 0 1rem">
        <?php wp_nonce_field('ghkale_notify_test'); ?>
        <input type="hidden" name="action" value="ghkale_notify_test">
        <button type="submit" class="button gh-b sm sec">Test gönder</button>
    </form>

    <?php if ($log): ?>
        <table class="widefat striped" style="max-width:900px">
            <thead><tr><th style="width:120px">Zaman</th><th>Konu</th><th style="width:150px">Durum</th></tr></thead>
            <tbody>
            <?php foreach ($log as $row): $l = $labels[$row['result']] ?? array('mid', $row['result']); ?>
                <tr>
                    <td><?php echo esc_html(wp_date('d.m.Y H:i', (int) $row['at'])); ?></td>
                    <td><?php echo esc_html($row['subject']); ?><?php if (!empty($row['error'])): ?><br><span style="color:var(--gh-danger-ink);font-size:0.82rem"><?php echo esc_html($row['error']); ?></span><?php endif; ?></td>
                    <td><span class="gh-pill <?php echo esc_attr($l[0]); ?>"><?php echo esc_html($l[1]); ?></span></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php else: ?>
        <p style="color:#666;font-size:0.88rem">Henüz uyarı gönderilmedi.</p>
    <?php endif; ?>
    <?php
}
