<?php
/**
 * Koruma garantisi koşulları. Hiçbir ürün "hacklenmez" diyemez; verilebilecek
 * garanti "koşullar sağlanırken hacklenirse temizlik bizden"dir. Koşulları
 * Kale kendisi ölçer ve her gün kaydeder; hacklenme anında "koşullar
 * sağlanıyor muydu" sorusunun cevabı bu kayıttır.
 *
 * Vaat cümlesi (ghkale_guarantee_offer seçeneği) boşken kart yalnız "Koruma
 * kontrol listesi" olarak görünür -- garantinin kapsamı/şartları kesinleşince
 * seçenek doldurulur (kullanıcı kararı bekliyor, 29.10.2026).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_GUARANTEE_SCAN_MAX_AGE_DAYS', 7);
define('GHKALE_GUARANTEE_LOG_DAYS', 120);

/**
 * Koşullar: her biri array(key, label, ok: true|false|null, detail, url, cta).
 * ok=null: henüz ölçülmedi (sağlanmamış sayılır).
 */
function ghkale_guarantee_conditions() {
    $s = ghkale_ui_summary();
    $out = array();

    $vuln = function_exists('ghkale_vuln_state') ? ghkale_vuln_state() : null;
    $need = $vuln ? ghkale_vuln_needs_action() : array();
    $out[] = array('key' => 'vuln', 'label' => 'Açığı olan eklenti/tema kalmamış ya da otomatik güncelleniyor',
        'ok' => $vuln ? !$need : null,
        'detail' => !$vuln ? 'Henüz kontrol edilmedi.' : ($need ? count($need) . ' eklenti/temada elle müdahale gerekiyor: ' . implode(', ', wp_list_pluck($need, 'name')) : 'Sorun yok.'),
        'url' => admin_url('admin.php?page=guvenhizi-health#gh-vuln'), 'cta' => 'Ayrıntı');

    $probe = function_exists('ghkale_uploads_php_last_probe') ? ghkale_uploads_php_last_probe() : null;
    $fresh = $probe && $probe['at'] > time() - 8 * DAY_IN_SECONDS && $probe['result'] !== 'unknown';
    $out[] = array('key' => 'uploads_php', 'label' => 'Yükleme klasöründe PHP çalışmıyor',
        'ok' => $fresh ? $probe['result'] === 'blocked' : null,
        'detail' => !$fresh ? 'Henüz ölçülmedi.' : ($probe['result'] === 'blocked' ? 'Deneme isteğiyle doğrulandı.' : 'Yükleme klasöründeki PHP dosyaları çalışabiliyor.'),
        'url' => admin_url('admin.php?page=guvenhizi-protection'), 'cta' => 'Korumada aç');

    $bf = ghkale_hardening_is_enabled('bruteforce');
    $out[] = array('key' => 'bruteforce', 'label' => 'Kaba Kuvvet Kilidi açık', 'ok' => $bf,
        'detail' => $bf ? 'Art arda yanlış parola denemeleri kilitleniyor.' : 'Kapalı.',
        'url' => admin_url('admin.php?page=guvenhizi-protection'), 'cta' => 'Korumada aç');

    $missing = function_exists('ghkale_admin_2fa_missing') ? ghkale_admin_2fa_missing() : array();
    $out[] = array('key' => 'admin_2fa', 'label' => 'Tüm yöneticilerde iki adımlı doğrulama (2FA) var', 'ok' => !$missing,
        'detail' => $missing ? '2FA kurulu olmayan yönetici: ' . implode(', ', wp_list_pluck($missing, 'user_login')) : 'Hepsinde kurulu.',
        'url' => admin_url('admin.php?page=guvenhizi-protection&tab=kimlik'), 'cta' => '2FA kur');

    $h16 = null;
    foreach ($s['health_checks'] as $c) {
        if (($c['id'] ?? '') === 'H-16') {
            $h16 = !empty($c['pass']);
        }
    }
    $out[] = array('key' => 'backup', 'label' => 'Düzenli yedek alınıyor', 'ok' => $h16,
        'detail' => $h16 === null ? 'Sağlık kontrolü henüz çalıştırılmadı.' : ($h16 ? 'Yedekleme eklentisi ya da hosting yedeği var.' : 'Yedek bulunamadı.'),
        'url' => admin_url('admin.php?page=guvenhizi-health'), 'cta' => 'Ayrıntı');

    $ls = $s['last_scan'];
    $scan_fresh = $ls && $ls['status'] === 'completed' && strtotime($ls['started_at']) > current_time('timestamp') - GHKALE_GUARANTEE_SCAN_MAX_AGE_DAYS * DAY_IN_SECONDS;
    $open = count($s['buckets']['review']) + count($s['buckets']['confirm']);
    $out[] = array('key' => 'scan_clean', 'label' => 'Son ' . GHKALE_GUARANTEE_SCAN_MAX_AGE_DAYS . ' günde taranmış ve bakılmayı bekleyen bulgu yok',
        'ok' => $scan_fresh && !$open,
        'detail' => !$ls ? 'Henüz tarama yapılmadı.' : (!$scan_fresh ? 'Son tarama ' . ghkale_ui_ago($ls['started_at']) . '.' : ($open ? $open . ' bulgu bakılmayı bekliyor.' : 'Temiz.')),
        'url' => admin_url('admin.php?page=guvenhizi-scan'), 'cta' => 'Taramaya git');


    return $out;
}

function ghkale_guarantee_is_met($conds = null) {
    foreach ($conds ?: ghkale_guarantee_conditions() as $c) {
        if ($c['ok'] !== true) {
            return false;
        }
    }
    return true;
}

/** Günlük kayıt: tarih => array(met, eksik koşul anahtarları). */
function ghkale_guarantee_record() {
    $conds = ghkale_guarantee_conditions();
    $log = get_option('ghkale_guarantee_log', array());
    $log = is_array($log) ? $log : array();
    $log[wp_date('Y-m-d')] = array(
        'met' => ghkale_guarantee_is_met($conds),
        'missing' => array_values(wp_list_pluck(array_filter($conds, function ($c) { return $c['ok'] !== true; }), 'key')),
    );
    ksort($log);
    $log = array_slice($log, -GHKALE_GUARANTEE_LOG_DAYS, null, true);
    update_option('ghkale_guarantee_log', $log, false);
}

add_action('ghkale_guarantee_cron', function () {
    if (function_exists('ghkale_uploads_php_probe')) {
        ghkale_uploads_php_probe();
    }
    ghkale_guarantee_record();
});
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_guarantee_cron')) {
        wp_schedule_event(time() + 15 * MINUTE_IN_SECONDS, 'daily', 'ghkale_guarantee_cron');
    }
});

add_action('admin_post_ghkale_guarantee_check', function () {
    if (!current_user_can('manage_options')) {
        wp_die('Yetkiniz yok.');
    }
    check_admin_referer('ghkale_guarantee_check');
    if (function_exists('ghkale_uploads_php_probe')) {
        ghkale_uploads_php_probe();
    }
    if (function_exists('ghkale_vuln_refresh')) {
        ghkale_vuln_refresh();
    }
    ghkale_guarantee_record();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-dashboard#gh-guarantee'));
    exit;
});

/** Panel kartı. */
function ghkale_guarantee_render_card() {
    $conds = ghkale_guarantee_conditions();
    $met = ghkale_guarantee_is_met($conds);
    $miss = count(array_filter($conds, function ($c) { return $c['ok'] !== true; }));
    $offer = trim((string) get_option('ghkale_guarantee_offer', ''));
    $log = get_option('ghkale_guarantee_log', array());
    $last30 = is_array($log) ? array_slice($log, -30, null, true) : array();
    $days_met = count(array_filter($last30, function ($e) { return !empty($e['met']); }));
    $chev = ghkale_ui_icon('chev', 14);
    ?>
    <section id="gh-guarantee" class="gh-block" aria-labelledby="gh-h-guarantee">
        <div class="gh-block-head">
            <h2 id="gh-h-guarantee" class="gh-h2"><?php echo $offer ? 'Koruma garantisi' : 'Koruma kontrol listesi'; ?></h2>
            <p><?php echo esc_html($offer ?: 'Hacklenen sitelerin büyük çoğunluğu bu maddelerden birinden girilir. Hepsi sağlanırken risk en aza iner.'); ?></p>
        </div>
        <div class="gh-card">
            <div class="gh-row">
                <div class="gh-row-main">
                    <div class="gh-row-title">
                        <?php if ($met): ?><span class="gh-pill ok">Sağlanıyor</span>Tüm koşullar sağlanıyor
                        <?php else: ?><span class="gh-pill mid"><?php echo (int) $miss; ?> eksik</span><?php echo (int) (count($conds) - $miss); ?>/<?php echo count($conds); ?> koşul sağlanıyor<?php endif; ?>
                    </div>
                    <?php if ($last30): ?><p style="color:var(--gh-ink-secondary);font-size:12px">Her gün kaydedilir · son <?php echo count($last30); ?> günlük kayıtta tüm koşulların sağlandığı gün: <?php echo (int) $days_met; ?></p><?php endif; ?>
                </div>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('ghkale_guarantee_check'); ?>
                    <input type="hidden" name="action" value="ghkale_guarantee_check">
                    <button type="submit" class="button gh-b sec">Şimdi kontrol et</button>
                </form>
            </div>
            <?php foreach ($conds as $c): if ($c['ok'] === true) continue; ?>
            <div class="gh-row">
                <div class="gh-row-main">
                    <div class="gh-row-title"><span class="gh-res bad"><?php echo wp_kses(ghkale_ui_icon('x'), ghkale_ui_kses_allowed()); ?></span><?php echo esc_html($c['label']); ?></div>
                    <p><?php echo esc_html($c['detail']); ?></p>
                </div>
                <a class="button gh-b sec" href="<?php echo esc_url($c['url']); ?>"><?php echo esc_html($c['cta']); ?></a>
            </div>
            <?php endforeach; ?>
            <?php $ok_list = array_filter($conds, function ($c) { return $c['ok'] === true; }); if ($ok_list): ?>
            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Sağlanan koşullar (<?php echo count($ok_list); ?>)</summary>
                <ul class="gh-flist">
                    <?php foreach ($ok_list as $c): ?><li><span><?php echo wp_kses(ghkale_ui_icon('ok'), ghkale_ui_kses_allowed()); ?> <?php echo esc_html($c['label']); ?></span><span style="color:var(--gh-ink-secondary)"><?php echo esc_html($c['detail']); ?></span></li><?php endforeach; ?>
                </ul>
            </details>
            <?php endif; ?>
        </div>
    </section>
    <?php
}
