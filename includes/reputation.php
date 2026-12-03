<?php
/**
 * Google itibar kontrolü: Google sitenizi "tehlikeli" olarak listelerse
 * Chrome ziyaretçiye kırmızı uyarı gösterir, arama trafiği çöker. Site sahibi
 * bunu genelde müşteriden duyar. Kale günde bir kez panel.sitehizi.com'a
 * sorar; panel Google Web Risk API'yi kullanır (anahtar panelde, eklentide
 * değil; Safe Browsing v4 ticari kullanıma kapalı). Panel bağlı değilse ya da
 * panelde anahtar yoksa elle kontrol bağlantıları gösterilir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_REPUTATION_URL', 'https://panel.sitehizi.com/api/v1/reputation');

function ghkale_reputation_threat_label($type) {
    $labels = array(
        'MALWARE' => 'kötü amaçlı yazılım',
        'SOCIAL_ENGINEERING' => 'aldatıcı site (oltalama)',
        'UNWANTED_SOFTWARE' => 'istenmeyen yazılım',
    );
    return $labels[$type] ?? strtolower($type);
}

/** Panele sorar, sonucu saklar ve döner. */
function ghkale_reputation_refresh($force = false) {
    $token = function_exists('ghkale_panel_site_token') ? ghkale_panel_site_token() : '';
    if (!$token) {
        $r = array('status' => 'not_connected');
    } else {
        $res = wp_remote_post(GHKALE_REPUTATION_URL, array(
            'timeout' => 20,
            'body' => array('site_token' => $token, 'force' => $force ? 1 : 0),
        ));
        $data = is_wp_error($res) ? null : json_decode(wp_remote_retrieve_body($res), true);
        if (is_array($data) && isset($data['status'])) {
            $r = array(
                'status' => sanitize_key($data['status']),
                'threats' => array_map('sanitize_text_field', (array) ($data['threats'] ?? array())),
                'checked_at' => (int) ($data['checked_at'] ?? 0),
                'flagged_since' => (int) ($data['flagged_since'] ?? 0),
            );
        } else {
            $prev = ghkale_reputation_get();
            // Bağlantı hatasında eski kesin sonuç korunur.
            if ($prev && in_array($prev['status'], array('clean', 'flagged'), true)) {
                return $prev;
            }
            $r = array('status' => 'error');
        }
    }
    $r['fetched_at'] = time();
    update_option('ghkale_reputation', $r, false);
    return $r;
}

function ghkale_reputation_get() {
    $r = get_option('ghkale_reputation');
    return is_array($r) && isset($r['status']) ? $r : null;
}

function ghkale_reputation_is_flagged() {
    $r = ghkale_reputation_get();
    return $r && $r['status'] === 'flagged';
}

add_action('ghkale_reputation_cron', function () {
    ghkale_reputation_refresh();
});
add_action('init', function () {
    if ((function_exists('ghkale_panel_site_token') && ghkale_panel_site_token() !== '') && !wp_next_scheduled('ghkale_reputation_cron')) {
        wp_schedule_event(time() + 5 * MINUTE_IN_SECONDS, 'daily', 'ghkale_reputation_cron');
    }
});

add_action('admin_post_ghkale_reputation_check', function () {
    if (!current_user_can('manage_options')) {
        wp_die('Yetkiniz yok.');
    }
    check_admin_referer('ghkale_reputation_check');
    ghkale_reputation_refresh(true);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-health#gh-reputation'));
    exit;
});

/** Sağlık sayfası kartı. */
function ghkale_reputation_render_card() {
    $r = ghkale_reputation_get();
    $status = $r['status'] ?? 'unknown';
    $host = preg_replace('~^www\.~i', '', (string) wp_parse_url(home_url(), PHP_URL_HOST));
    $tr_url = 'https://transparencyreport.google.com/safe-browsing/search?url=' . rawurlencode($host) . '&hl=tr';
    $gsc_url = 'https://search.google.com/search-console/security-issues';
    $chev = ghkale_ui_icon('chev', 14);
    $auto = in_array($status, array('clean', 'flagged'), true);
    ?>
    <section id="gh-reputation" class="gh-card gh-block">
        <div class="gh-row">
            <div class="gh-row-main">
                <div class="gh-row-title">
                    <?php if ($status === 'flagged'): ?>
                        <span class="gh-pill high">Uyarı var</span>Google bu siteyi tehlikeli olarak listeliyor
                    <?php elseif ($status === 'clean'): ?>
                        <span class="gh-pill ok">Temiz</span>Google'ın tehlikeli siteler listesinde değil
                    <?php else: ?>
                        <span class="gh-pill info">Elle kontrol</span>Google'ın tehlikeli siteler listesi
                    <?php endif; ?>
                </div>
                <?php if ($status === 'flagged'):
                    $types = implode(', ', array_map('ghkale_reputation_threat_label', (array) $r['threats'])); ?>
                    <p>Tür: <b><?php echo esc_html($types ?: 'belirtilmemiş'); ?></b><?php if (!empty($r['flagged_since'])) echo esc_html(' · ' . wp_date('d.m.Y H:i', $r['flagged_since']) . ' tarihinden beri'); ?>. Chrome, Firefox ve Safari ziyaretçilere sitenize girmeden önce kırmızı bir uyarı gösteriyor; Google aramasında da uyarı çıkabilir.</p>
                <?php elseif ($status === 'clean'): ?>
                    <p>Google bu siteyi kötü amaçlı yazılım ya da oltalama sitesi olarak işaretlerse tarayıcılar ziyaretçiye kırmızı uyarı gösterir. Kale bunu her gün kontrol eder; işaretlenirse burada ve Panel'de en üstte görürsünüz.</p>
                <?php elseif ($status === 'not_connected'): ?>
                    <p>Otomatik günlük kontrol için site panel.sitehizi.com'a bağlı olmalı (Bağlantı sekmesi). O zamana kadar aşağıdaki bağlantılardan elle bakabilirsiniz.</p>
                <?php else: ?>
                    <p>Google bu siteyi tehlikeli işaretlerse tarayıcılar ziyaretçiye kırmızı uyarı gösterir. Otomatik günlük kontrol henüz hazır değil; şimdilik aşağıdaki bağlantılardan elle bakabilirsiniz.</p>
                <?php endif; ?>
                <?php if ($auto && !empty($r['checked_at'])): ?>
                    <p style="color:var(--gh-ink-secondary);font-size:12px">Son kontrol: <?php echo esc_html(wp_date('d.m.Y H:i', $r['checked_at'])); ?> · Kaynak: Google Web Risk</p>
                <?php endif; ?>
            </div>
            <?php if ((function_exists('ghkale_panel_site_token') && ghkale_panel_site_token() !== '') && $status !== 'not_configured'): ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('ghkale_reputation_check'); ?>
                <input type="hidden" name="action" value="ghkale_reputation_check">
                <button type="submit" class="button gh-b <?php echo $status === 'flagged' ? 'pri' : 'sec'; ?>">Şimdi kontrol et</button>
            </form>
            <?php endif; ?>
        </div>

        <?php if ($status === 'flagged'): ?>
        <div class="gh-row"><div class="gh-row-main">
            <p><b>Ne yapmalı?</b></p>
            <ol class="gh-steps-plain" style="margin:0;padding-left:1.2em;display:grid;gap:.4rem;font-size:.86rem;line-height:1.6">
                <li><a href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-scan')); ?>">Tarama</a> sayfasından tam tarama yapın ve bulguları temizleyin. "Son 7 günde değişen dosyalar" bölümüne de bakın.</li>
                <li>Google Search Console'da <a href="<?php echo esc_url($gsc_url); ?>" target="_blank" rel="noopener">Güvenlik sorunları</a> raporunu açın; hangi sayfaların işaretlendiği orada yazar.</li>
                <li>Temizledikten sonra aynı rapordan "İnceleme isteyin" deyin. Google genelde 1–3 gün içinde uyarıyı kaldırır.</li>
                <li>Emin olamıyorsanız destek@sitehizi.com adresine yazın.</li>
            </ol>
        </div></div>
        <?php endif; ?>

        <details class="gh-disc">
            <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Elle kontrol etmek için</summary>
            <ul class="gh-flist">
                <li><span><a href="<?php echo esc_url($tr_url); ?>" target="_blank" rel="noopener">Google Şeffaflık Raporu</a> · alan adınızı Google'ın listesinde sorgular</span></li>
                <li><span><a href="<?php echo esc_url($gsc_url); ?>" target="_blank" rel="noopener">Search Console → Güvenlik sorunları</a> · siteniz Search Console'a ekliyse en kesin kaynak</span></li>
            </ul>
        </details>
    </section>
    <?php
}
