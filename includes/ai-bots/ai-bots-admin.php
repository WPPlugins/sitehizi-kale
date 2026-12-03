<?php
/**
 * Yapay zekâ botları sayfası (0.9.74). Mantık: ai-bots.php.
 */
if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_aib_read', function () {
    if (!current_user_can('manage_options')) wp_die('forbidden', 403);
    check_admin_referer('ghkale_aib_read');
    if ((int) get_option('ghkale_aib_db') !== GHKALE_AIB_DB_VER) ghkale_aib_install();
    ghkale_aib_log_path(true);
    delete_transient('ghkale_aib_robots');
    $r = ghkale_aib_read_log();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-ai-bots&ghkale_aib_done=' . ($r === null ? 'nolog' : (int) $r['bots'])));
    exit;
});

add_action('admin_post_ghkale_aib_settings', function () {
    if (!current_user_can('manage_options')) wp_die('forbidden', 403);
    check_admin_referer('ghkale_aib_settings');
    $verify = !empty($_POST['verify_ips']);
    update_option('ghkale_aib_verify_ips', $verify ? 1 : 0, false);
    foreach (array_keys(ghkale_aib_catalog()) as $bot) {
        delete_transient('ghkale_aib_r_' . $bot);
        if (!$verify) delete_option('ghkale_aib_r_last_' . $bot); // kapatılınca indirilmiş listeler de silinir
    }
    $msg = 'saved';
    if (!defined('GHKALE_AIB_LOG_PATH')) {
        $file = isset($_POST['log_file']) ? trim(sanitize_text_field(wp_unslash($_POST['log_file']))) : '';
        if ($file !== '' && !(@is_file($file) && @is_readable($file))) {
            $msg = 'badlog';
        } else {
            update_option('ghkale_aib_log_file', $file, false);
            delete_option('ghkale_aib_pos');
            ghkale_aib_log_path(true);
        }
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-ai-bots&ghkale_aib_set=' . $msg));
    exit;
});

function ghkale_render_ai_bots_page() {
    $days = 30;
    $cat = ghkale_aib_catalog();
    $sum = ghkale_aib_summary($days);
    $log = ghkale_aib_log_path();
    $last = get_option('ghkale_aib_last_read');
    $robots = ghkale_aib_robots_txt();
    $real = 0; $ai = 0; $fake = 0; $aiBots = 0;
    foreach ($sum as $k => $r) {
        $ok = (int) $r['v'] + (int) $r['u'];
        $fake += (int) $r['s'];
        if (isset($cat[$k]) && $cat[$k][2] !== 'index') { $ai += $ok; if ($ok) $aiBots++; }
        $real += $ok;
    }
    $top = ghkale_aib_top_paths($days, 15);
    $n = fn($v) => number_format_i18n((int) $v);
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-ai-bots'); ?>

        <?php if (isset($_GET['ghkale_aib_done'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <div class="notice notice-success"><p><?php echo $_GET['ghkale_aib_done'] === 'nolog' ? 'Sunucu kaydı bulunamadı; sayım PHP üzerinden sürüyor.' : 'Kayıt okundu: ' . esc_html((int) $_GET['ghkale_aib_done']) . ' yeni bot isteği eklendi.'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?></p></div>
        <?php endif; ?>

        <?php if (isset($_GET['ghkale_aib_set'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
            <?php if ($_GET['ghkale_aib_set'] === 'badlog'): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter ?>
                <div class="notice notice-error"><p>Kayıt dosyası bulunamadı ya da okunamıyor. Yolu ve dosya izinlerini kontrol edin; diğer ayarlar kaydedildi.</p></div>
            <?php else: ?>
                <div class="notice notice-success"><p>Ayarlar kaydedildi.</p></div>
            <?php endif; ?>
        <?php endif; ?>

        <section class="gh-block">
            <div class="gh-block-head">
                <h2 class="gh-h2">Yapay zekâ botları</h2>
                <p>ChatGPT, Claude, Perplexity ve arama motorlarının botları son <?php echo (int) $days; ?> günde sitenizde neyi okudu.</p>
            </div>

            <div class="gh-card"><div class="gh-row">
                <div class="gh-row-main" style="flex:1;min-width:260px">
                    <?php if ($log): ?>
                        <span class="gh-pill ok" style="align-self:flex-start">Tam sayım</span>
                        <span class="gh-meta">Sunucunun erişim kaydından okunuyor; önbellekten verilen sayfalar da sayılır.
                        <?php if (is_array($last) && !empty($last['at'])): ?>Son okuma <?php echo esc_html(human_time_diff((int) $last['at'])); ?> önce.<?php endif; ?></span>
                    <?php else: ?>
                        <span class="gh-pill mid" style="align-self:flex-start">Eksik sayım</span>
                        <span class="gh-meta">Sunucu kaydı girilmedi ya da okunamıyor; yalnız WordPress'e ulaşan istekler sayılıyor. Sayfa önbelleği kullanıyorsanız botların çoğu ziyareti burada görünmez. Aşağıdaki Sayım ayarlarından kayıt dosyasının yolunu girebilirsiniz.</span>
                    <?php endif; ?>
                </div>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('ghkale_aib_read'); ?><input type="hidden" name="action" value="ghkale_aib_read">
                    <button type="submit" class="button">Şimdi güncelle</button>
                </form>
            </div></div>

            <div class="gh-tiles">
                <div class="gh-tile"><span class="gh-label">Yapay zekâ botu isteği</span><span class="big"><?php echo esc_html($n($ai)); ?></span><span class="detail"><?php echo (int) $aiBots; ?> farklı yapay zekâ botu geldi (arama motorları hariç).</span></div>
                <div class="gh-tile"><span class="gh-label">Arama motoru isteği</span><span class="big"><?php echo esc_html($n($real - $ai)); ?></span><span class="detail">Googlebot, Bingbot, Applebot. Google'ın yapay zekâ özetleri de Googlebot'un okuduğu sayfalardan beslenir.</span></div>
                <div class="gh-tile"><span class="gh-label">Taklit ya da şüpheli</span><span class="big"><?php echo esc_html($n($fake)); ?></span><span class="detail">Bot adını kullanan ama şirketin IP adreslerinden gelmeyen istekler; IP listesi olmayan botlarda ise var olmayan adresleri (ör. /.env) yoklayanlar. Çoğu açık arayan otomatik tarayıcılardır; aşağıdaki sayılara katılmaz.</span></div>
            </div>
        </section>

        <section class="gh-block">
            <div class="gh-block-head"><h2 class="gh-h2">Sayım ayarları</h2><p>İkisi de isteğe bağlı. Kapalıyken Kale bu ekran için dışarıya hiçbir istek göndermez.</p></div>
            <div class="gh-card">
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="gh-prose" style="padding-top:1.1rem;padding-bottom:1.1rem">
                    <?php wp_nonce_field('ghkale_aib_settings'); ?><input type="hidden" name="action" value="ghkale_aib_settings">
                    <p><label><input type="checkbox" name="verify_ips" value="1" <?php checked(ghkale_aib_verify_enabled()); ?>>
                        <strong>Bot IP adreslerini doğrula</strong></label><br>
                        <span class="gh-meta">Açarsanız OpenAI, Perplexity, Google, Microsoft (Bing) ve Apple'ın yayımladığı bot IP listeleri günde bir kez indirilir; bot adını taklit eden istekler ayıklanır. İndirme sırasında bu şirketler sunucunuzun IP adresini görür, başka bilgi gönderilmez. Kapalıyken bot istekleri adına göre sayılır.</span></p>
                    <p><label for="gh-aib-log"><strong>Sunucu erişim kaydı dosyası</strong></label><br>
                        <?php if (defined('GHKALE_AIB_LOG_PATH')): ?>
                            <code><?php echo esc_html(GHKALE_AIB_LOG_PATH); ?></code> <span class="gh-meta">(wp-config.php'deki GHKALE_AIB_LOG_PATH sabitinden)</span>
                        <?php else: ?>
                            <input type="text" id="gh-aib-log" name="log_file" class="regular-text code" value="<?php echo esc_attr((string) get_option('ghkale_aib_log_file', '')); ?>" placeholder="/var/log/nginx/ornek.com-access.log"><br>
                            <span class="gh-meta">Hosting panelinizdeki "Erişim kayıtları / Access logs" dosyasının tam yolu. Girilirse önbellekten verilen sayfalar dahil her bot ziyareti sayılır; boş bırakılırsa yalnız WordPress'e ulaşan istekler sayılır.</span>
                        <?php endif; ?></p>
                    <p><button type="submit" class="button">Kaydet</button></p>
                </form>
            </div>
        </section>

        <section class="gh-block">
            <div class="gh-block-head"><h2 class="gh-h2">Botlar</h2><p>Şirketler eğitim botu ile arama botunu ayırır. OpenAI ve Anthropic'in açıklamasına göre eğitim botunu engellemek, o şirketin arama sonuçlarında görünmenizi engellemez.</p></div>
            <div class="gh-card" style="overflow-x:auto">
                <table class="widefat striped" style="border:0;min-width:720px">
                    <thead><tr><th>Bot</th><th>Ne için gelir</th><th style="text-align:right">İstek (<?php echo (int) $days; ?> gün)</th><th>Son görülme</th><th>Kimlik</th><th>robots.txt</th></tr></thead>
                    <tbody>
                    <?php foreach ($cat as $k => $b):
                        $r = $sum[$k] ?? null; $ok = $r ? (int) $r['v'] + (int) $r['u'] : 0;
                        $blk = ghkale_aib_robots_blocks($robots, $b[0] === 'Meta-ExternalAgent' ? 'meta-externalagent' : $b[0]);
                        $err = $r ? (int) $r['s4'] + (int) $r['s5'] : 0; ?>
                        <tr>
                            <td><strong><?php echo esc_html($b[0]); ?></strong><br><span class="gh-meta"><?php echo esc_html($b[1]); ?></span></td>
                            <td><?php echo esc_html(ghkale_aib_purpose_label($b[2])); ?></td>
                            <td style="text-align:right;font-variant-numeric:tabular-nums"><?php echo $ok ? esc_html($n($ok)) : '<span class="gh-meta">—</span>'; ?>
                                <?php if ($ok && $err > $ok * 0.2): ?><br><span class="gh-pill mid" title="Bu botun isteklerinin bir kısmı hata (4xx/5xx) aldı."><?php echo esc_html($n($err)); ?> hata</span><?php endif; ?></td>
                            <td><?php echo $r && $r['last'] ? esc_html(wp_date('j M', strtotime($r['last']))) : '<span class="gh-meta">gelmedi</span>'; ?></td>
                            <td><?php if (!$ok): ?><span class="gh-meta">—</span>
                                <?php elseif (empty($b[4])): ?><span class="gh-pill low" title="Bu şirket IP listesi yayımlamıyor; bot adına ve isteğin var olan bir sayfaya gidip gitmediğine bakıldı.">adına göre</span>
                                <?php elseif (!ghkale_aib_verify_enabled() && (int) $r['v'] === 0): ?><span class="gh-pill low" title="IP doğrulaması kapalı; Sayım ayarlarından açabilirsiniz.">doğrulama kapalı</span>
                                <?php elseif ((int) $r['u'] > 0 && (int) $r['v'] === 0): ?><span class="gh-pill low" title="IP doğrulanamadı (Cloudflare arkasında gerçek IP görünmüyor olabilir).">doğrulanamadı</span>
                                <?php else: ?><span class="gh-pill ok" title="IP adresleri şirketin yayımladığı listede.">doğrulandı</span><?php endif; ?>
                                <?php if ($r && (int) $r['s'] > 0): ?><br><span class="gh-meta"><?php echo esc_html($n($r['s'])); ?> taklit/şüpheli ayıklandı</span><?php endif; ?></td>
                            <td><?php if ($k === 'google-agent'): ?><span class="gh-meta" title="Google, kullanıcının isteğiyle gelen bu ajanın genelde robots.txt kurallarına bakmadığını belirtiyor. Erişimi Cloudflare ya da güvenlik duvarı kuralları belirler.">uygulanmaz</span><?php else: echo $blk === null ? '<span class="gh-meta">okunamadı</span>' : ($blk ? '<span class="gh-pill high">engelli</span>' : '<span class="gh-pill ok">izinli</span>'); endif; ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </section>

        <section class="gh-block">
            <div class="gh-block-head"><h2 class="gh-h2">Yapay zekâ botlarının en çok okuduğu sayfalar</h2><p>Arama motorları hariç. Taklit istekler sayılmaz.</p></div>
            <div class="gh-card">
                <?php if (!$top): ?>
                    <div class="gh-row"><span class="gh-meta">Henüz kayıt yok. Botlar sitenize geldikçe burada görünecek.</span></div>
                <?php else: foreach ($top as $t): $names = array_map(fn($b) => $cat[$b][0] ?? $b, explode(',', (string) $t['bots'])); ?>
                    <div class="gh-row" style="padding:.7rem 1.35rem">
                        <div class="gh-row-main" style="flex:1;min-width:0;overflow-wrap:anywhere"><code><?php echo esc_html($t['path']); ?></code><br><span class="gh-meta"><?php echo esc_html(implode(', ', $names)); ?></span></div>
                        <strong style="font-variant-numeric:tabular-nums"><?php echo esc_html($n($t['hits'])); ?></strong>
                    </div>
                <?php endforeach; endif; ?>
            </div>
        </section>

        <section class="gh-block">
            <div class="gh-card"><div class="gh-prose" style="padding-top:1.1rem">
                <p><strong>Bu sayılar ne anlatır, ne anlatmaz?</strong></p>
                <ul>
                    <li>Bir botun sayfanızı okuması, o sayfanın ChatGPT ya da Google'ın yapay zekâ cevaplarında kaynak gösterileceği anlamına gelmez. Ama hiç okunmayan bir sayfa kaynak da gösterilemez.</li>
                    <li>"Kullanıcı isteği" botları (ChatGPT-User, Claude-User, Perplexity-User), birisi yapay zekâya sitenizle ilgili bir şey sorduğunda o an gelir. Bunlar ilgi göstergesidir.</li>
                    <li>Önemli bir sayfanız hiç okunmuyorsa önce robots.txt'te engelli olup olmadığına, sonra site haritasında ve iç bağlantılarda yer alıp almadığına bakın.</li>
                </ul>
            </div></div>
        </section>
    </div>
    <?php
}
