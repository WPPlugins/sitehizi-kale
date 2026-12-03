<?php
/**
 * Faz 1 admin UI: trigger a scan, see results. Synchronous (a full scan of
 * this staging site's ~16K files took 2-3s in real testing) — no
 * AJAX/background job needed yet. That will need revisiting once real
 * customer sites (potentially much larger) are the norm.
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_post_ghkale_run_scan', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_run_scan');
    ghkale_scan_run('full');
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-scan&ghkale_scanned=1'));
    exit;
});

/**
 * A finding's status changes (never deleted, see schema.php's own comment)
 * -- this just lets the admin mark something as reviewed/ignored so it
 * stops cluttering the "open" list. No remediation action here; that's a
 * later, separate module.
 */

add_action('admin_post_ghkale_reset_admin_password', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_reset_admin_password');
    $target_user_id = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;
    $result = $target_user_id ? ghkale_reset_admin_password($target_user_id) : array('ok' => false, 'error' => 'Geçersiz kullanıcı.');

    if ($result['ok']) {
        // Never in the URL (server/access logs, browser history, Referer
        // headers) -- a short-lived transient keyed to the acting admin's
        // own ID, read and immediately deleted by the render function below.
        set_transient('ghkale_new_password_' . get_current_user_id(), array(
            'user_login' => $result['user_login'],
            'new_password' => $result['new_password'],
        ), 60);
        wp_safe_redirect(admin_url('admin.php?page=guvenhizi-health&ghkale_pw_reset=1'));
    } else {
        wp_safe_redirect(add_query_arg('ghkale_pw_reset_error', rawurlencode($result['error']), admin_url('admin.php?page=guvenhizi-health')));
    }
    exit;
});

add_action('admin_post_ghkale_run_health', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_run_health');
    ghkale_health_run();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-health&ghkale_checked=1'));
    exit;
});

add_action('admin_post_ghkale_ignore_finding', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_ignore_finding');
    global $wpdb;
    $finding_id = isset($_POST['finding_id']) ? (int) $_POST['finding_id'] : 0;
    $finding = $finding_id ? $wpdb->get_row($wpdb->prepare("SELECT * FROM %i WHERE id = %d", ghkale_findings_table_name(), $finding_id), ARRAY_A) : null;
    if ($finding) {
        ghkale_scan_ignore_finding($finding);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-scan'));
    exit;
});


/** Şüpheli wp-cron görevini (bulgunun hook adı) tüm argümanlarıyla kaldırır, sonra bulguyu kapatır. */
add_action('admin_post_ghkale_clear_cron', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_clear_cron');
    global $wpdb;
    $finding_id = isset($_POST['finding_id']) ? (int) $_POST['finding_id'] : 0;
    $finding = $wpdb->get_row($wpdb->prepare("SELECT * FROM %i WHERE id = %d AND source = 'db-cron'", ghkale_findings_table_name(), $finding_id), ARRAY_A);
    if ($finding && preg_match('/^cron#(.+)$/', $finding['file_path'], $m)) {
        wp_unschedule_hook($m[1]);
        $wpdb->update(ghkale_findings_table_name(), array('status' => 'repaired', 'resolved_at' => current_time('mysql')), array('id' => $finding_id));
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-scan'));
    exit;
});

/** Sağlık H-16: hosting yedeği beyanı (siteden görülemiyor). */
add_action('admin_post_ghkale_backup_host_ack', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_backup_host_ack');
    update_option('ghkale_backup_host_ack', time(), false);
    ghkale_health_run();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-health&ghkale_checked=1'));
    exit;
});

add_action('admin_post_ghkale_unignore', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_unignore');
    ghkale_scan_unignore(sanitize_key($_POST['ignore_key'] ?? ''));
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-scan#gh-ignored'));
    exit;
});

/** Bilinen-kaynak grubunun "Hepsini yoksay" düğmesi -- yalnız son taramanın açık bulguları. */
add_action('admin_post_ghkale_ignore_findings', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_ignore_findings');
    global $wpdb;
    $ids = array_filter(array_map('intval', explode(',', (string) sanitize_text_field(wp_unslash($_POST['finding_ids'] ?? '')))));
    foreach ($ids as $finding_id) {
        $finding = $wpdb->get_row($wpdb->prepare("SELECT * FROM %i WHERE id = %d AND status = 'open'", ghkale_findings_table_name(), $finding_id), ARRAY_A);
        if ($finding) {
            ghkale_scan_ignore_finding($finding);
        }
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-scan'));
    exit;
});


/** Bir bulgunun eylem düğmeleri -- kaynağa göre hangi onarımın mümkün olduğu eski tabloyla aynı. */
function ghkale_scan_render_finding_actions($f, $compact = false) {
    $post = admin_url('admin-post.php');
    $sm = $compact ? ' sm' : '';
    // Veritabanı bulguları: dosya onarımı yok, kullanıcıyı doğru ekrana götür.
    if ($f['source'] === 'db-post' && preg_match('/^post#(\d+)/', $f['file_path'], $pm)): ?>
        <a class="button gh-b sec<?php echo esc_attr($sm); ?>" href="<?php echo esc_url(admin_url('post.php?post=' . (int) $pm[1] . '&action=edit')); ?>">Yazıyı düzenle</a>
    <?php endif;
    if ($f['source'] === 'db-user-new' && preg_match('/^user#(\d+)/', $f['file_path'], $um)): ?>
        <a class="button gh-b sec<?php echo esc_attr($sm); ?>" href="<?php echo esc_url(admin_url('user-edit.php?user_id=' . (int) $um[1])); ?>">Kullanıcıyı aç</a>
    <?php endif;
    if ($f['source'] === 'db-cron' && !$compact): ?>
        <form method="post" action="<?php echo esc_url($post); ?>" onsubmit="return confirm('Bu zamanlanmış görev kaldırılacak. Görevi ekleyen kod hâlâ sitedeyse yeniden ekleyebilir; önce tarama bulgularındaki dosyaları temizleyin. Devam edilsin mi?');">
            <?php wp_nonce_field('ghkale_clear_cron'); ?>
            <input type="hidden" name="action" value="ghkale_clear_cron">
            <input type="hidden" name="finding_id" value="<?php echo (int) $f['id']; ?>">
            <button type="submit" class="button gh-b dan">Görevi kaldır</button>
        </form>
    <?php endif;
    if (!$compact): ?>
        <form method="post" action="<?php echo esc_url($post); ?>">
            <?php wp_nonce_field('ghkale_ignore_finding'); ?>
            <input type="hidden" name="action" value="ghkale_ignore_finding">
            <input type="hidden" name="finding_id" value="<?php echo (int) $f['id']; ?>">
            <button type="submit" class="button gh-b sec">Yoksay</button>
        </form>
    <?php endif;
}

function ghkale_render_scan_page() {
    global $wpdb;

    $s = ghkale_ui_summary();
    $last_scan = $s['last_scan'];
    $b = $s['buckets'];
    $known_total = 0;
    foreach ($b['known'] as $g) {
        $known_total += count($g['items']);
    }
    $chev = ghkale_ui_icon('chev', 14);
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-scan'); ?>
        <?php if (isset($_GET['ghkale_scanned'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?>
            <div class="notice notice-success"><p>Tarama tamamlandı.</p></div>
        <?php endif; ?>



        <section class="gh-card gh-block" aria-label="Son tarama">
            <div class="gh-row">
                <div class="gh-row-main">
                    <span class="gh-eyebrow">Son tarama</span>
                    <?php if ($last_scan): ?>
                        <div style="font-size:0.95rem">
                            <strong><?php echo esc_html(date_i18n('d.m.Y H:i', strtotime($last_scan['started_at']))); ?></strong>
                            <span class="<?php echo ghkale_ui_is_stale($last_scan['started_at']) ? 'gh-c-warn' : ''; ?>">· <?php echo esc_html(ghkale_ui_ago($last_scan['started_at'])); ?></span>
                        </div>
                        <span class="gh-meta">
                            <?php echo esc_html(number_format_i18n((int) $last_scan['files_scanned'])); ?> dosya tarandı
                            · <?php echo esc_html(number_format_i18n((int) $last_scan['files_skipped_whitelist'])); ?> güvenilir dosya atlandı
                            <?php if (!empty($last_scan['finished_at'])): ?>· <?php echo (int) max(1, strtotime($last_scan['finished_at']) - strtotime($last_scan['started_at'])); ?> sn<?php endif; ?>
                        </span>
                        <?php if ($last_scan['status'] === 'error'): ?>
                            <p class="gh-c-danger">Tarama hatayla bitti: <?php echo esc_html($last_scan['error']); ?></p>
                        <?php endif; ?>
                    <?php else: ?>
                        <p>Henüz bir tarama çalıştırılmadı. İlk tarama birkaç saniye ile birkaç dakika arası sürer.</p>
                    <?php endif; ?>
                </div>
                <div class="gh-actions">
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <?php wp_nonce_field('ghkale_run_scan'); ?>
                        <input type="hidden" name="action" value="ghkale_run_scan">
                        <button type="submit" class="button gh-b pri"><?php echo wp_kses(ghkale_ui_icon('search'), ghkale_ui_kses_allowed()); ?> Şimdi tara</button>
                    </form>
                </div>
            </div>
            <?php if ($last_scan && $s['findings']): ?>
            <div class="gh-split">
                <a href="#gh-review"><b class="<?php echo $b['review'] ? 'gh-c-danger' : 'gh-c-ok'; ?>"><?php echo count($b['review']); ?></b> inceleme bekliyor</a>
                <a href="#gh-confirm"><b style="color:#2D4C6B"><?php echo count($b['confirm']); ?></b> onayınızı bekliyor</a>
                <a href="#gh-known"><b style="color:var(--gh-ink-secondary)"><?php echo (int) $known_total; ?></b> bilinen eklenti dosyası</a>
            </div>
            <?php endif; ?>
        </section>

        <?php if ($last_scan && !$s['findings']): ?>
            <section class="gh-card gh-block"><div class="gh-row"><div class="gh-row-main"><div class="gh-row-title"><span class="gh-c-ok"><?php echo wp_kses(ghkale_ui_icon('ok', 18), ghkale_ui_kses_allowed()); ?></span>Açık bulgu yok</div><p>Son taramada bakılması gereken bir dosya çıkmadı.</p></div></div></section>
        <?php endif; ?>

        <?php if ($b['review']): ?>
        <section id="gh-review" class="gh-block" aria-labelledby="gh-h-review">
            <h2 id="gh-h-review" class="gh-h2">İnceleme bekliyor</h2>
            <?php foreach ($b['review'] as $f): $decoded = json_decode($f['matched'], true) ?: array(); ?>
            <article class="gh-card">
                <div class="gh-row">
                    <div class="gh-row-main">
                        <div class="gh-row-title"><?php echo wp_kses(ghkale_ui_sev_pill($f['severity']), ghkale_ui_kses_allowed()); ?><span class="gh-path"><?php echo esc_html($f['file_path']); ?><?php if ($f['line_no']): ?>:<?php echo (int) $f['line_no']; ?><?php endif; ?></span></div>
                        <?php if (!empty($decoded['label'])): ?><p><?php echo esc_html($decoded['label']); ?></p><?php endif; ?>
                    </div>
                    <div class="gh-actions"><?php if (function_exists('ghkale_explain_button')) { ghkale_explain_button($f); } ?><?php ghkale_scan_render_finding_actions($f); ?></div>
                </div>
                <?php if (function_exists('ghkale_explain_render_panel')) { ghkale_explain_render_panel($f); } ?>
                <details class="gh-disc">
                    <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Teknik ayrıntı</summary>
                    <dl class="gh-dl">
                        <dt>Kural</dt><dd><?php echo esc_html($f['rule_id']); ?> · <?php echo esc_html($f['source']); ?></dd>
                        <?php if (!empty($decoded['snippet'])): ?><dt>Eşleşen</dt><dd><?php echo esc_html(mb_substr($decoded['snippet'], 0, 240)); ?></dd><?php endif; ?>
                        <?php if (function_exists('ghkale_explain_render_facts')) { ghkale_explain_render_facts($f); } ?>
                    </dl>
                </details>
            </article>
            <?php endforeach; ?>
        </section>
        <?php endif; ?>

        <?php if ($b['confirm']): ?>
        <section id="gh-confirm" class="gh-block" aria-labelledby="gh-h-confirm">
            <h2 id="gh-h-confirm" class="gh-h2">Onayınızı bekliyor</h2>
            <div class="gh-card">
            <?php foreach ($b['confirm'] as $f):
                $decoded = json_decode($f['matched'], true) ?: array();
                $uid = preg_match('/^user#(\d+)/', $f['file_path'], $um) ? (int) $um[1] : 0;
                $u = $uid ? get_userdata($uid) : null;
                $is_admin_name = $u && strtolower($u->user_login) === 'admin';
                $totp_on = $u && function_exists('ghkale_totp_is_enabled_for_user') && ghkale_totp_is_enabled_for_user($uid);
            ?>
                <div class="gh-row">
                    <div class="gh-row-main">
                        <div class="gh-row-title"><span class="gh-pill info">Bilgi</span>Bu yönetici hesabı sizin ekibinizden mi?</div>
                        <span class="gh-meta"><?php echo esc_html($decoded['snippet'] ?? $f['file_path']); ?></span>
                    </div>
                    <div class="gh-actions">
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                            <?php wp_nonce_field('ghkale_ignore_finding'); ?>
                            <input type="hidden" name="action" value="ghkale_ignore_finding">
                            <input type="hidden" name="finding_id" value="<?php echo (int) $f['id']; ?>">
                            <button type="submit" class="button gh-b sec">Evet, bizim</button>
                        </form>
                        <a class="button gh-b ghost" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-health#gh-admins')); ?>">Tanımıyorum</a>
                    </div>
                </div>
                <?php if ($u): // "Bizimse sonra ne yapmalı" -- hesabın kendisini güvenli tutmak için kısa kontrol listesi. ?>
                <details class="gh-disc">
                    <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Hesap sizinse: bu hesabı güvende tutmak için</summary>
                    <div class="gh-prose gh-spaced">
                        <p><strong>E-posta adresi:</strong> <?php echo esc_html($u->user_email); ?> — bu adrese hâlâ erişebiliyor musunuz? Parola sıfırlama bağlantısı buraya gider. Adres artık sizde değilse (eski alan adı, kapanmış hesap) parolanızı unuttuğunuzda giremezsiniz; adres başkasının eline geçerse o kişi parolayı sıfırlayıp sitenize girebilir. <a href="<?php echo esc_url(admin_url('user-edit.php?user_id=' . $uid . '#email')); ?>">E-postayı güncelle</a> (WordPress yeni adrese onay e-postası gönderir).</p>
                        <?php if ($is_admin_name): ?>
                        <p><strong>Kullanıcı adı "admin":</strong> kaba kuvvet saldırılarında ilk denenen ad. WordPress kullanıcı adını değiştirmeye izin vermez; bunun yerine <a href="<?php echo esc_url(admin_url('user-new.php')); ?>">kendi adınızla yeni bir yönetici açın</a>, o hesapla giriş yapın, sonra bu hesabı silin. Silerken WordPress içeriklerin kime aktarılacağını sorar: yeni hesabınızı seçin, yazılarınız kaybolmaz.</p>
                        <?php endif; ?>
                        <?php if (!$totp_on): ?>
                        <p><strong>İki adımlı doğrulama kapalı:</strong> parola ele geçse bile girişi telefonunuzdaki koda bağlar. <a href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-protection')); ?>">Koruma sekmesinden açın</a>.</p>
                        <?php else: ?>
                        <p><strong>İki adımlı doğrulama açık.</strong></p>
                        <?php endif; ?>
                    </div>
                </details>
                <?php endif; ?>
            <?php endforeach; ?>
            </div>
        </section>
        <?php endif; ?>

        <?php $leftovers = ghkale_leftovers_detect(); if ($leftovers): ?>
        <section id="gh-leftovers" class="gh-block" aria-labelledby="gh-h-leftovers">
            <div class="gh-block-head">
                <h2 id="gh-h-leftovers" class="gh-h2">Taşınma ve kurulum kalıntıları <span class="gh-pill low"><?php echo count($leftovers); ?></span></h2>
                <p>Zararsız, ama artık işe yaramıyor; silinmesi iyi olur.</p>
            </div>
            <div class="gh-card">
            <?php foreach ($leftovers as $key => $item):
                $files = array();
                foreach ($item['paths'] as $p) { $files = array_merge($files, ghkale_leftovers_files($p)); }
                $hits = count($b['leftover'][$key] ?? array());
            ?>
                <div class="gh-row">
                    <div class="gh-row-main">
                        <div class="gh-row-title"><span class="gh-pill ok">Zararsız</span><?php echo esc_html($item['title']); ?></div>
                        <p><?php echo esc_html($item['why']); ?></p>
                        <?php if ($hits): ?><p><?php echo (int) $hits; ?> tarama bulgusu bu dosyalardan geliyor; temizleyince onlar da kapanır.</p><?php endif; ?>
                        <?php if (!empty($item['note'])): ?><p class="gh-c-warn"><?php echo esc_html($item['note']); ?></p><?php endif; ?>
                    </div>
                </div>
                <details class="gh-disc">
                    <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Dosyaları göster (<?php echo count($files); ?>)</summary>
                    <ul class="gh-flist">
                        <?php foreach (array_slice($files, 0, 50) as $file): ?><li><span><?php echo esc_html($file); ?></span></li><?php endforeach; ?>
                        <?php if (count($files) > 50): ?><li><span>… ve <?php echo count($files) - 50; ?> dosya daha</span></li><?php endif; ?>
                    </ul>
                </details>
            <?php endforeach; ?>
            </div>
        </section>
        <?php endif; ?>

        <?php ghkale_recent_render_section(); ?>

        <?php if ($b['known']): ?>
        <section id="gh-known" class="gh-block" aria-labelledby="gh-h-known">
            <div class="gh-block-head">
                <h2 id="gh-h-known" class="gh-h2">Bilinen eklenti dosyaları</h2>
                <p>Kurallara takıldı ama tanıdığımız bir eklentiye ya da araca ait. Büyük olasılıkla zararsız.</p>
            </div>
            <?php foreach ($b['known'] as $g):
                $items = $g['items'];
                $ids = wp_list_pluck($items, 'id');
                $sevs = array_unique(wp_list_pluck($items, 'severity'));
                $worst = in_array('critical', $sevs, true) ? 'critical' : (in_array('high', $sevs, true) ? 'high' : null);
            ?>
            <article class="gh-card">
                <div class="gh-row">
                    <div class="gh-row-main">
                        <div class="gh-row-title"><span class="gh-pill known"><?php echo count($items); ?> dosya</span><?php if ($worst) echo wp_kses(ghkale_ui_sev_pill($worst), ghkale_ui_kses_allowed()); ?><?php echo esc_html($g['source']['title']); ?></div>
                        <p><?php echo esc_html(str_replace(' — ', ' — ', $g['source']['note'])); ?></p>
                    </div>
                    <?php if (!empty($g['source']['no_bulk'])): ?>
                    <div class="gh-actions"><span style="color:var(--gh-ink-secondary);font-size:12px">Her dosyayı aşağıdan tek tek inceleyin.</span></div>
                    <?php else: ?>
                    <div class="gh-actions">
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('<?php echo esc_js(count($items) . ' bulgu yoksayılacak. Dosyalar değişmedikçe sonraki taramalarda da gösterilmez; değişirse yeniden görünür. Devam edilsin mi?'); ?>');">
                            <?php wp_nonce_field('ghkale_ignore_findings'); ?>
                            <input type="hidden" name="action" value="ghkale_ignore_findings">
                            <input type="hidden" name="finding_ids" value="<?php echo esc_attr(implode(',', array_map('intval', $ids))); ?>">
                            <button type="submit" class="button gh-b sec"><?php echo count($items) > 1 ? 'Hepsini yoksay' : 'Yoksay'; ?></button>
                        </form>
                    </div>
                    <?php endif; ?>
                </div>
                <details class="gh-disc">
                    <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Dosyaları göster</summary>
                    <ul class="gh-flist">
                        <?php foreach ($items as $f): ?>
                        <li><span><?php echo esc_html($f['file_path']); ?></span><span class="gh-actions"><span style="color:var(--gh-ink-secondary)"><?php echo esc_html($f['rule_id']); ?></span><?php ghkale_scan_render_finding_actions($f, true); ?></span></li>
                        <?php endforeach; ?>
                    </ul>
                </details>
            </article>
            <?php endforeach; ?>
        </section>
        <?php endif; ?>

        <?php $ignores = ghkale_scan_ignores_all(); if ($ignores): ?>
        <section id="gh-ignored" class="gh-card gh-block" aria-labelledby="gh-h-ign">
            <div class="gh-row">
                <h2 id="gh-h-ign" class="gh-h2" style="font-size:1rem;flex:1 1 auto">Yoksayılanlar <span class="gh-cnt"><?php echo count($ignores); ?></span></h2>
                <span style="font-size:0.82rem;color:var(--gh-ink-secondary)">Dosya değişmedikçe taramalarda gösterilmez; değişirse yeniden çıkar.</span>
            </div>
            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Listeyi göster</summary>
                <ul class="gh-flist">
                    <?php foreach ($ignores as $ikey => $ig): ?>
                    <li><span><?php echo esc_html($ig['path']); ?></span>
                        <span class="gh-actions"><span style="color:var(--gh-ink-secondary)"><?php echo esc_html($ig['rule_id'] . ' · ' . date_i18n('d.m.Y', strtotime($ig['at']))); ?></span>
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                            <?php wp_nonce_field('ghkale_unignore'); ?>
                            <input type="hidden" name="action" value="ghkale_unignore">
                            <input type="hidden" name="ignore_key" value="<?php echo esc_attr($ikey); ?>">
                            <button type="submit" class="button gh-b ghost sm">Geri al</button>
                        </form></span>
                    </li>
                    <?php endforeach; ?>
                </ul>
            </details>
        </section>
        <?php endif; ?>

    </div>
    <?php
}

function ghkale_render_health_page() {
    global $wpdb;
    $last = $wpdb->get_row($wpdb->prepare("SELECT * FROM %i ORDER BY id DESC LIMIT 1", ghkale_health_table_name()), ARRAY_A);
    $checks = $last ? json_decode($last['detail_json'], true) : array();
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-health'); ?>

        <?php if (isset($_GET['ghkale_checked'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?>
            <div class="notice notice-success"><p>Kontrol tamamlandı.</p></div>
        <?php endif; ?>
        <?php if (isset($_GET['ghkale_pw_reset_error'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?>
            <div class="notice notice-error"><p>Parola sıfırlanamadı: <?php echo esc_html(sanitize_text_field(wp_unslash($_GET['ghkale_pw_reset_error']))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?></p></div>
        <?php endif; ?>
        <?php
        $pw_reveal = null;
        if (isset($_GET['ghkale_pw_reset'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
            $transient_key = 'ghkale_new_password_' . get_current_user_id();
            $pw_reveal = get_transient($transient_key);
            delete_transient($transient_key); // shown once, then gone — a page refresh must not reveal it again
        }
        ?>
        <?php if ($pw_reveal): ?>
            <div class="notice notice-success">
                <p><strong><?php echo esc_html($pw_reveal['user_login']); ?></strong> için yeni parola oluşturuldu. <strong>Bu sadece şimdi gösteriliyor, bir daha görüntülenemez — hemen kopyalayın:</strong></p>
                <p><code style="font-size:14px"><?php echo esc_html($pw_reveal['new_password']); ?></code></p>
                <p>Bu kullanıcının tüm mevcut oturumları sonlandırıldı.</p>
            </div>
        <?php endif; ?>

        <div class="card" id="gh-admins">
            <h2 style="margin-top:0">Yönetici Hesapları</h2>
            <p style="color:#666">Bir hesabın ele geçirilmiş olabileceğinden şüpheleniyorsanız parolasını sıfırlayın — bu, o hesabın mevcut tüm oturumlarını da anında sonlandırır.</p>
            <table class="widefat striped">
                <thead><tr><th>Kullanıcı adı</th><th>E-posta</th><th>Kayıt tarihi</th><th style="width:150px"></th></tr></thead>
                <tbody>
                <?php foreach (get_users(array('role' => 'administrator')) as $admin_user): ?>
                    <tr>
                        <td><?php echo esc_html($admin_user->user_login); ?></td>
                        <td><?php echo esc_html($admin_user->user_email); ?></td>
                        <td><?php echo esc_html(date_i18n('d.m.Y', strtotime($admin_user->user_registered))); ?></td>
                        <td>
                            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('<?php echo esc_js($admin_user->user_login); ?> için yeni bir parola oluşturulacak ve bu hesabın tüm oturumları sonlandırılacak. Devam edilsin mi?');">
                                <?php wp_nonce_field('ghkale_reset_admin_password'); ?>
                                <input type="hidden" name="action" value="ghkale_reset_admin_password">
                                <input type="hidden" name="user_id" value="<?php echo (int) $admin_user->ID; ?>">
                                <button type="submit" class="button button-small">Parolayı sıfırla</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>



        <section class="gh-card gh-block" aria-label="Sağlık kontrolü">
            <div class="gh-row">
                <div class="gh-row-main">
                    <span class="gh-eyebrow">Sağlık skoru</span>
                    <?php if ($last): $fails = array_filter($checks, function ($c) { return empty($c['pass']); }); ?>
                        <div><span class="gh-path <?php echo $last['score'] >= 80 ? 'gh-c-ok' : ($last['score'] >= 50 ? 'gh-c-warn' : 'gh-c-danger'); ?>" style="font-size:1.6rem;font-weight:600"><?php echo (int) $last['score']; ?></span><span class="gh-meta">/100</span></div>
                        <span class="gh-meta"><?php echo count($checks); ?> kontrol · <?php echo count($fails); ?> madde düzeltilebilir · <?php echo esc_html(date_i18n('d.m.Y H:i', strtotime($last['created_at']))); ?> (<?php echo esc_html(ghkale_ui_ago($last['created_at'])); ?>)</span>
                    <?php else: ?>
                        <p>Henüz bir kontrol çalıştırılmadı.</p>
                    <?php endif; ?>
                </div>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('ghkale_run_health'); ?>
                    <input type="hidden" name="action" value="ghkale_run_health">
                    <button type="submit" class="button gh-b pri">Şimdi kontrol et</button>
                </form>
            </div>
        </section>

        <?php ghkale_reputation_render_card(); ?>
        <?php ghkale_vuln_render_card(); ?>

        <?php if ($checks):
            // geçemeyenler önce, sonra önem sırası -- 20 satırda düzeltilecekler dipte kaybolmasın
            $rank = array('critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3);
            usort($checks, function ($a, $b) use ($rank) {
                return array((int) !empty($a['pass']), $rank[$a['severity']] ?? 3) <=> array((int) !empty($b['pass']), $rank[$b['severity']] ?? 3);
            });
        ?>
        <table class="widefat gh-block" style="margin-bottom:1.8rem">
            <thead>
                <tr>
                    <th style="width:110px">Sonuç</th>
                    <th style="width:80px">Önem</th>
                    <th style="width:28%">Kontrol</th>
                    <th>Açıklama / çözüm</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($checks as $c): ?>
                <tr>
                    <td><?php echo wp_kses($c['pass'] ? '<span class="gh-res ok">' . ghkale_ui_icon('ok') . ' Geçti</span>' : '<span class="gh-res bad">' . ghkale_ui_icon('x') . ' Geçemedi</span>', ghkale_ui_kses_allowed()); ?></td>
                    <td><?php echo $c['pass'] ? '' : wp_kses(ghkale_ui_sev_pill($c['severity']), ghkale_ui_kses_allowed()); ?></td>
                    <td><?php echo esc_html($c['label']); ?> <code><?php echo esc_html($c['id']); ?></code></td>
                    <td>
                        <?php echo esc_html($c['desc']); ?>
                        <?php if (!$c['pass'] && !empty($c['fix'])): ?>
                            <span class="gh-fix"><?php echo esc_html($c['fix']); ?></span>
                        <?php endif; ?>
                        <?php if (($c['action'] ?? null) === 'backup_ack'): ?>
                            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:0.5rem" onsubmit="return confirm('Hosting panelinizde bu site için düzenli yedeğin açık olduğunu doğruladınız mı? Bu işaret yılda bir yeniden sorulur.');">
                                <?php wp_nonce_field('ghkale_backup_host_ack'); ?>
                                <input type="hidden" name="action" value="ghkale_backup_host_ack">
                                <button type="submit" class="button gh-b sm sec">Hostingimde yedek var</button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        <?php endif; ?>

        <details class="gh-card gh-block gh-disc">
            <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_kses_allowed()); ?> Kendi VPS'inizi yönetiyorsanız: sunucu güvenlik duvarı rehberi</summary>
            <div class="gh-prose">
            <p style="color:#666">
                Bu bir otomatik kontrol DEĞİL — Kale, WordPress içinden çalıştığı için sunucunun
                işletim sistemi güvenlik duvarına erişemez/kontrol edemez (bu, kasıtlı bir sınır:
                bir eklentinin sunucuda root komut çalıştırabilmesi, WordPress'te çıkabilecek herhangi
                bir zafiyeti doğrudan sunucu ele geçirmeye çevirebilir). Sadece <strong>kendi sunucunuzu
                (DigitalOcean, Hetzner, Contabo vb. çıplak bir VPS/VDS) elinizle yönetiyorsanız</strong>
                geçerlidir — xCloud gibi yönetilen bir panel kullanıyorsanız bu zaten sağlayıcı
                tarafından ele alınıyor olabilir.
            </p>
            <p>Yeni bir VPS varsayılan olarak güvenlik duvarsız gelir — hiçbir şey trafiği filtrelemez, ayağa kaldırdığınız her servis doğrudan internete açık kalır. SSH ile sunucunuza bağlanıp şu 6 satırı çalıştırın:</p>
            <pre class="gh-code">sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 80,443/tcp
sudo ufw enable
sudo ufw status verbose</pre>
            <p style="margin-bottom:0.5rem"><strong>Ne yapar:</strong></p>
            <ul style="list-style:disc;padding-left:1.5rem;color:#666">
                <li><code>deny incoming</code>: yetkilendirmediğiniz hiçbir şey içeri giremez — altın kural.</li>
                <li><code>allow outgoing</code>: sunucunuz internete normal şekilde çıkmaya devam eder.</li>
                <li>Sadece kullandığınızı açarsınız (SSH + web), geri kalan her şey kapalı kalır.</li>
            </ul>
            <p style="margin-bottom:0.5rem"><strong>Dışarıda kalmanıza veya açık unutmanıza yol açacak 3 hata:</strong></p>
            <ul style="list-style:disc;padding-left:1.5rem;color:#666">
                <li>SSH portuna izin vermeden <code>ufw enable</code> çalıştırmak -- kendinizi kilitlersiniz. Önce port açılır, sonra etkinleştirilir.</li>
                <li>Veritabanını dünyaya açık bırakmak — Postgres (5432), Redis (6379), MongoDB (27017) sadece <code>127.0.0.1</code>'de dinlemeli.</li>
                <li>Sağlayıcının kendi güvenlik duvarının sizi koruduğunu sanmak — o ayrı bir katman, sunucunuzdakini siz kontrol edersiniz.</li>
            </ul>

            <h3 style="margin-top:1.5rem">Site Cloudflare arkasındaysa: web portlarını yalnız Cloudflare'e açın</h3>
            <p>Sunucunuzun gerçek IP'si bilinirse saldırgan Cloudflare'i atlayıp siteye doğrudan istek gönderir ve Cloudflare'deki hiçbir kural işe yaramaz. 80/443 portlarını yalnız Cloudflare'in IP aralıklarına açarsanız bu istekler sunucuya girmeden düşer — IP değiştirmeye gerek kalmaz. Yukarıdaki 6 satırdan <strong>sonra</strong> çalıştırın:</p>
            <pre class="gh-code">CF=$(curl -fsS https://www.cloudflare.com/ips-v4; echo; curl -fsS https://www.cloudflare.com/ips-v6)
if [ "$(echo "$CF" | grep -c /)" -ge 10 ]; then
  for ip in $CF; do
    sudo ufw allow proto tcp from "$ip" to any port 80,443 comment 'Cloudflare'
  done
  sudo ufw delete allow 80,443/tcp
else
  echo "Cloudflare IP listesi alınamadı — hiçbir şey değiştirilmedi."
fi
sudo ufw status numbered</pre>
            <p style="margin-bottom:0.5rem"><strong>Çalıştırmadan önce:</strong></p>
            <ul style="list-style:disc;padding-left:1.5rem;color:#666">
                <li>Alan adınızın tüm web kayıtları Cloudflare'de turuncu bulut (proxy) olmalı — gri bulutlu bir alt alan adı artık açılmaz.</li>
                <li>Sunucuya IP ile doğrudan bağlanan bir şey varsa (uptime izleme, ödeme sağlayıcısının IP'ye giden bildirimi, başka bir sunucudan API çağrısı) onun IP'sini de ayrıca açın: <code>sudo ufw allow from IP to any port 443</code>.</li>
                <li>E-posta ve yönetim paneli portlarına (25, 587, 993, 2083, 8443…) dokunmaz; onlar yukarıdaki kurallara göre kalır.</li>
                <li>Docker kullanıyorsanız Docker kendi portlarını ufw'yi atlayarak açar -- bu durumda kural Docker'ın yayınladığı portları korumaz.</li>
                <li>Cloudflare listesi indirilemezse betik hiçbir kuralı değiştirmez — siteyi yanlışlıkla kapatmaz.</li>
                <li>Cloudflare aralıkları nadiren değişir; yılda bir kez komutu yeniden çalıştırmak yeterli.</li>
            </ul>
            <p style="color:#666">Geri almak için: <code>sudo ufw allow 80,443/tcp</code></p>
            <p style="color:#666;margin-bottom:0">Bu, sızan IP'ye gelen <em>web</em> saldırısını keser. Saldırı doğrudan sunucunun hattını dolduruyorsa (ağ katmanı DDoS) paketler sunucuya ulaşmadan hat tıkanır; o durumda yeni IP alıp sızıntı kaynağını (çoğunlukla aynı sunucudan çalışan e-posta) kapatmak gerekir.</p>
            </div>
        </details>
    </div>
    <?php
}
