<?php
/**
 * Kale'nin ana sayfası — tek cümlelik durum, "önce bunları yapın" sırası ve
 * bölüm kartları. Kendi tablosu/durumu yok; veriyi ghkale_ui_summary() okur
 * (sekmelerdeki sayılarla aynı kaynak).
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * "Önce bunları yapın" listesi: tarama bulguları (bilinen kaynaklar hariç)
 * ve geçemeyen sağlık kontrolleri tek sırada, önem derecesine göre. Aynı
 * önemde dosya bulgusu öne geçer -- sağlık maddesi ayardır, dosya ise
 * sitede çalışıyor olabilir.
 */
function ghkale_dashboard_todo($s) {
    $rank = array('critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3);
    $items = array();
    // Google sitenizi tehlikeli listeliyorsa her şeyin üstünde.
    if (function_exists('ghkale_reputation_is_flagged') && ghkale_reputation_is_flagged()) {
        $rep = ghkale_reputation_get();
        $items[] = array(
            'sev'   => 'critical',
            'order' => -1,
            'kind'  => 0,
            'title' => 'Google sitenizi tehlikeli olarak listeliyor',
            'desc'  => 'Tür: ' . implode(', ', array_map('ghkale_reputation_threat_label', (array) $rep['threats'])) . '. Tarayıcılar ziyaretçilere kırmızı uyarı gösteriyor; temizleyip Google\'dan inceleme istemeniz gerekiyor.',
            'path'  => '',
            'url'   => admin_url('admin.php?page=guvenhizi-health#gh-reputation'),
            'cta'   => 'Ne yapmalı',
        );
    }
    // Açığı olan eklenti/tema: otomatik güncellenemeyenler (yaması yok, elle, lisans).
    if (function_exists('ghkale_vuln_needs_action')) {
        foreach (ghkale_vuln_needs_action() as $v) {
            $crit = in_array($v['rating'], array('Critical', 'High'), true);
            $items[] = array(
                'sev'   => $crit ? 'critical' : 'high',
                'order' => $crit ? 0 : 1,
                'kind'  => 0,
                'title' => 'Güvenlik açığı: ' . $v['name'] . ' ' . $v['version'],
                'desc'  => ghkale_vuln_status_text($v),
                'path'  => '',
                'url'   => $v['status'] === 'manual' ? ghkale_vuln_update_url($v) : admin_url('admin.php?page=guvenhizi-health#gh-vuln'),
                'cta'   => $v['status'] === 'manual' ? 'Şimdi güncelle' : 'Ayrıntı',
            );
        }
    }
    foreach ($s['buckets']['review'] as $f) {
        $decoded = json_decode($f['matched'], true) ?: array();
        $items[] = array(
            'sev'   => $f['severity'],
            'order' => $rank[$f['severity']] ?? 3,
            'kind'  => 0,
            'title' => strpos($f['file_path'], 'cron#') === 0 ? 'Şüpheli zamanlanmış görev: ' . substr($f['file_path'], 5) : 'Şüpheli dosya: ' . basename($f['file_path']),
            'desc'  => $decoded['label'] ?? '',
            'path'  => $f['file_path'],
            'url'   => admin_url('admin.php?page=guvenhizi-scan#gh-review'),
            'cta'   => 'İncele',
        );
    }
    // Koruma sekmesinde tek tıkla açılan önlemi olan maddeler oraya gider.
    $to_protection = array('H-05', 'H-06', 'H-08', 'H-11', 'H-14', 'H-19', 'H-21');
    foreach ($s['health_fails'] as $c) {
        if ($c['id'] === 'H-20' || $c['id'] === 'CVE-01' && function_exists('ghkale_vuln_state') && ghkale_vuln_state()) {
            continue; // Google uyarısı ve açıklar yukarıda ayrıca, eklenti eklenti.
        }
        if (strpos($c['id'], 'CVE') === 0 || $c['id'] === 'H-32') {
            $url = admin_url('plugins.php');
            $cta = 'Eklentilere git';
        } elseif (in_array($c['id'], $to_protection, true)) {
            $url = admin_url('admin.php?page=guvenhizi-protection');
            $cta = 'Korumada aç';
        } else {
            $url = admin_url('admin.php?page=guvenhizi-health');
            $cta = 'Nasıl yapılır';
        }
        $items[] = array(
            'sev'   => $c['severity'],
            'order' => $rank[$c['severity']] ?? 3,
            'kind'  => 1,
            'title' => $c['label'],
            'desc'  => trim($c['desc'] . ' ' . ($c['fix'] ?? '')),
            'path'  => '',
            'url'   => $url,
            'cta'   => $cta,
        );
    }
    // Düşük öncelikli bakım: kalıntılar ve uzun süredir karantinada bekleyenler.
    if (function_exists('ghkale_leftovers_detect') && ($left = ghkale_leftovers_detect())) {
        $items[] = array(
            'sev' => 'low', 'order' => 3, 'kind' => 2,
            'title' => count($left) . ' taşınma/kurulum kalıntısı',
            'desc' => 'Önceki sunucudan ya da kaldırılmış eklentilerden kalan, artık işe yaramayan dosyalar. Zararsız; temizlenmesi iyi olur.',
            'path' => '', 'url' => admin_url('admin.php?page=guvenhizi-scan#gh-leftovers'), 'cta' => 'Göster',
        );
    }
    usort($items, function ($a, $b) {
        return array($a['order'], $a['kind']) <=> array($b['order'], $b['kind']);
    });
    return $items;
}

function ghkale_render_dashboard_page() {
    $s = ghkale_ui_summary();
    $todo = ghkale_dashboard_todo($s);
    $urgent = array_values(array_filter($todo, function ($t) {
        return $t['kind'] === 0 || in_array($t['sev'], array('critical', 'high'), true);
    }));
    $has_critical = (bool) array_filter($urgent, function ($t) {
        return $t['sev'] === 'critical';
    });
    $last_scan = $s['last_scan'];
    $review = count($s['buckets']['review']);
    $known_total = 0;
    foreach ($s['buckets']['known'] as $g) {
        $known_total += count($g['items']);
    }

    if (!$last_scan && !$s['health']) {
        $v_icon = 'warn'; $v_class = ''; $v_title = 'Site henüz kontrol edilmedi';
    } elseif ($urgent) {
        $v_icon = 'warn'; $v_class = $has_critical ? 'bad' : '';
        $v_title = count($urgent) . ' konu bakılmayı bekliyor';
    } elseif ($todo) {
        $v_icon = 'ok'; $v_class = 'ok'; $v_title = 'Acil bir konu yok';
    } else {
        $v_icon = 'ok'; $v_class = 'ok'; $v_title = 'Her şey yolunda görünüyor';
    }
    ?>
    <div class="wrap gh-shell">
        <?php ghkale_ui_header('guvenhizi-dashboard'); ?>

        <section class="gh-card gh-verdict" aria-labelledby="gh-verdict">
            <div class="gh-verdict-icon <?php echo esc_attr($v_class); ?>"><?php echo wp_kses(ghkale_ui_icon($v_icon, 24), ghkale_ui_kses_allowed()); ?></div>
            <div class="gh-verdict-text">
                <h2 id="gh-verdict"><?php echo esc_html($v_title); ?></h2>
                <p>
                    <?php if (!$last_scan): ?>
                        İlk taramayı başlatın; dosyalar ve veritabanı birkaç dakikada kontrol edilir.
                    <?php elseif (ghkale_ui_is_stale($last_scan['started_at'])): ?>
                        Son tarama <strong><?php echo esc_html(ghkale_ui_ago($last_scan['started_at'])); ?></strong> (<?php echo esc_html(date_i18n('d.m.Y H:i', strtotime($last_scan['started_at']))); ?>). Sonuçlar eskimiş olabilir; önce yeniden taratın<?php echo $todo ? ', sonra aşağıdaki sırayla ilerleyin' : ''; ?>.
                    <?php else: ?>
                        Son tarama <?php echo esc_html(ghkale_ui_ago($last_scan['started_at'])); ?>.<?php echo $todo ? ' Aşağıdaki sırayla ilerleyin.' : ''; ?>
                    <?php endif; ?>
                </p>
            </div>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('ghkale_run_scan'); ?>
                <input type="hidden" name="action" value="ghkale_run_scan">
                <button type="submit" class="button gh-b pri"><?php echo wp_kses(ghkale_ui_icon('search'), ghkale_ui_kses_allowed()); ?> Şimdi tara</button>
            </form>
        </section>

        <?php if ($todo): ?>
        <section class="gh-block" aria-labelledby="gh-todo">
            <div class="gh-block-head">
                <h2 id="gh-todo" class="gh-h2">Önce bunları yapın</h2>
                <?php if (count($todo) > 3): ?><a href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-health')); ?>" style="font-size:0.82rem">Tüm öneriler (<?php echo count($todo); ?>) →</a><?php endif; ?>
            </div>
            <ol class="gh-card" style="list-style:none;margin:0;padding:0">
                <?php foreach (array_slice($todo, 0, 3) as $n => $t): ?>
                <li class="gh-row" style="margin:0">
                    <span class="gh-num"><?php echo (int) $n + 1; ?></span>
                    <div class="gh-row-main">
                        <div class="gh-row-title"><?php echo wp_kses(ghkale_ui_sev_pill($t['sev']), ghkale_ui_kses_allowed()); ?><?php echo esc_html($t['title']); ?></div>
                        <?php if ($t['path']): ?><span class="gh-meta"><?php echo esc_html($t['path']); ?></span><?php endif; ?>
                        <?php if ($t['desc']): ?><p><?php echo esc_html($t['desc']); ?></p><?php endif; ?>
                    </div>
                    <a class="button gh-b sec" href="<?php echo esc_url($t['url']); ?>"><?php echo esc_html($t['cta']); ?></a>
                </li>
                <?php endforeach; ?>
            </ol>
        </section>
        <?php endif; ?>

        <?php ghkale_guarantee_render_card(); ?>

        <section class="gh-block" aria-labelledby="gh-sections">
            <h2 id="gh-sections" class="gh-h2">Bölümler</h2>
            <div class="gh-tiles">
                <a class="gh-tile" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-scan')); ?>">
                    <span class="gh-label">Tarama</span>
                    <?php if ($last_scan): ?>
                        <span class="big <?php echo $review ? 'gh-c-danger' : 'gh-c-ok'; ?>"><?php echo (int) $review; ?> <small>inceleme bekliyor</small></span>
                        <span class="detail"><?php echo $known_total ? (int) $known_total . ' bulgu bilinen eklenti dosyası olarak ayrıldı · ' : ''; ?><?php echo esc_html(number_format_i18n((int) $last_scan['files_scanned'])); ?> dosya</span>
                    <?php else: ?>
                        <span class="big word">Taranmadı</span>
                        <span class="detail">Dosya ve veritabanında zararlı kod arar.</span>
                    <?php endif; ?>
                    <span class="go">Taramaya git →</span>
                </a>
                <a class="gh-tile" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-health')); ?>">
                    <span class="gh-label">Sağlık</span>
                    <?php if ($s['health']): $score = (int) $s['health']['score']; ?>
                        <span class="big <?php echo $score >= 80 ? 'gh-c-ok' : ($score >= 50 ? 'gh-c-warn' : 'gh-c-danger'); ?>"><?php echo (int) $score; ?><small>/100</small></span>
                        <span class="detail"><?php echo count($s['health_fails']); ?> madde düzeltilebilir (<?php echo count($s['health_checks']); ?> kontrol) · <?php echo esc_html(ghkale_ui_ago($s['health']['created_at'])); ?> kontrol edildi</span>
                    <?php else: ?>
                        <span class="big word">Kontrol edilmedi</span>
                        <span class="detail">Sunucu ve WordPress ayarlarını 20 maddede denetler.</span>
                    <?php endif; ?>
                    <span class="go">Sağlığa git →</span>
                </a>
                <a class="gh-tile" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-protection')); ?>">
                    <span class="gh-label">Koruma</span>
                    <span class="big"><?php echo count($s['hardening_on']); ?><small>/<?php echo count($s['hardening_keys']); ?> açık</small></span>
                    <span class="detail">
                        <?php if ($s['hardening_on']): ?>
                            Açık: <?php echo esc_html(implode(', ', array_map(function ($k) use ($s) { return $s['hardening_keys'][$k]['label']; }, array_slice($s['hardening_on'], 0, 3)))); ?><?php echo count($s['hardening_on']) > 3 ? '…' : ''; ?>
                        <?php else: ?>
                            Hiçbir önlem açık değil. Önlemler varsayılan olarak kapalı gelir.
                        <?php endif; ?>
                    </span>
                    <span class="go">Korumaya git →</span>
                </a>
                <a class="gh-tile" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-cloudflare')); ?>">
                    <span class="gh-label">Cloudflare</span>
                    <?php if ($s['cf_connected']): $cf = $s['cf_counts']; ?>
                        <span class="big <?php echo $cf['bad'] ? 'gh-c-warn' : 'gh-c-ok'; ?>"><?php echo (int) $cf['good']; ?><small>/<?php echo (int) ($cf['good'] + $cf['bad'] + $cf['unknown']); ?> ayarlı</small></span>
                        <span class="detail"><?php echo $cf['bad'] ? (int) $cf['bad'] . ' önlem eksik. ' : ''; ?>Saldırı modu ve trafik özeti bu sayfada.</span>
                        <span class="go">Cloudflare'e git →</span>
                    <?php else: ?>
                        <span class="big word">Bağlı değil</span>
                        <span class="detail">Bağlayınca ayar denetimi, sunucu IP sızıntısı kontrolü ve saldırı modu açılır.</span>
                        <span class="go">Cloudflare'i bağla →</span>
                    <?php endif; ?>
                </a>
            </div>
        </section>

        <p class="gh-sub" style="margin:0">Kale <?php echo esc_html(GHKALE_SHIELD_VERSION); ?></p>
    </div>
    <?php
}
