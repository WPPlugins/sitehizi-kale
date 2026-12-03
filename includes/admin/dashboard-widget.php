<?php
/**
 * WordPress Başlangıç ekranına "SiteHızı Kale" kutusu: yönetici panele
 * girer girmez durumu görsün. Panel sayfasının (dashboard.php) özetinin
 * kısa hali -- aynı ghkale_ui_summary()/ghkale_dashboard_todo() verisi, yeni ağ
 * isteği yok. Yalnızca manage_options yetkisi olanlara gösterilir; Ekran
 * ayarlarından gizlenebilir. Kale CSS'i bu ekranda yüklenmediği için
 * WordPress'in kendi kutu stilleri + birkaç satır içi stil kullanılır.
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('wp_dashboard_setup', function () {
    if (!current_user_can('manage_options')) {
        return;
    }
    wp_add_dashboard_widget('ghkale_shield_dashboard_widget', 'SiteHızı Kale', 'ghkale_render_dashboard_widget', null, null, 'normal', 'high');
});

function ghkale_render_dashboard_widget() {
    $s = ghkale_ui_summary();
    $todo = ghkale_dashboard_todo($s);
    $urgent = array_filter($todo, function ($t) {
        return $t['kind'] === 0 || in_array($t['sev'], array('critical', 'high'), true);
    });
    $last_scan = $s['last_scan'];

    if (!$last_scan && !$s['health']) {
        $title = 'Site henüz kontrol edilmedi'; $color = '#7A4A10';
    } elseif ($urgent) {
        $title = count($urgent) . ' konu bakılmayı bekliyor'; $color = '#8E2F23';
    } elseif ($todo) {
        $title = 'Acil bir konu yok'; $color = '#2F6F4E';
    } else {
        $title = 'Her şey yolunda görünüyor'; $color = '#2F6F4E';
    }

    $parts = array();
    $review = count($s['buckets']['review']);
    $parts[] = $last_scan ? ($review ? $review . ' dosya inceleme bekliyor' : 'Tarama temiz') . ' (' . ghkale_ui_ago($last_scan['started_at']) . ')' : 'Tarama yapılmadı';
    if ($s['health']) {
        $parts[] = count($s['health_fails']) ? count($s['health_fails']) . ' sağlık önerisi' : 'Sağlık iyi';
    }
    $parts[] = 'Koruma ' . count($s['hardening_on']) . '/' . count($s['hardening_keys']) . ' açık';
    if ($s['cf_connected'] && $s['cf_counts']) {
        $parts[] = $s['cf_counts']['bad'] ? 'Cloudflare: ' . $s['cf_counts']['bad'] . ' öneri' : 'Cloudflare iyi';
    }
    ?>
    <div style="display:flex;flex-direction:column;gap:12px">
        <p style="margin:0;font-size:15px;font-weight:600;color:<?php echo esc_attr($color); ?>"><?php echo esc_html($title); ?></p>
        <p style="margin:0;color:#50575e"><?php echo esc_html(implode(' · ', $parts)); ?></p>

        <?php if ($todo): ?>
            <ol style="margin:0;padding-left:1.3em;display:flex;flex-direction:column;gap:6px">
                <?php foreach (array_slice($todo, 0, 3) as $t): ?>
                    <li style="margin:0;line-height:1.5">
                        <a href="<?php echo esc_url($t['url']); ?>"><?php echo esc_html($t['title']); ?></a>
                    </li>
                <?php endforeach; ?>
            </ol>
        <?php endif; ?>

        <p style="margin:0;display:flex;gap:8px;flex-wrap:wrap">
            <a class="button button-primary" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-dashboard')); ?>">Kale paneline git</a>
            <?php if (!$last_scan): ?>
                <a class="button" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-scan')); ?>">İlk taramayı başlat</a>
            <?php endif; ?>
        </p>
    </div>
    <?php
}
