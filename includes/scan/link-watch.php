<?php
/**
 * "Googlebot gözüyle" dış link kontrolü (hacklink tespiti).
 *
 * Hacklink çoğu zaman yalnız arama motoruna gösterilir ya da satır içi CSS
 * ile gizlenir; site sahibi sayfayı açınca görmez, linkler dosyada veya
 * veritabanında da durmayabilir (çalışma anında dışarıdan çekilir). Bu yüzden
 * kontrol DIŞARIDAN yapılır: panel (/api/v1/link-watch) sayfaları mobil
 * tarayıcı ve Googlebot kimliğiyle ikişer kez ister, karşılaştırır.
 *
 * Günde bir kez çalışır (panel bağlıysa). Sonuç ghkale_link_watch_result'ta.
 * Yalnız Googlebot'a gösterilen link ya da gizli kapsayıcıdaki dış link
 * bulunursa (önceki sonuç aynı değilse) e-posta gider; Sağlık H-23 bunu okur.
 * Daha önce hiç görülmemiş dış alan adları yalnız bilgi olarak listelenir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_LINK_WATCH_URL', 'https://panel.sitehizi.com/api/v1/link-watch');

/** Ana sayfaya ek olarak denenecek yollar: son 2 yazı, son sayfa, (varsa) son ürün. */
function ghkale_lw_paths() {
    $ids = array();
    $ids = array_merge($ids, get_posts(array('post_type' => 'post', 'post_status' => 'publish', 'numberposts' => 2, 'fields' => 'ids')));
    $ids = array_merge($ids, get_posts(array('post_type' => 'page', 'post_status' => 'publish', 'numberposts' => 1, 'fields' => 'ids', 'orderby' => 'modified')));
    if (post_type_exists('product')) {
        $ids = array_merge($ids, get_posts(array('post_type' => 'product', 'post_status' => 'publish', 'numberposts' => 1, 'fields' => 'ids')));
    }
    $paths = array();
    foreach ($ids as $id) {
        $rel = wp_make_link_relative(get_permalink($id));
        if ($rel && $rel[0] === '/' && $rel !== '/' && !in_array($rel, $paths, true)) {
            $paths[] = $rel;
        }
    }
    // Site kendi önemli sayfalarını ekleyebilsin (ör. hacklink'in sık konduğu bir arşiv sayfası).
    return array_slice((array) apply_filters('ghkale_link_watch_paths', $paths), 0, 4);
}

/** Panele sorar, sonucu saklar, gerekirse e-posta gönderir. */
function ghkale_lw_run($force = false) {
    $token = function_exists('ghkale_panel_site_token') ? ghkale_panel_site_token() : '';
    if (!$token) {
        return array('status' => 'not_connected');
    }
    $res = wp_remote_post(GHKALE_LINK_WATCH_URL, array(
        'timeout' => 75,
        'body' => array('site_token' => $token, 'paths' => wp_json_encode(ghkale_lw_paths()), 'force' => $force ? 1 : 0),
    ));
    $data = is_wp_error($res) ? null : json_decode(wp_remote_retrieve_body($res), true);
    $prev = ghkale_lw_result();
    if (!is_array($data) || !in_array($data['status'] ?? '', array('clean', 'cloaking', 'hidden', 'error'), true)) {
        return $prev ?: array('status' => 'error');
    }

    $bot_only = array();
    $hidden = array();
    $domains = array();
    foreach ((array) $data['pages'] as $p) {
        foreach ((array) ($p['bot_only'] ?? array()) as $l) {
            $bot_only[] = array('path' => (string) $p['path'], 'href' => esc_url_raw($l['href']), 'anchor' => sanitize_text_field($l['anchor']));
        }
        foreach ((array) ($p['hidden'] ?? array()) as $l) {
            $hidden[] = array('path' => (string) $p['path'], 'href' => esc_url_raw($l['href']), 'anchor' => sanitize_text_field($l['anchor']));
        }
        foreach ((array) ($p['external_domains'] ?? array()) as $d) {
            $domains[sanitize_text_field($d)] = true;
        }
    }

    // Daha önce görülmemiş dış alan adları (ilk çalışmada hepsi taban sayılır, bildirim yok).
    $known = get_option('ghkale_link_watch_domains', null);
    $new_domains = array();
    if (is_array($known)) {
        $new_domains = array_values(array_diff(array_keys($domains), $known));
        $known = array_values(array_unique(array_merge($known, array_keys($domains))));
    } else {
        $known = array_keys($domains);
    }
    update_option('ghkale_link_watch_domains', array_slice($known, -500), false);

    $r = array(
        'status' => $data['status'],
        'bot_only' => array_slice($bot_only, 0, 30),
        'hidden' => array_slice($hidden, 0, 30),
        'new_domains' => array_slice($new_domains, 0, 20),
        'pages' => count((array) $data['pages']),
        'checked_at' => (int) ($data['checked_at'] ?? time()),
    );
    update_option('ghkale_link_watch_result', $r, false);

    if (in_array($r['status'], array('cloaking', 'hidden'), true) && (($prev['status'] ?? '') !== $r['status'])) {
        ghkale_lw_notify($r);
    }
    return $r;
}

function ghkale_lw_result() {
    $r = get_option('ghkale_link_watch_result');
    return is_array($r) ? $r : null;
}

function ghkale_lw_notify($r) {
    $lines = array();
    if ($r['bot_only']) {
        $lines[] = 'Sitenizde yalnız Google\'a gösterilen dış linkler bulundu. Siz sayfayı açtığınızda bu linkleri görmezsiniz; bu, hacklink (gizli link satışı) yönteminin tipik belirtisidir.';
        $lines[] = '';
        foreach (array_slice($r['bot_only'], 0, 10) as $l) {
            $lines[] = '- ' . $l['anchor'] . ' → ' . $l['href'] . ' (sayfa: ' . home_url($l['path']) . ')';
        }
        $lines[] = '';
    }
    if ($r['hidden']) {
        $lines[] = 'Ziyaretçiden gizlenmiş (CSS ile görünmez yapılmış) dış linkler bulundu:';
        $lines[] = '';
        foreach (array_slice($r['hidden'], 0, 10) as $l) {
            $lines[] = '- ' . $l['anchor'] . ' → ' . $l['href'] . ' (sayfa: ' . home_url($l['path']) . ')';
        }
        $lines[] = '';
    }
    $lines[] = 'Bu linkleri siz eklemediyseniz:';
    $lines[] = '1. SiteHızı Kale → Tarama ile tam tarama başlatın; linkleri basan kod tema, eklenti ya da veritabanında olabilir.';
    $lines[] = '2. Bütün yönetici parolalarını değiştirin, tanımadığınız yönetici hesabı varsa silin.';
    $lines[] = '3. Kod bulunamazsa ya da temizlik sonrası linkler geri gelirse uzman desteği alın: linkler çoğu zaman sitede bırakılmış bir arka kapıdan yeniden eklenir.';
    $lines[] = '';
    $lines[] = 'Not: Kontrol sitenizin dışından, mobil tarayıcı ve Googlebot kimliğiyle ikişer istekle yapıldı; her istekte değişen linkler sayılmadı.';
    $subject = '[ÖNEMLİ] SiteHızı Kale: Sitenizde gizli dış linkler (hacklink belirtisi)';
    return ghkale_notify($subject, $lines);
}

add_action('ghkale_link_watch_cron', function () {
    ghkale_lw_run(false);
});
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_link_watch_cron')) {
        wp_schedule_event(time() + 20 * MINUTE_IN_SECONDS, 'daily', 'ghkale_link_watch_cron');
    }
});

/** Sağlık maddesi H-23: yalnız saklı sonucu okur (ağ isteği yapmaz). */
function ghkale_lw_health_check() {
    $r = ghkale_lw_result();
    $base = array('id' => 'H-23', 'label' => 'Arama motoruna gösterilen dış linkler');
    if (!$r || in_array($r['status'], array('not_connected', 'error'), true)) {
        $connected = function_exists('ghkale_panel_connected') && ghkale_panel_connected();
        return $base + array('pass' => true, 'severity' => 'high', 'fix' => null,
            'desc' => $connected ? 'Henüz ölçülmedi; günlük kontrol ilk çalıştığında burada görünecek.' : 'Ölçülemedi: bu kontrol dışarıdan yapılır, Kale\'ın SiteHızı paneline bağlı (lisanslı) olması gerekir.');
    }
    $info = $r['new_domains'] ? ' Bilgi: son kontrolde ilk kez görülen dış alan adları: ' . implode(', ', array_slice($r['new_domains'], 0, 8)) . '.' : '';
    $when = ' (son kontrol ' . wp_date('d.m.Y H:i', $r['checked_at']) . ', ' . (int) $r['pages'] . ' sayfa)';
    if ($r['status'] === 'cloaking') {
        $l = $r['bot_only'][0];
        return $base + array('pass' => false, 'severity' => 'critical',
            'desc' => 'Yalnız Google\'a gösterilen ' . count($r['bot_only']) . ' dış link var, ör. "' . $l['anchor'] . '" → ' . $l['href'] . '. Siz sayfayı açınca görmezsiniz; hacklink belirtisidir' . $when . '.' . $info,
            'fix' => 'Tam tarama başlatın, yönetici parolalarını değiştirin; kod bulunamazsa uzman desteği alın.');
    }
    if ($r['status'] === 'hidden') {
        $l = $r['hidden'][0];
        return $base + array('pass' => false, 'severity' => 'high',
            'desc' => 'Ziyaretçiden CSS ile gizlenmiş ' . count($r['hidden']) . ' dış link var, ör. "' . $l['anchor'] . '" → ' . $l['href'] . $when . '.' . $info,
            'fix' => 'Bu linkleri siz eklemediyseniz tam tarama başlatın; tema dosyalarına ve widget\'lara bakın.');
    }
    return $base + array('pass' => true, 'severity' => 'high', 'fix' => null,
        'desc' => 'Google\'a ve ziyaretçiye aynı linkler gösteriliyor, gizlenmiş dış link yok' . $when . '.' . $info);
}
