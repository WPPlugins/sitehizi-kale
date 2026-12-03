<?php
/**
 * Kale sayfalarının ortak parçaları (2026-10-29 arayüz yenilemesi):
 * marka başlığı + bölüm sekmeleri (her sayfada aynı), önem etiketi,
 * "kaç gün önce" yardımcısı ve tarama bulgularını üç kovaya ayıran
 * ghkale_ui_scan_buckets(). Sekmelerdeki sayılar ve Panel aynı veriyi okur,
 * böylece iki yerde farklı sayı görünmez.
 */

if (!defined('ABSPATH')) {
    exit;
}

/** Sekme sırası ve sayfa slug'ları -- admin_menu kaydıyla aynı sıra. */
/**
 * Aynı işi yapan başka bir eklenti etkin mi -- Kale'nin özelliğiyle birlikte
 * açılırsa çakışır (çift doğrulama kutusu, çift başlık). Şimdilik yalnız
 * uyarı verilir, seçenek kilitlenmez. Dönüş: etkin eklentilerin adları.
 */
function ghkale_overlapping_plugins($feature) {
    $map = array(
        'turnstile' => array(
            'simple-cloudflare-turnstile/simple-cloudflare-turnstile.php' => 'Simple CAPTCHA with Cloudflare Turnstile',
            'wp-turnstile/wp-turnstile.php' => 'WP Turnstile',
            'advanced-google-recaptcha/advanced-google-recaptcha.php' => 'Advanced Google reCAPTCHA',
            'login-recaptcha/login-nocaptcha.php' => 'Login No Captcha reCAPTCHA',
            'google-captcha/google-captcha.php' => 'reCaptcha by BestWebSoft',
            'hcaptcha-for-forms-and-more/hcaptcha.php' => 'hCaptcha',
        ),
        'hsts' => array(
            'headers-security-advanced-hsts-wp/headers-security-advanced-hsts-wp.php' => 'Headers Security Advanced & HSTS WP',
            'really-simple-ssl/rlrsssl-really-simple-ssl.php' => 'Really Simple Security (SSL)',
            'http-headers/http-headers.php' => 'HTTP Headers',
        ),
    );
    if (!function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $out = array();
    foreach ($map[$feature] ?? array() as $file => $name) {
        if (is_plugin_active($file)) {
            $out[] = $name;
        }
    }
    return $out;
}

/** Çakışma uyarısı kutusu (WP .notice değil: WordPress onları sayfanın tepesine taşıyor). */
function ghkale_ui_overlap_warning($plugins, $what) {
    if (!$plugins) {
        return;
    }
    echo '<p style="background:var(--gh-warn-bg);color:var(--gh-warn-ink);border-radius:10px;padding:0.75rem 1rem;line-height:1.6;margin:0.6rem 0">'
        . '<strong>Bu sitede ' . esc_html(implode(', ', $plugins)) . ' eklentisi de ' . esc_html($what) . '.</strong> '
        . 'İkisini birden açmayın: aynı iş iki kez yapılır, biri diğerini bozabilir. O eklentiyle devam edecekseniz Kale\'in bu ayarını kapalı bırakın; Kale\'e geçecekseniz önce o eklentiyi kapatın.</p>';
}

function ghkale_ui_sections() {
    return array(
        'guvenhizi-dashboard'  => 'Panel',
        'guvenhizi-scan'       => 'Tarama',
        'guvenhizi-health'     => 'Sağlık',
        'guvenhizi-protection' => 'Koruma',
        'guvenhizi-cloudflare' => 'Cloudflare',
        'guvenhizi-ai-bots'   => 'Yapay zekâ botları',
        'guvenhizi-bridge'     => 'Bağlantı',
    );
}

/**
 * Son taramanın açık bulgularını üçe ayırır:
 * - review: bakılması gereken (bilinen kaynağa uymayan dosya/DB bulguları)
 * - confirm: yalnız sahibin bilebileceği onaylar (ör. yönetici hesabı listesi)
 * - known: bilinen eklenti/araç dosyaları, desen anahtarına göre gruplu
 * Bilinen kaynaklar GİZLENMEZ (known_sources.php başındaki not) -- yalnız
 * aynı açıklama her dosyada tekrarlanmasın diye tek kartta toplanır.
 */
function ghkale_ui_scan_buckets($findings) {
    $out = array('review' => array(), 'confirm' => array(), 'known' => array(), 'leftover' => array());
    foreach ($findings as $f) {
        if ($f['source'] === 'db-user') {
            $out['confirm'][] = $f;
            continue;
        }
        // Eklenti dosyası orijinalinden farklı: "bilinen kaynak" sayılmaz, mutlaka incelenir.
        if ($f['source'] === 'plugin-deviation' || $f['source'] === 'baseline') {
            $out['review'][] = $f;
            continue;
        }
        // Taşınma/kurulum kalıntısının içindeki dosya: kendi bölümünde, nedeniyle gösterilir.
        $leftover = function_exists('ghkale_leftovers_owner_of') && strpos($f['source'], 'db') !== 0 ? ghkale_leftovers_owner_of($f['file_path']) : null;
        if ($leftover) {
            $out['leftover'][$leftover][] = $f;
            continue;
        }
        $known = ghkale_scan_known_source_note($f['file_path']);
        if ($known) {
            $key = $known['key'];
            if (!isset($out['known'][$key])) {
                $out['known'][$key] = array('source' => $known, 'items' => array());
            }
            $out['known'][$key]['items'][] = $f;
            continue;
        }
        $out['review'][] = $f;
    }
    return $out;
}

/**
 * Dosyası artık sunucuda olmayan içerik bulgularını kapatır ve listeden çıkarır (2026-11-16: sitehizi.com'da
 * Novamira silindikten sonra run-wp-cli.php bulgusu bir sonraki taramaya kadar "şüpheli dosya" olarak kalıyordu).
 * Yalnız içerik/yol/görsel/yeni dosya kaynakları: çekirdek ve eklenti sapmasında eksik dosyanın kendisi bulgu
 * olabileceği için onlara ve veritabanı/cron bulgularına dokunulmaz. Karantinaya alınan dosyalar zaten açık değildir.
 */
function ghkale_ui_close_vanished_findings($findings) {
    global $wpdb;
    $file_sources = array('rule', 'path', 'composite', 'image', 'baseline');
    $out = array();
    foreach ($findings as $f) {
        $rel = (string) $f['file_path'];
        if (in_array($f['source'], $file_sources, true) && $rel !== '' && strpos($rel, '#') === false
            && strpos($rel, '..') === false && !file_exists(ghkale_abs_path($rel))) {
            $wpdb->update(ghkale_findings_table_name(), array('status' => 'resolved', 'resolved_at' => current_time('mysql')),
                array('id' => (int) $f['id'], 'status' => 'open'));
            continue;
        }
        $out[] = $f;
    }
    return $out;
}

/** Sekmeler + Panel için tek seferde hesaplanan özet (istek başına bir kez). */
function ghkale_ui_summary() {
    static $s = null;
    if ($s !== null) {
        return $s;
    }
    global $wpdb;

    // Saatlik çekirdek izleme (core-watch) kendi tarama satırını açıyor; "son tarama"
    // tam taramadır, sonrasında çekirdek izlemenin açtığı bulgular da eklenir.
    $last_scan = $wpdb->get_row($wpdb->prepare("SELECT * FROM %i WHERE scope <> 'core-watch' ORDER BY id DESC LIMIT 1", ghkale_scans_table_name()), ARRAY_A);
    $findings = $last_scan
        ? $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM %i
             WHERE status = 'open' AND (scan_id = %d OR (scan_id > %d AND source = 'core-deviation'))
             ORDER BY FIELD(severity,'critical','high','medium','low'), file_path", ghkale_findings_table_name(),
            $last_scan['id'], $last_scan['id']
        ), ARRAY_A)
        : array();
    $findings = ghkale_ui_close_vanished_findings($findings);

    $last_health = $wpdb->get_row($wpdb->prepare("SELECT * FROM %i ORDER BY id DESC LIMIT 1", ghkale_health_table_name()), ARRAY_A);
    $health_checks = $last_health ? (json_decode($last_health['detail_json'], true) ?: array()) : array();
    $health_fails = array_values(array_filter($health_checks, function ($c) {
        return empty($c['pass']);
    }));

    $hardening_keys = ghkale_hardening_all_registered();
    $hardening_on = array();
    foreach ($hardening_keys as $key => $def) {
        if (ghkale_hardening_is_enabled($key)) {
            $hardening_on[] = $key;
        }
    }

    $cf_connected = ghkale_cf_connected() && !ghkale_cf_token_broken();
    $cf_counts = $cf_connected ? ghkale_cf_summary_counts(ghkale_cf_last_audit()) : null;

    $s = array(
        'last_scan'      => $last_scan,
        'findings'       => $findings,
        'buckets'        => ghkale_ui_scan_buckets($findings),
        'health'         => $last_health,
        'health_checks'  => $health_checks,
        'health_fails'   => $health_fails,
        'hardening_keys' => $hardening_keys,
        'hardening_on'   => $hardening_on,
        'cf_connected'   => $cf_connected,
        'cf_counts'      => $cf_counts,
    );
    return $s;
}

/** Yerel saatle (current_time('mysql')) yazılmış bir zaman damgası için "41 gün önce". */
function ghkale_ui_ago($local_mysql) {
    return human_time_diff(strtotime($local_mysql), current_time('timestamp')) . ' önce';
}

/** Kayıt bu kadar günden eskiyse sonuç "eskimiş" sayılır (Panel uyarısı, Tarama turuncu tarih). */
function ghkale_ui_is_stale($local_mysql, $days = 7) {
    return (current_time('timestamp') - strtotime($local_mysql)) > $days * DAY_IN_SECONDS;
}

function ghkale_ui_sev_pill($severity) {
    $map = array(
        'critical' => array('Kritik', 'high'),
        'high'     => array('Yüksek', 'high'),
        'medium'   => array('Orta', 'mid'),
        'low'      => array('Düşük', 'low'),
    );
    $m = $map[$severity] ?? array($severity, 'low');
    return '<span class="gh-pill ' . esc_attr($m[1]) . '">' . esc_html($m[0]) . '</span>';
}

function ghkale_ui_icon($name, $size = 16) {
    $icons = array(
        'search' => '<circle cx="11" cy="11" r="6.5" /><path d="M20 20l-4.2-4.2" />',
        'warn'   => '<path d="M12 3l9.5 17h-19L12 3z" /><path d="M12 10v4.5" /><path d="M12 17.5h.01" />',
        'ok'     => '<circle cx="12" cy="12" r="9" /><path d="M8 12.5l2.7 2.7L16 9.5" />',
        'x'      => '<circle cx="12" cy="12" r="9" /><path d="M9 9l6 6M15 9l-6 6" />',
        'chev'   => '<path d="M9 6l6 6-6 6" />',
    );
    return '<svg width="' . (int) $size . '" height="' . (int) $size . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . ($icons[$name] ?? '') . '</svg>';
}

/**
 * ghkale_ui_icon(), ghkale_ui_sev_pill() ve kaçışlı kurulmuş küçük HTML parçalarının
 * basılırken geçtiği izinli etiket listesi (wp_kses).
 */
function ghkale_ui_kses_allowed() {
    $svg_attrs = array(
        'class'           => true,
        'width'           => true,
        'height'          => true,
        'viewbox'         => true,
        'fill'            => true,
        'stroke'          => true,
        'stroke-width'    => true,
        'stroke-linecap'  => true,
        'stroke-linejoin' => true,
        'aria-hidden'     => true,
        'focusable'       => true,
        'xmlns'           => true,
        'd'               => true,
        'cx'              => true,
        'cy'              => true,
        'r'               => true,
        'x'               => true,
        'y'               => true,
        'x1'              => true,
        'y1'              => true,
        'x2'              => true,
        'y2'              => true,
        'points'          => true,
    );
    return array(
        'svg'      => $svg_attrs,
        'g'        => $svg_attrs,
        'path'     => $svg_attrs,
        'circle'   => $svg_attrs,
        'rect'     => $svg_attrs,
        'line'     => $svg_attrs,
        'polyline' => $svg_attrs,
        'span'     => array('class' => true, 'title' => true),
        'b'        => array(),
        'strong'   => array('class' => true),
        'em'       => array(),
        'code'     => array(),
        'br'       => array(),
        'a'        => array('href' => true, 'class' => true, 'target' => true, 'rel' => true),
    );
}

function ghkale_ui_kses($html) {
    return wp_kses($html, ghkale_ui_kses_allowed());
}

/**
 * Her Kale sayfasının başı. Sondaki .wp-header-end, WordPress'e başka
 * eklentilerin uyarılarını BURAYA (sekmelerin altına) taşımasını söyler;
 * yoksa core ilk h1'in yanına koyuyor ve logo ile başlığın arasına giriyordu.
 */
function ghkale_ui_header($active) {
    $s = ghkale_ui_summary();
    $review = count($s['buckets']['review']);
    $counts = array(
        'guvenhizi-scan'       => $review > 0 ? array((string) $review, 'warn') : null,
        'guvenhizi-health'     => $s['health_fails'] ? array((string) count($s['health_fails']), '') : null,
        'guvenhizi-protection' => array(count($s['hardening_on']) . '/' . count($s['hardening_keys']), ''),
        'guvenhizi-cloudflare' => $s['cf_counts'] && $s['cf_counts']['bad'] > 0 ? array((string) $s['cf_counts']['bad'], 'warn') : null,
    );
    $sections = ghkale_ui_sections();
    ?>
    <header class="gh-top">
        <div class="gh-top-row">
            <div class="gh-brand-lockup">
                <svg class="gh-brand-mark" width="26" height="28" viewBox="0 0 24 26" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M12 2.4c3 1.3 5.5 2.1 8 2.5v7.3c0 5.7-3.3 9.5-8 11.4-4.7-1.9-8-5.7-8-11.4V4.9c2.5-.4 5-1.2 8-2.5z"/>
                    <path d="M6.3 13.3H9l1.5-3.5 2 6.5 1.5-3h3.7"/>
                </svg>
                <h1>SiteHızı Kale<span class="screen-reader-text"> — <?php echo esc_html($sections[$active] ?? ''); ?></span></h1>
            </div>
            <span class="gh-host"><?php echo esc_html(wp_parse_url(home_url(), PHP_URL_HOST)); ?></span>
        </div>
        <nav class="gh-nav" aria-label="Kale bölümleri">
            <?php foreach ($sections as $slug => $label): $c = $counts[$slug] ?? null; ?>
                <a href="<?php echo esc_url(admin_url('admin.php?page=' . $slug)); ?>"<?php echo $slug === $active ? ' class="on" aria-current="page"' : ''; ?>>
                    <?php echo esc_html($label); ?>
                    <?php if ($c): ?><span class="gh-cnt <?php echo esc_attr($c[1]); ?>"><?php echo esc_html($c[0]); ?></span><?php endif; ?>
                </a>
            <?php endforeach; ?>
        </nav>
    </header>
    <hr class="wp-header-end">
    <?php
}
