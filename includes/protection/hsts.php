<?php
/**
 * HSTS (Strict-Transport-Security) başlığı -- Cloudflare'e bağlı olmayan
 * sitelerde de çalışsın diye PHP seviyesinde (send_headers/login_init/
 * admin_init). Harici "HSTS eklentisi" ihtiyacını kaldırmak için eklendi.
 *
 * Diğer önlemlerden farkı: GERİ ALINAMAZ bir yan etkisi var. Tarayıcı
 * başlığı bir kez gördükten sonra max-age boyunca siteye SADECE HTTPS ile
 * gider -- önlemi kapatmak tarayıcıdaki kaydı silmez. Sertifika bu süre
 * içinde bozulursa ziyaretçi "devam et" seçeneği bile göremez. Bu yüzden:
 *
 *  (1) Açılış her zaman "deneme" modunda (max-age 1 gün). 1 yıllık "kalıcı"
 *      moda ancak GHKALE_HSTS_TEST_MIN_DAYS gün sorunsuz geçtikten sonra
 *      geçilebilir -- deneme sırasında bir şey ters giderse en fazla 1 gün
 *      etkiler.
 *  (2) Açarken https-redirect.php'deki gerçek self-request ile sertifika
 *      doğrulanır; saatlik cron bozulursa başlığı kendiliğinden keser. Bu,
 *      başlığı ZATEN görmüş tarayıcıları kurtarmaz (asıl güvence (1)), ama
 *      yeni ziyaretçilerin kilitlenmesini önler.
 *  (3) includeSubDomains ve preload ayrı ayrı açılır, varsayılan kapalı.
 *      SSL'siz tek bir alt alan adı (mail., panel.) includeSubDomains ile
 *      erişilemez hale gelir; preload listesinden çıkmak aylar sürer.
 *  (4) Başka bir kaynak (eklenti/.htaccess/nginx) zaten HSTS gönderiyorsa
 *      açılmaz -- iki farklı max-age'li çift başlık yerine kullanıcıdan
 *      önce diğerini kapatması istenir. Sunucu seviyesindeki başlıklar
 *      headers_list()'te görünmediği için bu kontrol açılışta gerçek bir
 *      istekle yapılır; aynı istek içinde PHP'den gönderen eklentiler için
 *      ayrıca çalışma anında headers_list() kontrolü var.
 *  (5) Açıldıktan sonra ana sayfaya ziyaretçinin gördüğü haliyle (önbellek
 *      atlatılmadan) istek atılıp başlığın gerçekten ulaştığı doğrulanır --
 *      HTML'i PHP'ye uğramadan sunan önbellekler başlığı düşürebiliyor.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_HSTS_TEST_MIN_DAYS', 3);

ghkale_hardening_register('hsts', 'HSTS (Sıkı HTTPS)', 'Tarayıcılara siteye yalnızca HTTPS ile bağlanmalarını söyler (Strict-Transport-Security). Deneme modunda (1 gün) açılır, ' . GHKALE_HSTS_TEST_MIN_DAYS . ' gün sonra 1 yıllık kalıcı moda geçilebilir. Sertifika bozulursa (saatlik kontrol) başlık kendiliğinden kesilir. Ayarlar aşağıdaki HSTS kartında.');

function ghkale_hsts_settings() {
    $defaults = array('mode' => 'test', 'subdomains' => false, 'preload' => false, 'test_started' => 0);
    $saved = get_option('ghkale_hsts_settings', array());
    return array_merge($defaults, is_array($saved) ? $saved : array());
}

function ghkale_hsts_save_settings($settings) {
    update_option('ghkale_hsts_settings', $settings, false);
}

function ghkale_hsts_header_value($settings = null) {
    $s = $settings ? $settings : ghkale_hsts_settings();
    $full = $s['mode'] === 'full';
    $value = 'max-age=' . ($full ? YEAR_IN_SECONDS : DAY_IN_SECONDS);
    if ($s['subdomains']) {
        $value .= '; includeSubDomains';
    }
    // preload listesi max-age>=1 yıl + includeSubDomains şartı koşuyor --
    // ayar bir şekilde bunlarsız kaydedilmişse bile yarım bir preload
    // bildirimi gönderilmesin.
    if ($s['preload'] && $full && $s['subdomains']) {
        $value .= '; preload';
    }
    return $value;
}

/** Kalıcı moda geçişe kalan saniye (0 = geçilebilir). */
function ghkale_hsts_full_mode_wait_seconds($settings = null) {
    $s = $settings ? $settings : ghkale_hsts_settings();
    $ready_at = (int) $s['test_started'] + GHKALE_HSTS_TEST_MIN_DAYS * DAY_IN_SECONDS;
    return max(0, $ready_at - time());
}

/**
 * Ana sayfanın HTTPS yanıtındaki HSTS başlığını döndürür (yoksa null).
 * $bypass_cache: true -> sunucunun ŞU ANKİ davranışı (önbelleği atlatan
 * sorgu parametresiyle); false -> ziyaretçinin gerçekten gördüğü yanıt.
 */
function ghkale_hsts_fetch_home_header($bypass_cache) {
    $url = set_url_scheme(home_url('/'), 'https');
    if ($bypass_cache) {
        $url = add_query_arg('ghkale_hsts_check', wp_rand(100000, 999999), $url);
    }
    $response = wp_remote_get($url, array('timeout' => 10, 'sslverify' => true, 'redirection' => 2));
    if (is_wp_error($response)) {
        return array('ok' => false, 'error' => $response->get_error_message(), 'value' => null);
    }
    $value = wp_remote_retrieve_header($response, 'strict-transport-security');
    if (is_array($value)) {
        $value = implode(', ', $value);
    }
    return array('ok' => true, 'value' => $value !== '' ? $value : null);
}

/**
 * Bilinen sayfa önbellek eklentilerinin tamamını temizler (HTTP başlığı
 * ekleyen ayarlar açıldığında önbellekteki eski kopyalar başlıksız kalır).
 * Kurulu olmayanın fonksiyonu yoktur, sessizce atlanır.
 */
function ghkale_purge_page_caches() {
    do_action('litespeed_purge_all');
    if (function_exists('rocket_clean_domain')) { rocket_clean_domain(); }
    if (function_exists('w3tc_flush_all')) { w3tc_flush_all(); }
    if (function_exists('wp_cache_clear_cache')) { wp_cache_clear_cache(); }
    if (function_exists('sg_cachepress_purge_cache')) { sg_cachepress_purge_cache(); }
    do_action('breeze_clear_all_cache');
    do_action('wpfc_clear_all_cache');
}

function ghkale_hardening_try_enable_hsts() {
    if (strpos(home_url(), 'https://') !== 0) {
        return array('ok' => false, 'error' => 'Site adresi HTTPS değil (Ayarlar > Genel) — HSTS açılmadı.');
    }
    $check = ghkale_https_redirect_self_check();
    if (!$check['ok']) {
        return array('ok' => false, 'error' => 'HTTPS çalışmıyor görünüyor (' . $check['error'] . ') — HSTS açılmadı, önce sertifikanızı kontrol edin.');
    }
    $existing = ghkale_hsts_fetch_home_header(true);
    if ($existing['ok'] && $existing['value']) {
        return array('ok' => false, 'error' => 'Bu sitede HSTS zaten başka bir kaynaktan gönderiliyor ("' . $existing['value'] . '" — başka bir eklenti, .htaccess ya da sunucu ayarı). İki kaynak çakışmasın diye Kale\'inki açılmadı. Kale\'e taşımak istiyorsanız önce mevcut kaynağı kapatıp tekrar deneyin.');
    }

    // Her açılış deneme modundan başlar -- kapatılıp açılan (ör. sertifika
    // sorunu yüzünden otomatik kapanmış) bir sitede doğrudan 1 yıla dönmek,
    // tam da sorunun henüz netleşmediği anda en uzun kilidi verirdi.
    $settings = ghkale_hsts_settings();
    $settings['mode'] = 'test';
    $settings['preload'] = false;
    $settings['test_started'] = time();
    ghkale_hsts_save_settings($settings);

    ghkale_hardening_enable('hsts');
    delete_option('ghkale_hsts_auto_disabled_reason');
    if (!wp_next_scheduled('ghkale_hsts_cron_check')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'ghkale_hsts_cron_check');
    }

    // Önbellekteki sayfalar başlıksız kopyalar: bilinen sayfa önbelleklerini
    // temizle ki ziyaretçiye giden sayfada başlık hemen görünsün.
    ghkale_purge_page_caches();
    $visible = ghkale_hsts_fetch_home_header(false);
    if ($visible['ok'] && !$visible['value']) {
        $fresh = ghkale_hsts_fetch_home_header(true);
        if ($fresh['ok'] && $fresh['value']) {
            return array('ok' => true, 'warning' => 'HSTS açıldı, ama ziyaretçilere giden ana sayfada başlık henüz görünmüyor — sayfa önbelleği eski kopyayı sunuyor. Önbelleği temizleyin. Temizledikten sonra da görünmüyorsa önbellek eklentiniz sayfaları PHP\'ye uğramadan sunuyordur; o durumda başlığın sunucu seviyesinde eklenmesi gerekir.');
        }
        return array('ok' => true, 'warning' => 'HSTS açıldı, ama ana sayfa yanıtında başlık görünmüyor — sunucu veya bir proxy başlığı düşürüyor olabilir. Hosting sağlayıcınızla kontrol edin.');
    }
    return array('ok' => true);
}

function ghkale_hardening_undo_hsts() {
    $timestamp = wp_next_scheduled('ghkale_hsts_cron_check');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'ghkale_hsts_cron_check');
    }
}

add_action('ghkale_hsts_cron_check', function () {
    if (!ghkale_hardening_is_enabled('hsts')) {
        return;
    }
    $check = ghkale_https_redirect_self_check();
    if (!$check['ok']) {
        ghkale_hardening_disable('hsts', 'ghkale_hardening_undo_hsts');
        update_option('ghkale_hsts_auto_disabled_reason', array(
            'error' => $check['error'],
            'time' => current_time('mysql'),
        ), false);
    }
});

function ghkale_hsts_request_is_https() {
    if (is_ssl()) {
        return true;
    }
    // TLS'i önde sonlandıran proxy'ler (HTTPS sunucu değişkenini
    // doldurmayanlar) için. Sahtelenebilir, ama zararsız: tarayıcılar düz
    // HTTP yanıtındaki HSTS başlığını spesifikasyon gereği yok sayıyor.
    return isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower(sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_PROTO']))) === 'https';
}

function ghkale_hsts_send_header() {
    if (!ghkale_hardening_is_enabled('hsts') || headers_sent() || !ghkale_hsts_request_is_https()) {
        return;
    }
    foreach (headers_list() as $line) {
        if (stripos($line, 'strict-transport-security:') === 0) {
            return; // aynı istekte başka bir eklenti zaten göndermiş
        }
    }
    header('Strict-Transport-Security: ' . ghkale_hsts_header_value());
}
add_action('send_headers', 'ghkale_hsts_send_header', 100);
add_action('login_init', 'ghkale_hsts_send_header', 100);
add_action('admin_init', 'ghkale_hsts_send_header', 100);

add_action('admin_post_ghkale_hsts_save', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_hsts_save');
    $settings = ghkale_hsts_settings();
    $mode = (isset($_POST['ghkale_hsts_mode']) && $_POST['ghkale_hsts_mode'] === 'full') ? 'full' : 'test';
    $subdomains = !empty($_POST['ghkale_hsts_subdomains']);
    $preload = !empty($_POST['ghkale_hsts_preload']);
    $error = null;

    if ($mode === 'full' && $settings['mode'] !== 'full' && ghkale_hsts_full_mode_wait_seconds($settings) > 0) {
        $error = 'Kalıcı moda geçmek için deneme modunun en az ' . GHKALE_HSTS_TEST_MIN_DAYS . ' gün sorunsuz çalışması gerekiyor.';
    } elseif ($preload && !($mode === 'full' && $subdomains)) {
        $error = 'Preload için kalıcı mod ve alt alan adları birlikte açık olmalı.';
    } elseif ($preload && !$settings['preload'] && empty($_POST['ghkale_hsts_preload_ack'])) {
        $error = 'Preload\'u açmak için uyarıyı okuduğunuzu onaylayan kutuyu işaretleyin.';
    }

    if ($error) {
        set_transient('ghkale_hsts_error_' . get_current_user_id(), $error, 60);
    } else {
        if ($mode === 'test' && $settings['mode'] === 'full') {
            $settings['test_started'] = time(); // kalıcıdan denemeye dönüş: bekleme süresi baştan
        }
        $settings['mode'] = $mode;
        $settings['subdomains'] = $subdomains;
        $settings['preload'] = $preload;
        ghkale_hsts_save_settings($settings);
        set_transient('ghkale_hsts_saved_' . get_current_user_id(), 1, 60);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=sertlestirme#gh-hsts'));
    exit;
});

function ghkale_hsts_render_admin_section() {
    $uid = get_current_user_id();
    $error = get_transient('ghkale_hsts_error_' . $uid);
    delete_transient('ghkale_hsts_error_' . $uid);
    $saved = get_transient('ghkale_hsts_saved_' . $uid);
    delete_transient('ghkale_hsts_saved_' . $uid);
    $enabled = ghkale_hardening_is_enabled('hsts');
    $s = ghkale_hsts_settings();
    $wait = ghkale_hsts_full_mode_wait_seconds($s);
    $auto_disabled = get_option('ghkale_hsts_auto_disabled_reason');
    ?>
    <h2 id="gh-hsts">HSTS (Sıkı HTTPS) — Ayarlar</h2>
    <?php ghkale_ui_overlap_warning(ghkale_overlapping_plugins('hsts'), 'HSTS/güvenlik başlığı ekleyebiliyor'); ?>
    <?php if ($error): ?>
        <div class="notice notice-error"><p><?php echo esc_html($error); ?></p></div>
    <?php endif; ?>
    <?php if ($saved): ?>
        <div class="notice notice-success"><p>HSTS ayarları kaydedildi. Sayfa önbelleği kullanıyorsanız temizleyin.</p></div>
    <?php endif; ?>
    <?php if ($auto_disabled): ?>
        <div class="notice notice-warning"><p><strong>HSTS otomatik olarak kapatıldı</strong> (<?php echo esc_html($auto_disabled['time']); ?>): <?php echo esc_html($auto_disabled['error']); ?> — sertifikanızı kontrol edip tekrar açabilirsiniz.</p></div>
    <?php endif; ?>

    <?php if (!$enabled): ?>
        <p style="color:#666">Bu önlem kapalı (yukarıdaki Sertleştirme Anahtarları tablosundan açabilirsiniz). Açıldığında 1 günlük deneme modunda başlar.</p>
        <p style="color:#666"><strong>Başka bir eklentiyle HSTS kullanıyorsanız:</strong> önce o eklentideki HSTS'yi kapatın, sonra buradan açın — iki kaynak aynı anda açıksa Kale açılmayı reddeder.</p>
    <?php else: ?>
        <p>Gönderilen başlık: <code>Strict-Transport-Security: <?php echo esc_html(ghkale_hsts_header_value($s)); ?></code></p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <?php wp_nonce_field('ghkale_hsts_save'); ?>
            <input type="hidden" name="action" value="ghkale_hsts_save">
            <p><strong>Süre</strong></p>
            <p>
                <label><input type="radio" name="ghkale_hsts_mode" value="test" <?php checked($s['mode'], 'test'); ?>> Deneme — 1 gün</label><br>
                <label><input type="radio" name="ghkale_hsts_mode" value="full" <?php checked($s['mode'], 'full'); ?> <?php disabled($s['mode'] !== 'full' && $wait > 0); ?>> Kalıcı — 1 yıl</label>
                <?php if ($s['mode'] !== 'full' && $wait > 0): ?>
                    <span style="color:#666">(<?php echo esc_html(human_time_diff(time(), time() + $wait)); ?> sonra seçilebilir)</span>
                <?php endif; ?>
            </p>
            <p>
                <label><input type="checkbox" name="ghkale_hsts_subdomains" value="1" <?php checked($s['subdomains']); ?>> Alt alan adlarını da kapsa (includeSubDomains)</label><br>
                <span style="color:#666">Dikkat: SSL sertifikası olmayan tek bir alt alan adı (ör. mail., panel., eski bir test alanı) bu açıkken tarayıcılarda erişilemez olur. Tüm alt alan adlarınızın HTTPS çalıştığından emin değilseniz açmayın.</span>
            </p>
            <p>
                <label><input type="checkbox" name="ghkale_hsts_preload" value="1" <?php checked($s['preload']); ?> <?php disabled(!($s['mode'] === 'full' && $s['subdomains']) && !$s['preload']); ?>> Preload</label><br>
                <span style="color:#666">Sadece kalıcı mod ve alt alan adları birlikte açıkken. Tek başına bir şey yapmaz; siteyi ayrıca hstspreload.org'a göndermeniz gerekir. Listeye girdikten sonra çıkmak <strong>aylar</strong> sürer — çoğu site için gerekli değil.</span>
                <?php if (!$s['preload']): ?>
                    <br><label><input type="checkbox" name="ghkale_hsts_preload_ack" value="1"> Preload'un geri alınmasının aylar sürdüğünü anladım</label>
                <?php endif; ?>
            </p>
            <button type="submit" class="button button-primary">Kaydet</button>
        </form>
        <p style="margin-top:16px;color:#666"><strong>Önemli:</strong> HSTS'yi kapatmak, başlığı daha önce görmüş tarayıcılardaki kaydı silmez — o tarayıcılar süre dolana kadar siteye yalnızca HTTPS ile gelmeye devam eder. Bu yüzden deneme modu 1 gün.</p>
    <?php endif; ?>
    <?php
}
