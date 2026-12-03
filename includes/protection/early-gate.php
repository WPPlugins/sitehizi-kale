<?php
/**
 * Tarama Botu Freni (0.9.97) — Cloudflare'i olmayan sitelerde de botları
 * durdurmak için.
 *
 * Neden: Cloudflare bağlı değilken Kale'nin bot tarafı giriş kilidi ve IP
 * listesinden ibaretti. 15.11.2026 seouygula erişim kaydı: 24 saatte 751
 * "bulunamadı" (404) yanıtının yalnız 12'si eksik görsel/CSS; geri kalanı
 * var olmayan PHP ve ayar dosyalarını yoklayan tarayıcılar. Tek IP dakikada
 * 33–154 adet 404 üretiyor; arama motorları hiç 404 almamış.
 *
 * Nasıl:
 * - Tespit burada: sayfa 404 olunca (statik dosya değilse, giriş yapmış
 *   kullanıcı değilse) IP'nin o dakikalık sayacı artar. Her istekte değil,
 *   yalnız 404'te yazılır. Kalıcı nesne önbelleği varsa sayaç oradadır,
 *   yoksa geçici kayıt (transient).
 * - Eşikte (GHKALE_EG_THRESHOLD/dk) engel: 1 saat, 7 gün içinde tekrarında 6
 *   saat, sonra 24 saat. "Yalnız kaydet" modunda engellemez, kaydeder.
 * - Uygulama mu-plugins/gh-kale-erken-kapi.php'de: diğer eklentiler ve tema
 *   yüklenmeden 403. Liste WordPress'in her istekte zaten okuduğu tek bir
 *   seçenekte (autoload), ek sorgu yok. mu-plugin yazılamazsa aynı kontrol
 *   plugins_loaded'da yapılır.
 * - Hiç sayılmaz: sunucunun kendisi, panel/ANALİZ/TR sunucusu (site
 *   taraması kırık linklerde çok 404 üretebilir), son 30 günde yönetici
 *   girişi yapılan adresler, ters DNS ile doğrulanmış arama motorları,
 *   Cloudflare kenar sunucuları (gerçek IP geri yüklenmemiş hostta bunlar
 *   binlerce ziyaretçinin adresidir).
 * - Cloudflare IP senkronu açıksa engel aynı süreyle Cloudflare'e de gider.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_EG_THRESHOLD', 15);
define('GHKALE_EG_TRUSTED', array('213.238.170.159')); // panel.sitehizi.com + analiz.sitehizi.com

ghkale_hardening_register('early_gate', 'Tarama Botu Freni', 'Var olmayan sayfaları art arda yoklayan botları (bir dakikada ' . GHKALE_EG_THRESHOLD . ' ya da daha fazla "bulunamadı") önce 1 saat, tekrarlarsa daha uzun engeller. Engellenen adres diğer eklentiler ve tema yüklenmeden durdurulur. Arama motorları, Google\'ın kullanıcı adına gezen ajanı (Google-Agent), sunucunuzun kendisi, SiteHızı paneli ve yöneticilerin giriş yaptığı adresler hiç sayılmaz. Cloudflare bağlı olmayan sitelerde botlara karşı ana korumadır; açınca ilk gün "Yalnız kaydet" modunda çalışır.');

/* ---------------------------------------------------------------------
 * Durum
 * ------------------------------------------------------------------- */

function ghkale_eg_mode() {
    return get_option('ghkale_eg_mode', 'log') === 'block' ? 'block' : 'log';
}

function ghkale_eg_blocks() {
    $b = get_option('ghkale_eg_blocks', array());
    return is_array($b) ? $b : array();
}

function ghkale_eg_save_blocks($blocks) {
    // autoload: mu-plugin her istekte okur, ayrı sorgu olmasın.
    update_option('ghkale_eg_blocks', $blocks, true);
}

function ghkale_eg_log_add($row) {
    $log = get_option('ghkale_eg_log', array());
    $log = is_array($log) ? $log : array();
    array_unshift($log, $row + array('at' => time()));
    update_option('ghkale_eg_log', array_slice($log, 0, 60), false);
}

/* ---------------------------------------------------------------------
 * Hiç sayılmayanlar
 * ------------------------------------------------------------------- */

function ghkale_eg_is_trusted($ip) {
    if ($ip === '' || $ip === '127.0.0.1' || $ip === '::1') {
        return true;
    }
    if (!empty($_SERVER['SERVER_ADDR']) && $ip === $_SERVER['SERVER_ADDR']) {
        return true;
    }
    if (in_array($ip, GHKALE_EG_TRUSTED, true)) {
        return true;
    }
    if (function_exists('ghkale_shield_is_cloudflare_ip') && ghkale_shield_is_cloudflare_ip($ip)) {
        return true;
    }
    $admins = get_option('ghkale_eg_admin_ips', array());
    if (is_array($admins) && isset($admins[$ip]) && (int) $admins[$ip] > time() - 30 * DAY_IN_SECONDS) {
        return true;
    }
    return (bool) apply_filters('ghkale_eg_is_trusted', false, $ip);
}

/** Yönetici girişi yapılan adresleri 30 gün hatırla (en çok 20). */
add_action('wp_login', function ($login, $user) {
    if (!($user instanceof WP_User) || !user_can($user, 'manage_options') || !function_exists('ghkale_shield_client_ip')) {
        return;
    }
    $ip = ghkale_shield_client_ip();
    $admins = get_option('ghkale_eg_admin_ips', array());
    $admins = is_array($admins) ? $admins : array();
    $admins[$ip] = time();
    arsort($admins);
    update_option('ghkale_eg_admin_ips', array_slice($admins, 0, 20, true), false);
    // Kendi adresi yanlışlıkla engellenmişse kalksın.
    $blocks = ghkale_eg_blocks();
    if (isset($blocks[$ip])) {
        unset($blocks[$ip]);
        ghkale_eg_save_blocks($blocks);
    }
}, 10, 2);

/**
 * Arama motoru botu mu? Kullanıcı aracısı iddia ediyorsa ters DNS + ileri
 * DNS ile doğrulanır (Google'ın önerdiği yöntem). Yalnız eşiğe ulaşınca
 * çalışır; sonuç 1 gün saklanır.
 *
 * 0.9.107: Google-Agent (kullanıcı adına gezen Google ajanı) de sayılmaz.
 * Google bu ajanın isteklerinin birçok kullanıcıdan ortak bir IP havuzundan
 * çıktığını yazıyor; tek IP'yi engellemek hepsini keser. Önce Google'ın
 * user-triggered-agents.json listesine bakılır, olmazsa ters DNS.
 */
function ghkale_eg_is_verified_search_bot($ip, $ua) {
    if (!preg_match('~googlebot|google-inspectiontool|google-agent|bingbot|yandex|applebot|duckduckbot~i', (string) $ua)) {
        return false;
    }
    $key = 'ghkale_eg_bot_' . md5($ip);
    $cached = get_transient($key);
    if ($cached !== false) {
        return $cached === 'yes';
    }
    $ok = false;
    if (stripos((string) $ua, 'Google-Agent') !== false && function_exists('ghkale_aib_verify') && ghkale_aib_verify('google-agent', $ip) === 'verified') {
        set_transient($key, 'yes', DAY_IN_SECONDS);
        return true;
    }
    $host = @gethostbyaddr($ip);
    if ($host && $host !== $ip && preg_match('~\.(googlebot\.com|google\.com|googleusercontent\.com|search\.msn\.com|yandex\.(ru|net|com)|applebot\.apple\.com|duckduckgo\.com)$~i', $host)) {
        $forward = @gethostbynamel($host);
        $ok = is_array($forward) && in_array($ip, $forward, true);
        if (!$ok && strpos($ip, ':') !== false) {
            $aaaa = @dns_get_record($host, DNS_AAAA);
            foreach ((array) $aaaa as $r) {
                if (!empty($r['ipv6']) && inet_pton($r['ipv6']) === inet_pton($ip)) {
                    $ok = true;
                }
            }
        }
    }
    set_transient($key, $ok ? 'yes' : 'no', DAY_IN_SECONDS);
    return $ok;
}

/* ---------------------------------------------------------------------
 * Tespit: 404 sayacı
 * ------------------------------------------------------------------- */

function ghkale_eg_is_static_path($path) {
    return (bool) preg_match('~\.(png|jpe?g|gif|webp|avif|svg|ico|bmp|css|js|mjs|map|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf)$~i', $path);
}

/**
 * IP'nin bu dakikadaki 404 sayacını bir artırır; dönüş: bu dakika + önceki
 * dakika toplamı. Yalnız bu dakikaya bakılsaydı dakika sınırına denk gelen
 * bir tarayıcı eşiğin neredeyse iki katına kadar fark edilmeden geçerdi
 * (test sitesinde görüldü).
 */
function ghkale_eg_hit($ip) {
    $minute = (int) floor(time() / 60);
    $base = 'ghkale_eg_' . md5($ip) . '_';
    $ext = wp_using_ext_object_cache();
    $n = false;
    if ($ext) {
        wp_cache_add($base . $minute, 0, 'ghkale_eg', 180);
        $n = wp_cache_incr($base . $minute, 1, 'ghkale_eg');
        $prev = (int) wp_cache_get($base . ($minute - 1), 'ghkale_eg');
    }
    if ($n === false) {
        $n = (int) get_transient($base . $minute) + 1;
        set_transient($base . $minute, $n, 180);
        $prev = (int) get_transient($base . ($minute - 1));
    }
    return (int) $n + $prev;
}

add_action('template_redirect', function () {
    if (!is_404() || !ghkale_hardening_is_active('early_gate') || is_user_logged_in() || !function_exists('ghkale_shield_client_ip')) {
        return;
    }
    $path = (string) wp_parse_url((string) wp_unslash($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only the URL path is used for matching and a truncated log entry; sanitize_text_field() would strip percent-encoded characters
    if ($path === '' || ghkale_eg_is_static_path($path)) {
        return;
    }
    $ip = ghkale_shield_client_ip();
    if (ghkale_eg_is_trusted($ip)) {
        return;
    }
    $n = ghkale_eg_hit($ip);
    // Eşik aşıldıysa bir kez tetikle (engelle modunda adres zaten bir daha
    // buraya ulaşmaz; yalnız kaydet modunda kayıt 10 dakikada bir düşer).
    if ($n >= GHKALE_EG_THRESHOLD && !get_transient('ghkale_eg_fired_' . md5($ip))) {
        set_transient('ghkale_eg_fired_' . md5($ip), 1, 10 * MINUTE_IN_SECONDS);
        ghkale_eg_trigger($ip, $n, $path, isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '');
    }
}, 0);

function ghkale_eg_trigger($ip, $hits, $path, $ua) {
    $row = array('ip' => $ip, 'hits' => $hits, 'path' => mb_substr($path, 0, 120), 'ua' => mb_substr($ua, 0, 120));
    if (ghkale_eg_is_verified_search_bot($ip, $ua)) {
        ghkale_eg_log_add($row + array('action' => 'search_bot'));
        return;
    }
    if (ghkale_eg_mode() !== 'block') {
        ghkale_eg_log_add($row + array('action' => 'would_block'));
        return;
    }
    // Tekrar sayısı: 7 gün içinde kaçıncı engel.
    $strikes = get_option('ghkale_eg_strikes', array());
    $strikes = is_array($strikes) ? $strikes : array();
    $s = $strikes[$ip] ?? array('n' => 0, 't' => 0);
    $n = ((int) $s['t'] > time() - 7 * DAY_IN_SECONDS) ? (int) $s['n'] + 1 : 1;
    $strikes[$ip] = array('n' => $n, 't' => time());
    foreach ($strikes as $k => $v) {
        if ((int) ($v['t'] ?? 0) < time() - 7 * DAY_IN_SECONDS) {
            unset($strikes[$k]);
        }
    }
    update_option('ghkale_eg_strikes', $strikes, false);
    $ttl = $n >= 3 ? DAY_IN_SECONDS : ($n === 2 ? 6 * HOUR_IN_SECONDS : HOUR_IN_SECONDS);

    $blocks = ghkale_eg_blocks();
    $blocks[$ip] = array('until' => time() + $ttl, 'n' => $n);
    delete_transient('ghkale_eg_fired_' . md5($ip)); // engel bitince yeniden tetiklenebilsin
    ghkale_eg_save_blocks($blocks);
    ghkale_eg_log_add($row + array('action' => 'blocked', 'ttl' => $ttl));

    // Cloudflare IP senkronu açıksa engel kenarda da uygulansın (aynı süre;
    // süresi dolunca ip-blacklist.php'nin saatlik temizliği kuralı siler).
    if (function_exists('ghkale_cf_ip_sync_enabled') && ghkale_cf_ip_sync_enabled() && function_exists('ghkale_ip_ban_add')) {
        ghkale_ip_ban_add($ip, true, $ttl);
    }
}

/* ---------------------------------------------------------------------
 * Uygulama: mu-plugin yoksa yedek kontrol
 * ------------------------------------------------------------------- */

add_action('plugins_loaded', function () {
    if (PHP_SAPI === 'cli' || ghkale_rescue_bypass_requested() || !ghkale_hardening_is_active('early_gate')) {
        return;
    }
    $blocks = ghkale_eg_blocks();
    if (!$blocks || !function_exists('ghkale_shield_client_ip')) {
        return;
    }
    $ip = ghkale_shield_client_ip();
    if (isset($blocks[$ip]) && (int) $blocks[$ip]['until'] > time()) {
        status_header(403);
        nocache_headers();
        header('Content-Type: text/plain; charset=utf-8');
        header('X-LiteSpeed-Cache-Control: no-cache');
        echo '403 Forbidden';
        exit;
    }
}, 1);

/** Saatlik: süresi dolan engelleri listeden çıkar (autoload seçeneği küçük kalsın). */
add_action('ghkale_eg_cleanup', function () {
    $blocks = ghkale_eg_blocks();
    $changed = false;
    foreach ($blocks as $ip => $b) {
        if ((int) ($b['until'] ?? 0) <= time()) {
            unset($blocks[$ip]);
            $changed = true;
        }
    }
    if ($changed) {
        ghkale_eg_save_blocks($blocks);
    }
});
add_action('init', function () {
    if (ghkale_hardening_is_enabled('early_gate') && !wp_next_scheduled('ghkale_eg_cleanup')) {
        wp_schedule_event(time() + 300, 'hourly', 'ghkale_eg_cleanup');
    }
});


function ghkale_hardening_try_enable_early_gate() {
    ghkale_hardening_enable('early_gate');
    if (!get_option('ghkale_eg_mode')) {
        update_option('ghkale_eg_mode', 'log', false);
    }
    return array('ok' => true);
}

function ghkale_hardening_undo_early_gate() {
    ghkale_eg_save_blocks(array());
    wp_clear_scheduled_hook('ghkale_eg_cleanup');
}


/* ---------------------------------------------------------------------
 * Ayar ekranı: Koruma > IP Yasak Listesi
 * ------------------------------------------------------------------- */

add_action('admin_post_ghkale_eg_mode', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_eg_mode');
    $mode = isset($_POST['ghkale_eg_mode']) && $_POST['ghkale_eg_mode'] === 'block' ? 'block' : 'log';
    update_option('ghkale_eg_mode', $mode, false);
    if ($mode === 'log') {
        ghkale_eg_save_blocks(array());
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=ip#gh-eg'));
    exit;
});

add_action('admin_post_ghkale_eg_unblock', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_eg_unblock');
    $ip = isset($_POST['ghkale_ip']) ? sanitize_text_field(wp_unslash($_POST['ghkale_ip'])) : '';
    $blocks = ghkale_eg_blocks();
    unset($blocks[$ip]);
    ghkale_eg_save_blocks($blocks);
    delete_transient('ghkale_eg_fired_' . md5($ip));
    $strikes = get_option('ghkale_eg_strikes', array());
    if (is_array($strikes) && isset($strikes[$ip])) {
        unset($strikes[$ip]);
        update_option('ghkale_eg_strikes', $strikes, false);
    }
    if (function_exists('ghkale_ip_ban_expires') && ghkale_ip_ban_expires($ip)) {
        ghkale_ip_ban_remove($ip);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-protection&tab=ip#gh-eg'));
    exit;
});

function ghkale_eg_render_admin_section() {
    $enabled = ghkale_hardening_is_enabled('early_gate');
    $mode = ghkale_eg_mode();
    $blocks = array_filter(ghkale_eg_blocks(), function ($b) { return (int) ($b['until'] ?? 0) > time(); });
    $log = array_slice((array) get_option('ghkale_eg_log', array()), 0, 15);
    $labels = array('blocked' => array('low', 'Engellendi'), 'would_block' => array('mid', 'Engellenecekti'), 'search_bot' => array('ok', 'Arama motoru, dokunulmadı'));
    $cf = function_exists('ghkale_cf_connected') && ghkale_cf_connected();
    ?>
    <h2 id="gh-eg" style="margin-top:0">Tarama Botu Freni</h2>
    <p style="font-size:0.9rem;line-height:1.6;color:#3D3C37;max-width:75ch">Sitenizde olmayan sayfaları art arda yoklayan botlar (açık arayan tarayıcılar) bir dakikada <?php echo (int) GHKALE_EG_THRESHOLD; ?> ya da daha fazla "bulunamadı" sayfasına düşer. Fren bu adresleri önce 1 saat, tekrarlarsa 6 ve 24 saat engeller. Eksik görseller, giriş yapmış kullanıcılar, arama motorları, sunucunuzun kendisi ve yöneticilerin giriş yaptığı adresler hiç sayılmaz.</p>
    <?php if (!$enabled): ?>
        <p><span class="gh-pill mid">Kapalı</span> Açmak için Koruma → Sertleştirme'de "Tarama Botu Freni"ni açın.<?php echo $cf ? '' : ' Sitenizde Cloudflare bağlı olmadığı için bu fren önerilir.'; ?></p>
        <?php return; ?>
    <?php endif; ?>

    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display:flex;flex-wrap:wrap;gap:0.6rem;align-items:center;margin:0.4rem 0 1rem">
        <?php wp_nonce_field('ghkale_eg_mode'); ?>
        <input type="hidden" name="action" value="ghkale_eg_mode">
        <label><input type="radio" name="ghkale_eg_mode" value="log" <?php checked($mode, 'log'); ?>> Yalnız kaydet <span style="color:#666">(kimseyi engellemez, kimin engelleneceğini gösterir)</span></label>
        <label><input type="radio" name="ghkale_eg_mode" value="block" <?php checked($mode, 'block'); ?>> Engelle</label>
        <button type="submit" class="button gh-b sm sec">Kaydet</button>
    </form>

    <?php if ($blocks): ?>
        <h3 style="font-size:0.95rem">Şu an engelli adresler</h3>
        <table class="widefat striped" style="max-width:640px;margin-bottom:1rem">
            <tbody>
            <?php foreach ($blocks as $ip => $b): ?>
                <tr>
                    <td><?php echo esc_html($ip); ?></td>
                    <td style="color:#555;font-size:0.85rem"><?php echo esc_html(wp_date('d.m.Y H:i', (int) $b['until']) . ' tarihine kadar' . ((int) ($b['n'] ?? 1) > 1 ? ' · ' . (int) $b['n'] . '. kez' : '')); ?></td>
                    <td style="width:100px">
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                            <?php wp_nonce_field('ghkale_eg_unblock'); ?>
                            <input type="hidden" name="action" value="ghkale_eg_unblock">
                            <input type="hidden" name="ghkale_ip" value="<?php echo esc_attr($ip); ?>">
                            <button type="submit" class="button button-small">Kaldır</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>

    <h3 style="font-size:0.95rem">Son olaylar</h3>
    <?php if ($log): ?>
        <table class="widefat striped" style="max-width:900px">
            <thead><tr><th style="width:110px">Zaman</th><th style="width:130px">Adres</th><th>Son yokladığı adres</th><th style="width:170px">Durum</th></tr></thead>
            <tbody>
            <?php foreach ($log as $row): $l = $labels[$row['action']] ?? array('mid', $row['action']); ?>
                <tr>
                    <td><?php echo esc_html(wp_date('d.m H:i', (int) $row['at'])); ?></td>
                    <td><?php echo esc_html($row['ip']); ?></td>
                    <td><code style="font-size:0.8rem"><?php echo esc_html($row['path']); ?></code><br><span style="color:#777;font-size:0.78rem"><?php echo esc_html($row['ua'] !== '' ? $row['ua'] : '(tarayıcı bilgisi yok)'); ?></span></td>
                    <td><span class="gh-pill <?php echo esc_attr($l[0]); ?>"><?php echo esc_html($l[1]); ?></span></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php else: ?>
        <p style="color:#666;font-size:0.88rem">Henüz eşiğe ulaşan bir adres olmadı.</p>
    <?php endif; ?>
    <?php
}
