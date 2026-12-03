<?php
/**
 * Dışarıya giden, sayfayı bekleten istekler (Sağlık H-31). 2026-11-14.
 *
 * Bazı eklentiler her sayfa açılışında kendi sunucusuna cevabını bekleyen bir
 * istek gönderir (lisans/istatistik). Karşı sunucu yavaşsa ziyaretçi o kadar
 * bekler; bazıları yönetici e-postası gibi bilgileri de gönderir. Kale
 * WordPress'in HTTP API'sinden geçen istekleri (wp_remote_*) gözler, isteği
 * hangi eklentinin attığını çağrı yığınından bulur ve özetini 7 gün tutar.
 * WordPress çekirdeğinin ve Kale'nin kendi istekleri sayılmaz. Kayıt sayfa
 * sonunda tek seferde yazılır.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_OW_OPT', 'ghkale_outbound_watch');

add_filter('pre_http_request', function ($pre, $args, $url) {
    if ($pre === false) {
        $GLOBALS['ghkale_ow_start'][$url] = microtime(true);
    }
    return $pre;
}, PHP_INT_MAX, 3);

add_action('http_api_debug', function ($response, $context, $class, $args, $url) {
    if ($context !== 'response' || empty($args['blocking'])) {
        return;
    }
    $start = $GLOBALS['ghkale_ow_start'][$url] ?? null;
    unset($GLOBALS['ghkale_ow_start'][$url]);
    $owner = '';
    // Giden isteği hangi eklentinin yaptığını bulmak için (hata ayıklama değil, özelliğin kendisi).
    foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 40) as $f) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- attributes an outbound request to the calling plugin; this is the feature, not debugging
        if (empty($f['file'])) {
            continue;
        }
        $o = ghkale_file_owner($f['file']);
        if ($o === '__self') {
            return;
        }
        if ($o !== '' && $o !== 'wp-config.php') {
            $owner = $o;
            break;
        }
    }
    if ($owner === '') {
        return; // WordPress çekirdeği (güncelleme kontrolü vb.)
    }
    $host = (string) wp_parse_url($url, PHP_URL_HOST);
    if ($host === '' || $host === wp_parse_url(home_url(), PHP_URL_HOST)) {
        return;
    }
    $ctx = wp_doing_cron() ? 'cron' : (wp_doing_ajax() ? 'ajax' : ((defined('REST_REQUEST') && REST_REQUEST) ? 'rest' : (is_admin() ? 'admin' : 'front')));
    $body = $args['body'] ?? '';
    $body = is_array($body) ? http_build_query($body) : (string) $body;
    $email = (string) get_option('admin_email');
    $GLOBALS['ghkale_ow_buf'][] = array(
        'owner' => $owner, 'host' => $host, 'ctx' => $ctx,
        'ms' => $start ? (int) round((microtime(true) - $start) * 1000) : 0,
        'timeout' => (int) ($args['timeout'] ?? 5),
        'nossl' => isset($args['sslverify']) && !$args['sslverify'] && stripos($url, 'https://') === 0,
        'email' => $email !== '' && (stripos($body, $email) !== false || stripos($body, rawurlencode($email)) !== false),
    );
}, 10, 5);

add_action('shutdown', function () {
    if (empty($GLOBALS['ghkale_ow_buf'])) {
        return;
    }
    $log = get_option(GHKALE_OW_OPT, array());
    $now = time();
    foreach ($GLOBALS['ghkale_ow_buf'] as $r) {
        $k = md5($r['owner'] . '|' . $r['host'] . '|' . $r['ctx']);
        $e = $log[$k] ?? array('owner' => $r['owner'], 'host' => $r['host'], 'ctx' => $r['ctx'], 'first' => $now, 'count' => 0, 'max_ms' => 0, 'timeout' => 0, 'nossl' => false, 'email' => false);
        $e['count']++;
        $e['last'] = $now;
        $e['max_ms'] = max($e['max_ms'], $r['ms']);
        $e['timeout'] = max($e['timeout'], $r['timeout']);
        $e['nossl'] = $e['nossl'] || $r['nossl'];
        $e['email'] = $e['email'] || $r['email'];
        $log[$k] = $e;
    }
    // 7 günden eski kayıtları at, en fazla 40 kayıt tut.
    $log = array_filter($log, function ($e) use ($now) { return $now - (int) ($e['last'] ?? 0) < 7 * DAY_IN_SECONDS; });
    uasort($log, function ($a, $b) { return $b['count'] <=> $a['count']; });
    update_option(GHKALE_OW_OPT, array_slice($log, 0, 40, true), false);
});

/** Sağlık maddesi H-31. */
function ghkale_ow_health_check() {
    $base = array('id' => 'H-31', 'label' => 'Dışarıya giden, sayfayı bekleten istekler');
    $log = get_option(GHKALE_OW_OPT, array());
    $ctx_label = array('front' => 'ziyaretçi sayfasında', 'admin' => 'yönetim panelinde', 'ajax' => 'arka plan isteğinde', 'rest' => 'REST isteğinde', 'cron' => 'zamanlanmış görevde');
    $bad = array();
    $email = false;
    foreach ($log as $e) {
        $front = $e['ctx'] === 'front' && $e['count'] >= 5;
        $often_admin = $e['ctx'] === 'admin' && $e['count'] >= 50;
        if (!$front && !$often_admin && !$e['email']) {
            continue;
        }
        $email = $email || $e['email'];
        $bad[] = sprintf('%s → %s: %s, 7 günde %s kez, en uzun %s sn, bekleme sınırı %d sn%s%s',
            $e['owner'], $e['host'], $ctx_label[$e['ctx']] ?? $e['ctx'], number_format_i18n($e['count']),
            number_format_i18n($e['max_ms'] / 1000, 1), $e['timeout'],
            $e['email'] ? ', yönetici e-postanızı gönderiyor' : '', $e['nossl'] ? ', SSL doğrulaması kapalı' : '');
    }
    if (!$bad) {
        return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null,
            'desc' => $log ? 'Eklentilerin dış istekleri yalnız arka planda; ziyaretçiyi bekleten ya da yönetici e-postanızı gönderen bir istek görülmedi.' : 'Son 7 günde eklentilerden dışarıya bekleten bir istek görülmedi.');
    }
    return $base + array('pass' => false, 'severity' => 'medium',
        'desc' => implode('; ', array_slice($bad, 0, 5)) . '. Bu istekler cevap gelene kadar sayfayı bekletir; karşı sunucu yavaşlarsa siteniz de yavaşlar.' . ($email ? ' Yönetici e-posta adresinizin üçüncü bir tarafa gönderilmesi KVKK açısından da bilmeniz gereken bir durumdur.' : ''),
        'fix' => 'Eklentinin bu davranışı kapatan bir ayarı var mı bakın; yoksa geliştiricisine bildirin ya da alternatifini düşünün.');
}
