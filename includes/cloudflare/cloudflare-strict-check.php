<?php
/**
 * SSL "Full (strict)" ön kontrolü ve hazırlığı (0.9.99, 0.9.100).
 *
 * Strict modu tek siteye değil zone'daki TÜM turuncu bulutlu adlara
 * uygulanır: Cloudflare her ad için sunucuya o adla (SNI) bağlanır ve
 * sertifikayı doğrular. Geçerli değilse ziyaretçi 526 hatası görür.
 * 15.11.2026 sitehizi.com: sunucudaki Cloudflare Origin sertifikası yalnız
 * "sitehizi.com"u kapsıyordu; www yönlendirmesini WordPress sunucuda
 * yaptığı için strict'te www.sitehizi.com 526 olacaktı. Dört kullanılmayan
 * alt ad da xCloud'un geçersiz yedek sertifikasını gösteriyordu.
 *
 * 0.9.99: "Düzelt"ten önce her turuncu ad denenir, bozulacak varsa strict
 * açılmaz. 0.9.100: kullanıcı teknik metinle baş başa kalıyordu. Artık her
 * engel sınıflandırılır ve çözümü ekranda düğmeyle sunulur:
 *  - unused: sunucuda karşılığı yok (404/bağlantı yok) → kaydı sil (geri
 *    alınabilir). DNS: Edit izni isteğe bağlı.
 *  - redirect: www ↔ ana ad çiftinin sitenin kullanmadığı tarafı → yönlendirmeyi
 *    Cloudflare'de yap; Cloudflare o ad için sunucuya hiç gitmez. Single
 *    Redirect: Edit izni isteğe bağlı.
 *  - other: canlı bir adresin sertifikası sorunlu → hosting firmasına hazır
 *    mesaj ya da "SiteHızı'ya bırakın".
 * Engel varken strict "Güçlendirilecek ayarlar"dan çıkıp "Elle bakılacaklar"a
 * geçer (Full modu da şifreler; strict ek doğrulamadır).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CF_WWW_REDIRECT_DESC', 'SiteHızı Kale — www yönlendirmesi');

/** Ad sertifikanın SAN listesince kapsanıyor mu (tek seviye joker dahil)? */
function ghkale_cf_cert_covers($cert_info, $name) {
    $sans = array();
    foreach (explode(',', (string) ($cert_info['extensions']['subjectAltName'] ?? '')) as $s) {
        $s = trim($s);
        if (stripos($s, 'DNS:') === 0) {
            $sans[] = strtolower(substr($s, 4));
        }
    }
    $name = strtolower($name);
    foreach ($sans as $san) {
        if ($san === $name) {
            return true;
        }
        if (strpos($san, '*.') === 0 && substr_count($name, '.') === substr_count($san, '.')
            && substr($name, strpos($name, '.')) === substr($san, 1)) {
            return true;
        }
    }
    return false;
}

/**
 * Sunucuya $sni adıyla TLS bağlantısı. Dönüş: ['public_ok'=>bool,
 * 'cert'=>parse|null, 'error'=>string, 'http'=>durum kodu (0 = alınamadı)].
 */
function ghkale_cf_tls_check($ip, $sni) {
    $addr = strpos($ip, ':') !== false ? "ssl://[{$ip}]:443" : "ssl://{$ip}:443";
    $cafile = ghkale_abs_path(WPINC . '/certificates/ca-bundle.crt');
    $ctx = stream_context_create(array('ssl' => array(
        'verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $sni, 'SNI_enabled' => true,
        'cafile' => is_readable($cafile) ? $cafile : null, 'capture_peer_cert' => true,
    )));
    $s = @stream_socket_client($addr, $en, $es, 5, STREAM_CLIENT_CONNECT, $ctx);
    if ($s) {
        $p = stream_context_get_params($s);
        fclose($s); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
        $cert = isset($p['options']['ssl']['peer_certificate']) ? openssl_x509_parse($p['options']['ssl']['peer_certificate']) : null;
        return array('public_ok' => true, 'cert' => $cert, 'error' => '', 'http' => 0);
    }
    $ctx = stream_context_create(array('ssl' => array(
        'verify_peer' => false, 'verify_peer_name' => false, 'peer_name' => $sni, 'SNI_enabled' => true, 'capture_peer_cert' => true,
    )));
    $s = @stream_socket_client($addr, $en, $es, 5, STREAM_CLIENT_CONNECT, $ctx);
    if (!$s) {
        return array('public_ok' => false, 'cert' => null, 'error' => 'sunucuya 443 portundan bağlanılamadı', 'http' => 0);
    }
    $p = stream_context_get_params($s);
    $cert = isset($p['options']['ssl']['peer_certificate']) ? openssl_x509_parse($p['options']['ssl']['peer_certificate']) : null;
    // Aynı bağlantıdan sayfa durumunu da sor: sunucuda bu ada ait site var mı?
    stream_set_timeout($s, 5);
    @fwrite($s, "GET / HTTP/1.1\r\nHost: {$sni}\r\nUser-Agent: SiteHizi-Kale\r\nConnection: close\r\n\r\n"); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    $line = (string) @fgets($s, 256);
    fclose($s); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    $http = preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $m) ? (int) $m[1] : 0;
    return array('public_ok' => false, 'cert' => $cert, 'error' => '', 'http' => $http);
}

/** Tek ad için karar: ['why' => '' (çalışır) | Türkçe neden, 'http' => kod]. */
function ghkale_cf_strict_verdict($ip, $name) {
    $r = ghkale_cf_tls_check($ip, $name);
    if ($r['public_ok']) {
        return array('why' => '', 'http' => 0);
    }
    if ($r['error'] !== '') {
        return array('why' => $r['error'], 'http' => 0);
    }
    $c = $r['cert'];
    if (!$c) {
        return array('why' => 'sertifika okunamadı', 'http' => $r['http']);
    }
    $issuer = strtolower(implode(' ', array_map('strval', (array) ($c['issuer'] ?? array()))));
    $is_origin_ca = strpos($issuer, 'cloudflare') !== false && strpos($issuer, 'origin') !== false;
    if ((int) ($c['validTo_time_t'] ?? 0) < time()) {
        return array('why' => 'sertifikanın süresi dolmuş', 'http' => $r['http']);
    }
    if (!ghkale_cf_cert_covers($c, $name)) {
        return array('why' => $is_origin_ca ? 'sunucudaki Cloudflare sertifikası bu adı kapsamıyor' : 'sunucudaki sertifika bu adı kapsamıyor', 'http' => $r['http']);
    }
    if ($is_origin_ca) {
        return array('why' => '', 'http' => 0);
    }
    return array('why' => 'sunucudaki sertifika geçersiz (kendinden imzalı ya da tanınmayan)', 'http' => $r['http']);
}

/** Kale'nin Cloudflare'de kurduğu yönlendirme kurallarının kaynak adları; okunamazsa null. */
function ghkale_cf_redirect_rules($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/http_request_dynamic_redirect/entrypoint", $token);
    if (!$r['ok']) {
        if (stripos($r['error'] ?? '', 'could not find entrypoint') !== false) {
            return array('ok' => true, 'rules' => array());
        }
        return array('ok' => false, 'code' => (int) ($r['code'] ?? 0), 'error' => (string) ($r['error'] ?? ''));
    }
    return array('ok' => true, 'rules' => (array) ($r['result']['rules'] ?? array()));
}

function ghkale_cf_redirect_from_hosts($rules) {
    $out = array();
    foreach ((array) $rules as $rule) {
        if (strpos((string) ($rule['description'] ?? ''), GHKALE_CF_WWW_REDIRECT_DESC) === 0
            && preg_match('~http\.host eq "([^"]+)"~', (string) ($rule['expression'] ?? ''), $m)) {
            $out[] = strtolower($m[1]);
        }
    }
    return $out;
}

/**
 * Zone'daki tüm turuncu adları dener. Dönüş: ['ok'=>bool, 'bad'=>[[ad, neden,
 * tür, hedef]], 'skipped'=>[ad], 'checked'=>n, 'apex', 'canonical'] ya da
 * ['ok'=>false, 'error'=>...] (okunamadı).
 */
function ghkale_cf_strict_precheck() {
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    $rows = ($token && $zone_id && function_exists('ghkale_cf_onboard_zone_records')) ? ghkale_cf_onboard_zone_records($token, $zone_id) : null;
    if ($rows === null) {
        $out = array('ok' => false, 'error' => 'Cloudflare DNS kayıtları okunamadı; token\'da "Zone → DNS: Read" izni olmalı. Hangi adların bozulacağı bilinmeden strict açılmadı.', 'at' => time());
        update_option('ghkale_cf_strict_precheck', $out, false);
        return $out;
    }
    $by_name = array();
    // E-posta/FTP hedefleri: MX ve SRV kayıtlarının gösterdiği adlar.
    $service_targets = array();
    foreach ($rows as $r) {
        if (in_array($r['type'] ?? '', array('MX', 'SRV'), true)) {
            $parts = preg_split('~\s+~', trim((string) $r['content']));
            $service_targets[] = strtolower(rtrim((string) end($parts), '.'));
        }
    }
    foreach ($rows as $r) {
        if (in_array($r['type'] ?? '', array('A', 'AAAA', 'CNAME'), true)) {
            $by_name[strtolower($r['name'])][] = $r;
        }
    }
    $origin = function ($name, $depth = 0) use (&$origin, $by_name) {
        if ($depth > 5 || empty($by_name[$name])) {
            return null;
        }
        foreach (array('A', 'AAAA') as $t) {
            foreach ($by_name[$name] as $r) {
                if ($r['type'] === $t) {
                    return $r['content'];
                }
            }
        }
        foreach ($by_name[$name] as $r) {
            if ($r['type'] === 'CNAME') {
                return $origin(strtolower(rtrim($r['content'], '.')), $depth + 1);
            }
        }
        return null;
    };

    $canonical = strtolower((string) wp_parse_url(home_url(), PHP_URL_HOST));
    $apex = preg_replace('~^www\.~', '', $canonical);
    $rr = ghkale_cf_redirect_rules($token, $zone_id);
    $redirected = $rr['ok'] ? ghkale_cf_redirect_from_hosts($rr['rules']) : array();

    $bad = array();
    $dead = array();
    $skipped = array();
    $checked = 0;
    foreach ($by_name as $name => $recs) {
        $proxied = false;
        foreach ($recs as $r) {
            if (!empty($r['proxied'])) {
                $proxied = true;
            }
        }
        if (!$proxied || strpos($name, '*') !== false) {
            continue;
        }
        if (in_array($name, $redirected, true)) {
            continue; // Cloudflare'de yönlendiriliyor; sunucuya gidilmez
        }
        $fallback = false;
        $note = '';
        foreach ($recs as $r) {
            if (!empty($r['meta']['fallback_origin'])) {
                $fallback = true;
            }
            if (!empty($r['comment'])) {
                $note = (string) $r['comment'];
            }
        }
        if ($fallback) {
            // Cloudflare for SaaS yedek kaynağı: ziyaretçi bu adı açmaz, özel
            // alan adlarının trafiği buraya o alan adının adıyla gelir. Strict'i
            // engellemez; asla silme önerme.
            $skipped[] = $name;
            continue;
        }
        $ip = $origin($name);
        if (!$ip) {
            $skipped[] = $name;
            continue;
        }
        $checked++;
        $v = ghkale_cf_strict_verdict($ip, $name);
        if ($v['why'] === '') {
            continue;
        }
        $pair = ($name === 'www.' . $apex || $name === $apex) && $name !== $canonical;
        $label = strtok($name, '.');
        if ($name !== $apex && $name !== $canonical && (in_array($name, $service_targets, true)
            || (function_exists('ghkale_cf_onboard_unproxyable_labels') && in_array($label, ghkale_cf_onboard_unproxyable_labels(), true)))) {
            // Web sayfası için değil (FTP, e-posta, panel): "sayfa açılmıyor" kullanılmıyor demek değil.
            $kind = 'service';
        } elseif ($pair) {
            $kind = 'redirect';
        } elseif ($name !== $canonical && ($v['http'] === 0 || in_array($v['http'], array(404, 410, 421), true))) {
            $kind = 'unused';
        } else {
            $kind = 'other';
        }
        // Zaten açılmayan ad (bağlantı yok, 404/410/421, 5xx): strict onu bozamaz,
        // yalnız hata sayfası değişir. Engel sayılmaz; isteğe bağlı temizlikte durur.
        $is_dead = !$pair && ($v['http'] === 0 || in_array($v['http'], array(404, 410, 421), true) || $v['http'] >= 500);
        $entry = array($name, $v['why'], $kind, $pair ? $canonical : '', $note);
        if ($is_dead) {
            $dead[] = $entry;
        } else {
            $bad[] = $entry;
        }
    }
    $out = array('ok' => !$bad, 'bad' => $bad, 'dead' => $dead, 'skipped' => $skipped, 'checked' => $checked, 'apex' => $apex, 'canonical' => $canonical, 'at' => time());
    update_option('ghkale_cf_strict_precheck', $out, false);
    return $out;
}

function ghkale_cf_strict_precheck_get() {
    $p = get_option('ghkale_cf_strict_precheck');
    return is_array($p) ? $p : null;
}

/** "Düzelt" reddedilince gösterilecek kısa bildirim (ayrıntı ve düğmeler kartta). */
function ghkale_cf_strict_precheck_message($pc) {
    if (!empty($pc['error'])) {
        return $pc['error'];
    }
    return sprintf('Full (strict) açılmadı: açılsaydı %d adres çalışmaz hale gelecekti. Aşağıdaki "Full (strict) için hazırlık" bölümünde her biri için ne yapılacağı yazıyor.', count($pc['bad']));
}

/* ---------------------------------------------------------------------
 * Düğmeler
 * ------------------------------------------------------------------- */

function ghkale_cf_strict_back($msg, $error = false) {
    set_transient(($error ? 'ghkale_cf_error_' : 'ghkale_cf_notice_') . get_current_user_id(), $msg, 120);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare#gh-cf-strict'));
    exit;
}

function ghkale_cf_strict_perm_hint($what) {
    return ' Bu düğme için token\'da "' . $what . '" izni gerekiyor. "İzinli token oluştur" ile yeni token oluşturup Bağlantı bölümünden yeniden bağlayın ya da aynı adımı Cloudflare panelinden kendiniz yapın.';
}

/** Kullanılmayan adları sil (geri alınabilir: silinen kayıt saklanır). Birden çok ad seçilebilir. */
add_action('admin_post_ghkale_cf_strict_delete', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_strict_delete');
    $names = array_map('strtolower', array_map('sanitize_text_field', (array) wp_unslash($_POST['ghkale_name'] ?? array())));
    $pc = ghkale_cf_strict_precheck_get();
    $allowed = array();
    foreach (array_merge((array) ($pc['bad'] ?? array()), (array) ($pc['dead'] ?? array())) as $b) {
        if ($b[2] === 'unused') {
            $allowed[] = $b[0];
        }
    }
    $names = array_values(array_intersect(array_unique($names), $allowed));
    if (!$names) {
        ghkale_cf_strict_back('Silinecek adres seçilmedi ya da adres artık listede değil; sayfayı yenileyip yeniden deneyin.', true);
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    $deleted = get_option('ghkale_cf_dns_deleted', array());
    $deleted = is_array($deleted) ? $deleted : array();
    $done = array();
    $fail = '';
    foreach ($names as $name) {
        $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?name=" . rawurlencode($name) . '&per_page=50', $token);
        if (!$r['ok']) {
            $fail = 'Cloudflare DNS kayıtları okunamadı: ' . ($r['error'] ?? '');
            break;
        }
        foreach ((array) $r['result'] as $rec) {
            if (!in_array($rec['type'] ?? '', array('A', 'AAAA', 'CNAME'), true)) {
                continue;
            }
            $d = ghkale_cf_api_request('DELETE', "/zones/{$zone_id}/dns_records/" . $rec['id'], $token);
            if (!$d['ok']) {
                $fail = $name . ' silinemedi: ' . ($d['error'] ?? '') . ((int) ($d['code'] ?? 0) === 403 ? ghkale_cf_strict_perm_hint('Zone → DNS: Edit') : '');
                break 2;
            }
            array_unshift($deleted, array('name' => $rec['name'], 'type' => $rec['type'], 'content' => $rec['content'],
                'proxied' => !empty($rec['proxied']), 'ttl' => (int) ($rec['ttl'] ?? 1), 'at' => time()));
            ghkale_cf_log_fix('dns_delete', $rec['type'] . ' ' . $rec['name'] . ' ' . $rec['content'], 'silindi', true, 'Strict hazırlığı: kullanılmayan adres');
        }
        $done[] = $name;
    }
    update_option('ghkale_cf_dns_deleted', array_slice($deleted, 0, 20), false);
    ghkale_cf_strict_precheck();
    if ($fail !== '') {
        ghkale_cf_strict_back(($done ? implode(', ', $done) . ' silindi; ' : '') . $fail, true);
    }
    ghkale_cf_strict_back(implode(', ', $done) . ' silindi. Yanlışlıkla sildiyseniz sayfanın altındaki "Bağlantı ve senkron ayarları" → "Kale\'nin yaptığı DNS değişiklikleri" bölümünden geri alabilirsiniz.');
});

/** Token'a izin eklendikten sonra: izinleri yeniden yokla. */
add_action('admin_post_ghkale_cf_perm_recheck', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_perm_recheck');
    $res = ghkale_cf_check_permissions();
    $state = ghkale_cf_last_permissions();
    $missing = array();
    foreach (ghkale_cf_optional_permission_specs() as $k => $sp) {
        if (($state['optional'][$k] ?? null) !== true) {
            $missing[] = 'Zone → ' . $sp['label'] . ': ' . $sp['type'];
        }
    }
    if (!$res) {
        ghkale_cf_strict_back('İzinler denenemedi; Cloudflare bağlantısını kontrol edin.', true);
    }
    ghkale_cf_strict_back($missing
        ? 'Hâlâ görünmeyen izin: ' . implode(', ', $missing) . '. Cloudflare\'de "Update token"a bastığınızdan emin olun; değişiklik bazen bir dakika sonra yansır.'
        : 'İzinler tamam. Aşağıdaki düğmeleri artık kullanabilirsiniz.', (bool) $missing);
});

/** Ad hangi hizmet için: 'FTP', 'e-posta', 'hosting paneli'. */
function ghkale_cf_strict_service_label($name) {
    $l = strtok(strtolower($name), '.');
    if (in_array($l, array('ftp', 'sftp', 'webdisk'), true)) {
        return 'FTP';
    }
    if (in_array($l, array('cpanel', 'whm', 'plesk'), true)) {
        return 'hosting paneli';
    }
    return 'e-posta';
}

/** E-posta/FTP adlarını gri buluta (DNS only) al. Geri alınabilir. */
add_action('admin_post_ghkale_cf_strict_unproxy', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_strict_unproxy');
    $names = array_map('strtolower', array_map('sanitize_text_field', (array) wp_unslash($_POST['ghkale_name'] ?? array())));
    $pc = ghkale_cf_strict_precheck_get();
    $allowed = array();
    foreach (array_merge((array) ($pc['bad'] ?? array()), (array) ($pc['dead'] ?? array())) as $b) {
        if ($b[2] === 'service') {
            $allowed[] = $b[0];
        }
    }
    $names = array_values(array_intersect(array_unique($names), $allowed));
    if (!$names) {
        ghkale_cf_strict_back('Adres seçilmedi ya da adres artık listede değil; sayfayı yenileyip yeniden deneyin.', true);
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    $log = get_option('ghkale_cf_dns_deleted', array());
    $log = is_array($log) ? $log : array();
    $done = array();
    $fail = '';
    foreach ($names as $name) {
        $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?name=" . rawurlencode($name) . '&per_page=50', $token);
        if (!$r['ok']) {
            $fail = 'Cloudflare DNS kayıtları okunamadı: ' . ($r['error'] ?? '');
            break;
        }
        foreach ((array) $r['result'] as $rec) {
            if (empty($rec['proxied'])) {
                continue;
            }
            $d = ghkale_cf_api_request('PATCH', "/zones/{$zone_id}/dns_records/" . $rec['id'], $token, array('proxied' => false));
            if (!$d['ok']) {
                $fail = $name . ' değiştirilemedi: ' . ($d['error'] ?? '') . ((int) ($d['code'] ?? 0) === 403 ? ghkale_cf_strict_perm_hint('Zone → DNS: Edit') : '');
                break 2;
            }
            array_unshift($log, array('op' => 'unproxy', 'id' => $rec['id'], 'name' => $rec['name'], 'type' => $rec['type'], 'content' => $rec['content'], 'at' => time()));
            ghkale_cf_log_fix('dns_unproxy', $rec['type'] . ' ' . $rec['name'] . ' turuncu', 'gri (DNS only)', true, 'Strict hazırlığı: e-posta/FTP adı');
        }
        $done[] = $name;
    }
    update_option('ghkale_cf_dns_deleted', array_slice($log, 0, 20), false);
    ghkale_cf_strict_precheck();
    if ($fail !== '') {
        ghkale_cf_strict_back(($done ? implode(', ', $done) . ' gri buluta alındı; ' : '') . $fail, true);
    }
    ghkale_cf_strict_back(implode(', ', $done) . ' gri buluta alındı (DNS only); Cloudflare artık bu adreslerin trafiğini taşımıyor. Geri almak için: sayfanın altındaki "Bağlantı ve senkron ayarları" → "Kale\'nin yaptığı DNS değişiklikleri".');
});

/** Silinen kaydı geri koy. */
add_action('admin_post_ghkale_cf_dns_restore', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_dns_restore');
    $i = isset($_POST['ghkale_i']) ? (int) $_POST['ghkale_i'] : -1;
    $deleted = (array) get_option('ghkale_cf_dns_deleted', array());
    if (!isset($deleted[$i])) {
        ghkale_cf_strict_back('Geri alınacak kayıt bulunamadı.', true);
    }
    $rec = $deleted[$i];
    if (($rec['op'] ?? '') === 'unproxy') {
        $r = ghkale_cf_api_request('PATCH', '/zones/' . ghkale_cf_zone_id() . '/dns_records/' . $rec['id'], ghkale_cf_get_token(), array('proxied' => true));
        if (!$r['ok']) {
            $hint = (int) ($r['code'] ?? 0) === 403 ? ghkale_cf_strict_perm_hint('Zone → DNS: Edit') : '';
            ghkale_cf_strict_back('Geri alınamadı: ' . ($r['error'] ?? '') . $hint, true);
        }
        array_splice($deleted, $i, 1);
        update_option('ghkale_cf_dns_deleted', $deleted, false);
        ghkale_cf_log_fix('dns_restore', '', $rec['name'] . ' yeniden turuncu', true, 'Gri buluta alma geri alındı');
        ghkale_cf_strict_precheck();
        ghkale_cf_strict_back($rec['name'] . ' yeniden turuncu buluta alındı.');
    }
    $r = ghkale_cf_api_request('POST', '/zones/' . ghkale_cf_zone_id() . '/dns_records', ghkale_cf_get_token(),
        array('type' => $rec['type'], 'name' => $rec['name'], 'content' => $rec['content'], 'proxied' => (bool) $rec['proxied'], 'ttl' => $rec['ttl'] ?: 1));
    if (!$r['ok']) {
        $hint = (int) ($r['code'] ?? 0) === 403 ? ghkale_cf_strict_perm_hint('Zone → DNS: Edit') : '';
        ghkale_cf_strict_back('Geri alınamadı: ' . ($r['error'] ?? '') . $hint, true);
    }
    array_splice($deleted, $i, 1);
    update_option('ghkale_cf_dns_deleted', $deleted, false);
    ghkale_cf_log_fix('dns_restore', '', $rec['type'] . ' ' . $rec['name'] . ' ' . $rec['content'], true, 'Silinen kayıt geri alındı');
    ghkale_cf_strict_precheck();
    ghkale_cf_strict_back($rec['name'] . ' geri alındı.');
});

/** www ↔ ana ad yönlendirmesini Cloudflare'de kur. */
add_action('admin_post_ghkale_cf_strict_redirect', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_strict_redirect');
    $from = strtolower(sanitize_text_field(wp_unslash($_POST['ghkale_name'] ?? '')));
    $pc = ghkale_cf_strict_precheck_get();
    $to = '';
    foreach ((array) ($pc['bad'] ?? array()) as $b) {
        if ($b[0] === $from && $b[2] === 'redirect') {
            $to = $b[3];
        }
    }
    if ($to === '' || !preg_match('~^[a-z0-9.-]+$~', $from . $to)) {
        ghkale_cf_strict_back('Bu adres için yönlendirme önerilmiyor; sayfayı yenileyip yeniden deneyin.', true);
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    $cur = ghkale_cf_redirect_rules($token, $zone_id);
    // Okunamayan listeye ASLA yazma: müşterinin kendi yönlendirmeleri silinebilir.
    if (!$cur['ok']) {
        $hint = (int) ($cur['code'] ?? 0) === 403 ? ghkale_cf_strict_perm_hint('Zone → Single Redirect: Edit') : '';
        ghkale_cf_strict_back('Cloudflare yönlendirme kuralları okunamadı: ' . $cur['error'] . $hint, true);
    }
    $rules = array();
    foreach ($cur['rules'] as $rule) {
        $mine = strpos((string) ($rule['description'] ?? ''), GHKALE_CF_WWW_REDIRECT_DESC) === 0
            && strpos((string) ($rule['expression'] ?? ''), '"' . $from . '"') !== false;
        if (!$mine) {
            $rules[] = array_intersect_key($rule, array_flip(array('action', 'expression', 'description', 'enabled', 'action_parameters')));
        }
    }
    $rules[] = array(
        'action' => 'redirect',
        'expression' => '(http.host eq "' . $from . '")',
        'description' => GHKALE_CF_WWW_REDIRECT_DESC . ' (' . $from . ' → ' . $to . ')',
        'action_parameters' => array('from_value' => array(
            'status_code' => 301,
            'target_url' => array('expression' => 'concat("https://' . $to . '", http.request.uri.path)'),
            'preserve_query_string' => true,
        )),
    );
    $r = ghkale_cf_api_request('PUT', "/zones/{$zone_id}/rulesets/phases/http_request_dynamic_redirect/entrypoint", $token, array('rules' => $rules));
    if (!$r['ok']) {
        $hint = (int) ($r['code'] ?? 0) === 403 ? ghkale_cf_strict_perm_hint('Zone → Single Redirect: Edit') : '';
        ghkale_cf_strict_back('Yönlendirme kurulamadı: ' . ($r['error'] ?? '') . $hint, true);
    }
    ghkale_cf_log_fix('www_redirect', '', $from . ' → ' . $to, true, 'Strict hazırlığı');
    ghkale_cf_strict_precheck();
    ghkale_cf_strict_back($from . ' artık Cloudflare\'de ' . $to . ' adresine yönleniyor; bu adres için sunucuya gidilmiyor.');
});

add_action('admin_post_ghkale_cf_strict_recheck', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_strict_recheck');
    $pc = ghkale_cf_strict_precheck();
    ghkale_cf_strict_back(!empty($pc['ok']) ? 'Engel kalmadı: SSL/TLS modu için artık "Düzelt"e basabilirsiniz.' : 'Kontrol yenilendi.');
});

/* ---------------------------------------------------------------------
 * Ekran: "Elle bakılacaklar"daki SSL satırının altı
 * ------------------------------------------------------------------- */

/** Hazırlık düğmelerinin istediği isteğe bağlı izinlerden eksik olanlar: key => spec. */
function ghkale_cf_strict_missing_optional($groups) {
    $need = array();
    if ($groups['unused'] || $groups['service']) {
        $need[] = 'dns_edit';
    }
    if ($groups['redirect']) {
        $need[] = 'redirect';
    }
    $state = ghkale_cf_last_permissions();
    $specs = ghkale_cf_optional_permission_specs();
    $out = array();
    foreach ($need as $k) {
        if (($state['optional'][$k] ?? null) !== true) {
            $out[$k] = $specs[$k];
        }
    }
    return $out;
}

function ghkale_cf_strict_render_prep() {
    $pc = ghkale_cf_strict_precheck_get();
    $post = esc_url(admin_url('admin-post.php'));
    if (!$pc || !empty($pc['ok'])) {
        return; // geri alma listesi "Bağlantı ve senkron ayarları"nda
    }
    if (!empty($pc['error'])) {
        echo '<p style="color:var(--gh-danger-ink)">' . esc_html($pc['error']) . '</p>';
        return;
    }
    $groups = array('redirect' => array(), 'service' => array(), 'unused' => array(), 'other' => array());
    foreach ($pc['bad'] as $b) {
        $groups[$b[2]][] = $b;
    }
    $missing = ghkale_cf_strict_missing_optional($groups);
    $host = preg_replace('~^www\.~i', '', (string) wp_parse_url(home_url(), PHP_URL_HOST));
    $support = 'mailto:destek@sitehizi.com?subject=' . rawurlencode('SSL strict hazırlığı - ' . $pc['apex'])
        . '&body=' . rawurlencode("Merhaba,\n\nKale'de SSL/TLS Full (strict) için şu adresler hazır değil:\n" . implode("\n", array_map(function ($b) { return '- ' . $b[0] . ': ' . $b[1]; }, $pc['bad'])) . "\n\nDüzenlemeyi sizin yapmanızı rica ediyorum.");
    $step = 0;
    ?>
    <div id="gh-cf-strict" style="margin-top:0.8rem;border-top:1px solid #EFEDE8;padding-top:0.8rem">
        <strong style="font-size:0.92rem">Full (strict) için hazırlık</strong>
        <p style="font-size:0.86rem;line-height:1.6;color:#3D3C37;max-width:75ch;margin:0.3rem 0 0.7rem">Strict, sunucunuzun sertifikasını da doğrular. Şu <?php echo count($pc['bad']); ?> adres bu doğrulamadan geçemiyor; strict şimdi açılsa "526" hatası verirlerdi. Önce bunları düzeltin, sonra yukarıdaki SSL satırı "Düzelt"e geçer.</p>

        <?php if ($missing): ?>
        <div class="gh-step" style="max-width:none;margin:0 0 0.9rem;border-color:#E9D3B0;background:#FFFBF4">
            <span class="gh-eyebrow">Önce: Cloudflare token'ına <?php echo count($missing); ?> izin ekleyin</span>
            <p>Aşağıdaki düğmeler Cloudflare'de değişiklik yapar; bunun için Kale'nin kullandığı token'a izin vermeniz gerekiyor. Yeni token oluşturmanıza ya da Kale'ye bir şey yapıştırmanıza gerek yok, mevcut token'ı düzenlemeniz yeterli.</p>
            <ol>
                <li><a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener"><strong>Cloudflare token sayfasını açın</strong></a> (yeni sekmede açılır).</li>
                <li>Listede Kale için oluşturulan token'ı bulun (adı genelde <em>SiteHızı Kale - <?php echo esc_html($host); ?></em>). Sağındaki <strong>⋯</strong> → <strong>Edit</strong>.</li>
                <li><strong>Policies</strong> bölümündeki arama kutusuna (<em>Search for permission groups</em>):
                    <ul style="margin:0.2rem 0;padding-left:1.1rem;list-style:disc">
                        <?php if (isset($missing['dns_edit'])): ?><li><code>dns</code> yazın; <strong>DNS</strong> satırında <strong>Edit</strong> kutusunu işaretleyin <span style="color:#777">(DNS kayıtlarını düzenlemek için)</span>.</li><?php endif; ?>
                        <?php if (isset($missing['redirect'])): ?><li><code>redirect</code> yazın; <strong>Single Redirect</strong> satırında <strong>Edit</strong> kutusunu işaretleyin <span style="color:#777">(www yönlendirmesi için)</span>.</li><?php endif; ?>
                    </ul>
                </li>
                <li>En altta <strong>Continue to summary</strong> → <strong>Update token</strong>. Token'ın değeri değişmez.</li>
                <li>Bu sayfaya dönüp aşağıdaki düğmeye basın.</li>
            </ol>
            <form method="post" action="<?php echo esc_url($post); ?>">
                <?php wp_nonce_field('ghkale_cf_perm_recheck'); ?>
                <input type="hidden" name="action" value="ghkale_cf_perm_recheck">
                <button type="submit" class="button gh-b sm pri">İzinleri ekledim, kontrol et</button>
            </form>
            <p style="font-size:0.8rem;color:#777">Uğraşmak istemezseniz <a href="<?php echo esc_url($support); ?>">SiteHızı'ya bırakın</a>; kurulum desteği ücretsiz.</p>
        </div>
        <?php endif; ?>

        <?php foreach ($groups['redirect'] as $b): $locked = isset($missing['redirect']); ?>
            <div class="gh-row" style="padding:0.6rem 0">
                <div class="gh-row-main">
                    <div class="gh-row-title"><?php echo esc_html($b[0]); ?> <span class="gh-pill mid">yönlendirme</span></div>
                    <p>Ziyaretçiyi <?php echo esc_html($b[3]); ?> adresine sunucunuz yönlendiriyor, ama sunucudaki sertifika bu adı kapsamıyor. Yönlendirme Cloudflare'e taşınınca bu adres için sunucunuza hiç gidilmez; sorun kalkar, yönlendirme de hızlanır.</p>
                </div>
                <form method="post" action="<?php echo esc_url($post); ?>">
                    <?php wp_nonce_field('ghkale_cf_strict_redirect'); ?>
                    <input type="hidden" name="action" value="ghkale_cf_strict_redirect">
                    <input type="hidden" name="ghkale_name" value="<?php echo esc_attr($b[0]); ?>">
                    <button type="submit" class="button gh-b sm <?php echo $locked ? 'sec' : 'pri'; ?>"<?php echo $locked ? ' disabled title="Önce yukarıdaki izni ekleyin"' : ''; ?>>Yönlendirmeyi Cloudflare'e taşı</button>
                    <?php if ($locked): ?><div style="font-size:0.75rem;color:#777;margin-top:0.25rem">Önce izin gerekli</div><?php endif; ?>
                </form>
            </div>
        <?php endforeach; ?>

        <?php ghkale_cf_strict_render_dns_groups($groups, $missing, $post); ?>

        <?php foreach ($groups['other'] as $b): ?>
            <div class="gh-row" style="padding:0.6rem 0">
                <div class="gh-row-main">
                    <div class="gh-row-title"><?php echo esc_html($b[0]); ?> <span class="gh-pill low">sertifika</span></div>
                    <p>Bu adres çalışıyor ama sunucudaki sertifikası doğrulanamıyor (<?php echo esc_html($b[1]); ?>). Hosting firmanızdan bu adres için SSL sertifikası kurmasını isteyin; "Cloudflare Origin sertifikası" da yeterli.</p>
                </div>
            </div>
        <?php endforeach; ?>

        <div style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;margin-top:0.6rem">
            <form method="post" action="<?php echo esc_url($post); ?>">
                <?php wp_nonce_field('ghkale_cf_strict_recheck'); ?>
                <input type="hidden" name="action" value="ghkale_cf_strict_recheck">
                <button type="submit" class="button gh-b sm sec">Adresleri yeniden kontrol et</button>
            </form>
            <?php if (!$missing): ?><a class="button gh-b sm ghost" href="<?php echo esc_url($support); ?>">SiteHızı'ya bırakın</a><?php endif; ?>
        </div>

        <?php if (!empty($pc['dead'])):
            $dg = array('redirect' => array(), 'service' => array(), 'unused' => array(), 'other' => array());
            foreach ($pc['dead'] as $b) {
                $dg[$b[2] === 'service' ? 'service' : 'unused'][] = $b;
            }
            $dmiss = isset($missing['dns_edit']) || ((ghkale_cf_last_permissions()['optional']['dns_edit'] ?? null) !== true) ? array('dns_edit' => 1) : array();
        ?>
        <details class="gh-disc" style="margin-top:0.6rem">
            <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_cf_svg_allowed()); ?> Zaten açılmayan <?php echo count($pc['dead']); ?> eski adres (isteğe bağlı temizlik)</summary>
            <p style="font-size:0.84rem;color:#555;margin:0.4rem 0">Bu adresler bugün de açılmıyor; strict onları etkilemez, sitenize de etkisi yok. Temizlemek isterseniz:</p>
            <?php ghkale_cf_strict_render_dns_groups($dg, $dmiss, $post); ?>
        </details>
        <?php endif; ?>
    </div>
    <?php
}

/** E-posta/FTP (gri bulut) ve kullanılmayan (sil) satırları. */
function ghkale_cf_strict_render_dns_groups($groups, $missing, $post) {
    ?>
        <?php if ($groups['service']): $locked = isset($missing['dns_edit']); $svc = array_unique(array_map(function ($b) { return ghkale_cf_strict_service_label($b[0]); }, $groups['service'])); ?>
            <form class="gh-row" style="padding:0.6rem 0" method="post" action="<?php echo esc_url($post); ?>" onsubmit="if(!this.querySelectorAll('input[name=&quot;ghkale_name[]&quot;]:checked').length){return false;} return confirm('Seçilen adresler gri buluta (DNS only) alınacak: Cloudflare aradan çıkar, bağlantılar doğrudan sunucunuza gider. Devam edilsin mi?');">
                <?php wp_nonce_field('ghkale_cf_strict_unproxy'); ?>
                <input type="hidden" name="action" value="ghkale_cf_strict_unproxy">
                <div class="gh-row-main">
                    <div class="gh-row-title"><?php echo esc_html(implode(' / ', $svc)); ?> adresleri turuncu bulutta <span class="gh-pill mid">gri buluta alınmalı</span></div>
                    <p>Bu adresler web sayfası için değil, <?php echo esc_html(implode(' ve ', $svc)); ?> bağlantısı için kullanılır. Cloudflare'in turuncu bulutu yalnız web trafiğini taşır; bu yüzden şu an bu adreslerle <?php echo esc_html(implode(' ya da ', $svc)); ?> bağlantısı büyük ihtimalle kurulamıyor. Gri buluta (DNS only) almak hem bunu düzeltir hem strict'i etkilemez. Silmeyin: bir program ya da cihaz bu adı kullanıyor olabilir.</p>
                    <?php foreach ($groups['service'] as $b): ?>
                        <label style="display:flex;gap:0.4rem;align-items:baseline;margin-top:0.3rem;font-size:0.86rem"><input type="checkbox" name="ghkale_name[]" value="<?php echo esc_attr($b[0]); ?>" checked<?php echo $locked ? ' disabled' : ''; ?>><span><code><?php echo esc_html($b[0]); ?></code> <span style="color:#777">· <?php echo esc_html(ghkale_cf_strict_service_label($b[0])); ?></span></span></label>
                    <?php endforeach; ?>
                    <p style="font-size:0.8rem;color:#777;margin-top:0.35rem">Gri buluttaki adres sunucunuzun IP'sini gösterir. E-postanız başka bir sunucudaysa (MX kaydı oraya bakıyorsa) bu ad eski kalmış olabilir; yine de silmek yerine gri buluta almak güvenli yol.</p>
                </div>
                <div>
                    <button type="submit" class="button gh-b sm <?php echo $locked ? 'sec' : 'pri'; ?>"<?php echo $locked ? ' disabled title="Önce yukarıdaki izni ekleyin"' : ''; ?>>Gri buluta al</button>
                    <?php if ($locked): ?><div style="font-size:0.75rem;color:#777;margin-top:0.25rem">Önce izin gerekli</div><?php endif; ?>
                </div>
            </form>
        <?php endif; ?>

        <?php if ($groups['unused']): $locked = isset($missing['dns_edit']); ?>
            <form class="gh-row" style="padding:0.6rem 0" method="post" action="<?php echo esc_url($post); ?>" onsubmit="var n=this.querySelectorAll('input[name=&quot;ghkale_name[]&quot;]:checked').length; if(!n){return false;} return confirm(n + ' adres Cloudflare DNS\'ten silinecek. Bu adresleri kullanan bir hizmet (ör. FTP programı, e-posta) varsa çalışmaz. Gerekirse sonradan geri alabilirsiniz. Devam edilsin mi?');">
                <?php wp_nonce_field('ghkale_cf_strict_delete'); ?>
                <input type="hidden" name="action" value="ghkale_cf_strict_delete">
                <div class="gh-row-main">
                    <div class="gh-row-title">Kullanılmayan <?php echo count($groups['unused']); ?> adres <span class="gh-pill low">eski kayıt</span></div>
                    <p>Bu adresler web sitesi için açılmış ama sunucunuzda karşılığı yok (sayfa açılmıyor); büyük ihtimalle eskiden kalma. Silinince sorun kalkar, istenirse geri alınır. Kullandığınızı bildiğiniz bir adres varsa işaretini kaldırın.</p>
                    <div style="display:flex;flex-wrap:wrap;gap:0.3rem 1.1rem;margin-top:0.35rem;font-size:0.86rem">
                        <?php foreach ($groups['unused'] as $b): $note = (string) ($b[4] ?? ''); ?>
                            <label style="display:inline-flex;gap:0.35rem;align-items:center"><input type="checkbox" name="ghkale_name[]" value="<?php echo esc_attr($b[0]); ?>"<?php echo $note === '' ? ' checked' : ''; ?><?php echo $locked ? ' disabled' : ''; ?>><code><?php echo esc_html($b[0]); ?></code><?php if ($note !== ''): ?> <span style="color:var(--gh-warn-ink);font-size:0.8rem">· Cloudflare notu: "<?php echo esc_html($note); ?>" — bir servis eklemiş olabilir, emin değilseniz silmeyin</span><?php endif; ?></label>
                        <?php endforeach; ?>
                    </div>
                </div>
                <div>
                    <button type="submit" class="button gh-b sm sec"<?php echo $locked ? ' disabled title="Önce yukarıdaki izni ekleyin"' : ''; ?>>Seçilenleri sil</button>
                    <?php if ($locked): ?><div style="font-size:0.75rem;color:#777;margin-top:0.25rem">Önce izin gerekli</div><?php endif; ?>
                </div>
            </form>
        <?php endif; ?>

    <?php
}

function ghkale_cf_strict_render_deleted($post) {
    $deleted = (array) get_option('ghkale_cf_dns_deleted', array());
    if (!$deleted) {
        return;
    }
    ?>
    <details class="gh-disc" style="margin-top:0.6rem">
        <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_cf_svg_allowed()); ?> Kale'nin yaptığı DNS değişiklikleri (<?php echo count($deleted); ?>)</summary>
        <?php foreach ($deleted as $i => $d): ?>
            <form method="post" action="<?php echo esc_url($post); ?>" style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;margin:0.3rem 0;font-size:0.85rem">
                <?php wp_nonce_field('ghkale_cf_dns_restore'); ?>
                <input type="hidden" name="action" value="ghkale_cf_dns_restore">
                <input type="hidden" name="ghkale_i" value="<?php echo (int) $i; ?>">
                <code><?php echo esc_html(($d['op'] ?? '') === 'unproxy' ? $d['name'] . ' gri buluta alındı' : $d['type'] . ' ' . $d['name'] . ' → ' . $d['content'] . ' silindi'); ?></code>
                <span style="color:#777"><?php echo esc_html(wp_date('d.m H:i', (int) $d['at'])); ?></span>
                <button type="submit" class="button button-small">Geri al</button>
            </form>
        <?php endforeach; ?>
    </details>
    <?php
}
