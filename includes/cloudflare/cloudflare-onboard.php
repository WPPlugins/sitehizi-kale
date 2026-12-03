<?php
/**
 * Cloudflare'e geçiş yardımcısı (0.9.98).
 *
 * 15.11.2026 kararı: Cloudflare kurulumu Kale'ye dahil, ücretsiz; kurulumu
 * SiteHızı yapıyor. Bu dosya o kurulumun en riskli parçasını (DNS taşıma)
 * güvenli ve kısa hale getirir:
 *
 * 1) Durum: site Cloudflare'de mi? Alan adının ad sunucuları (NS) ve sitenin
 *    IP'si DoH ile sorulur. Üç durum: kalkan arkasında (turuncu bulut),
 *    Cloudflare DNS'te ama kalkan kapalı (gri bulut), Cloudflare'de değil.
 * 2) Fotoğraf: Cloudflare'de değilken mevcut DNS kayıtları (A/AAAA/CNAME,
 *    MX, TXT/SPF, DKIM, DMARC, CAA, otomatik bulma SRV'si; yaygın alt alan
 *    adları + sertifika kayıtlarından bulunanlar) okunup saklanır.
 * 3) Karşılaştırma: token bağlanınca (ad sunucuları DEĞİŞMEDEN, Cloudflare'de
 *    "bekliyor" durumdaki zone'da da çalışır) fotoğraftaki her kayıt
 *    Cloudflare'de aranır. Eksik kayıtlar ve turuncu buluta alınmış e-posta
 *    / FTP adresleri (proxy'de e-posta çalışmaz) listelenir.
 * Sonra ad sunucuları değiştirilir. Cloudflare'in otomatik içe aktarması
 * DKIM ve bazı alt alan adlarını kaçırabildiği için 3. adım şart.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!function_exists('ghkale_cf_svg_allowed')) {
    /** Ortak izin listesi: includes/admin/ui.php ghkale_ui_kses_allowed(). */
    function ghkale_cf_svg_allowed() {
        return ghkale_ui_kses_allowed();
    }
}

define('GHKALE_CF_DNS_TYPES', array('A' => 1, 'NS' => 2, 'CNAME' => 5, 'MX' => 15, 'TXT' => 16, 'AAAA' => 28, 'SRV' => 33, 'CAA' => 257));

/** Turuncu buluta alınırsa bozulan adlar (e-posta, FTP, panel). MX hedefleri ayrıca eklenir. */
function ghkale_cf_onboard_unproxyable_labels() {
    return array('mail', 'webmail', 'smtp', 'imap', 'pop', 'pop3', 'ftp', 'cpanel', 'whm', 'webdisk', 'autodiscover', 'autoconfig', 'mx', 'mx1', 'mx2', 'posta', 'eposta', 'plesk');
}

function ghkale_cf_onboard_common_labels() {
    return array_merge(array('www', 'm', 'shop', 'magaza', 'blog', 'cdn', 'api', 'panel', 'demo', 'test', 'dev', 'staging', 'eski', 'yeni'), ghkale_cf_onboard_unproxyable_labels());
}

/* ---------------------------------------------------------------------
 * DoH (toplu)
 * ------------------------------------------------------------------- */

/**
 * Birden çok DoH sorgusunu yapar. $queries: [[ad, tür], …].
 * Dönüş: "ad|TÜR" => Answer dizisi (boş dizi = kayıt yok), null = sorulamadı.
 */
function ghkale_cf_doh_multi($queries) {
    $out = array();
    $reqs = array();
    foreach ($queries as $q) {
        $key = strtolower($q[0]) . '|' . $q[1];
        $reqs[$key] = array(
            'url' => 'https://cloudflare-dns.com/dns-query?name=' . rawurlencode($q[0]) . '&type=' . $q[1],
            'headers' => array('Accept' => 'application/dns-json'),
        );
    }
    $parse = function ($status, $body) {
        if ((int) $status !== 200) {
            return null;
        }
        $d = json_decode((string) $body, true);
        if (!is_array($d)) {
            return null;
        }
        return (array) ($d['Answer'] ?? array());
    };
    // WordPress HTTP API ile sıralı (filtreler, vekil sunucu ayarları geçerli); sorgu başına kısa zaman aşımı.
    foreach ($reqs as $key => $req) {
        $r = wp_remote_get($req['url'], array('timeout' => 5, 'headers' => $req['headers']));
        $out[$key] = is_wp_error($r) ? null : $parse(wp_remote_retrieve_response_code($r), wp_remote_retrieve_body($r));
    }
    return $out;
}

/** DNS değerini karşılaştırılabilir biçime getirir (sondaki nokta, tırnaklar, büyük harf). */
function ghkale_cf_dns_norm($type, $value) {
    $v = trim((string) $value);
    if ($type === 'TXT') {
        // DoH ve Cloudflare uzun TXT'yi "parça1" "parça2" diye bölebilir.
        if (preg_match_all('~"((?:[^"\\\\]|\\\\.)*)"~', $v, $m) && $m[1]) {
            $v = implode('', $m[1]);
        }
        return $v;
    }
    $v = strtolower(rtrim($v, '.'));
    if ($type === 'MX' || $type === 'SRV' || $type === 'CAA') {
        $v = preg_replace('~\s+~', ' ', $v);
        $v = rtrim($v, '.');
        $v = str_replace('"', '', $v);
    }
    return $v;
}

/* ---------------------------------------------------------------------
 * 1) Durum
 * ------------------------------------------------------------------- */

/**
 * Alan adının kökü (zone): sitenin adından başlayıp NS kaydı olan ilk üst
 * ada kadar çıkılır. .com.tr gibi uzantılar için ayrı liste gerekmez.
 */
function ghkale_cf_onboard_apex($host) {
    $labels = explode('.', strtolower(trim($host, '.')));
    $queries = array();
    for ($i = 0; $i < count($labels) - 1; $i++) {
        $queries[] = array(implode('.', array_slice($labels, $i)), 'NS');
    }
    $res = ghkale_cf_doh_multi($queries);
    foreach ($queries as $q) {
        $ans = $res[strtolower($q[0]) . '|NS'] ?? null;
        $ns = array();
        foreach ((array) $ans as $a) {
            if ((int) ($a['type'] ?? 0) === 2 && strtolower(rtrim($a['name'] ?? '', '.')) === strtolower($q[0])) {
                $ns[] = strtolower(rtrim($a['data'], '.'));
            }
        }
        if ($ns) {
            sort($ns);
            return array('apex' => strtolower($q[0]), 'ns' => $ns);
        }
    }
    return null;
}

/** Sitenin Cloudflare durumunu ölçer ve saklar. */
function ghkale_cf_onboard_detect() {
    $host = strtolower((string) wp_parse_url(home_url(), PHP_URL_HOST));
    $z = ghkale_cf_onboard_apex($host);
    $res = ghkale_cf_doh_multi(array(array($host, 'A')));
    $ips = array();
    foreach ((array) ($res[$host . '|A'] ?? array()) as $a) {
        if ((int) ($a['type'] ?? 0) === 1) {
            $ips[] = $a['data'];
        }
    }
    $ranges = function_exists('ghkale_cf_cloudflare_ipv4_ranges') ? ghkale_cf_cloudflare_ipv4_ranges() : array();
    $proxied = false;
    foreach ($ips as $ip) {
        if (ghkale_cf_ip_is_cloudflare($ip, $ranges)) {
            $proxied = true;
        }
    }
    $ns_cf = false;
    foreach ((array) ($z['ns'] ?? array()) as $ns) {
        if (substr($ns, -strlen('.ns.cloudflare.com')) === '.ns.cloudflare.com') {
            $ns_cf = true;
        }
    }
    if (!$z) {
        $state = 'unknown';
    } elseif ($proxied) {
        $state = 'proxied';
    } elseif ($ns_cf) {
        $state = 'dns_only';
    } else {
        $state = 'not_cf';
    }
    $out = array('state' => $state, 'host' => $host, 'apex' => $z['apex'] ?? '', 'ns' => $z['ns'] ?? array(), 'ips' => $ips, 'at' => time());
    update_option('ghkale_cf_onboard_state', $out, false);
    return $out;
}

function ghkale_cf_onboard_state() {
    $s = get_option('ghkale_cf_onboard_state');
    return is_array($s) ? $s : null;
}

/* ---------------------------------------------------------------------
 * 2) Fotoğraf
 * ------------------------------------------------------------------- */

function ghkale_cf_onboard_snapshot($apex) {
    $names = array($apex => true);
    foreach (ghkale_cf_onboard_common_labels() as $l) {
        $names[$l . '.' . $apex] = true;
    }
    $crt = function_exists('ghkale_cf_crtsh_subdomains') ? ghkale_cf_crtsh_subdomains($apex) : null;
    foreach ((array) $crt as $n) {
        $names[$n] = true;
    }

    $q = array(array($apex, 'MX'), array($apex, 'TXT'), array($apex, 'CAA'), array('_dmarc.' . $apex, 'TXT'), array('_autodiscover._tcp.' . $apex, 'SRV'));
    $selectors = function_exists('ghkale_cf_common_dkim_selectors') ? ghkale_cf_common_dkim_selectors() : array('default', 'google', 'selector1', 'selector2');
    foreach ($selectors as $sel) {
        $q[] = array($sel . '._domainkey.' . $apex, 'TXT');
    }
    foreach (array_keys($names) as $n) {
        $q[] = array($n, 'A');
        $q[] = array($n, 'AAAA');
    }
    $res = ghkale_cf_doh_multi($q);

    // MX hedefleri bu alan adının altındaysa onların A kaydı da gerekir.
    $extra = array();
    foreach ((array) ($res[strtolower($apex) . '|MX'] ?? array()) as $a) {
        if ((int) ($a['type'] ?? 0) === 15) {
            $target = strtolower(rtrim(preg_replace('~^\d+\s+~', '', $a['data']), '.'));
            if (!isset($names[$target]) && substr($target, -strlen('.' . $apex)) === '.' . $apex) {
                $extra[] = array($target, 'A');
                $names[$target] = true;
            }
        }
    }
    if ($extra) {
        $res += ghkale_cf_doh_multi($extra);
    }

    $flip = array_flip(GHKALE_CF_DNS_TYPES);
    $records = array();
    $failed = 0;
    foreach ($res as $key => $answers) {
        if ($answers === null) {
            $failed++;
            continue;
        }
        list($qname) = explode('|', $key, 2);
        foreach ($answers as $a) {
            $type = $flip[(int) ($a['type'] ?? 0)] ?? null;
            $name = strtolower(rtrim((string) ($a['name'] ?? ''), '.'));
            if (!$type || $name !== $qname) {
                continue; // CNAME zincirinin hedefindeki kayıtlar bu alan adının değil
            }
            $val = ghkale_cf_dns_norm($type, $a['data'] ?? '');
            $records[$name . '|' . $type . '|' . $val] = array('name' => $name, 'type' => $type, 'value' => $val);
        }
    }
    ksort($records);
    $snap = array('apex' => $apex, 'at' => time(), 'records' => array_values($records), 'failed' => $failed);
    update_option('ghkale_cf_dns_snapshot', $snap, false);
    return $snap;
}

function ghkale_cf_onboard_snapshot_get() {
    $s = get_option('ghkale_cf_dns_snapshot');
    return is_array($s) ? $s : null;
}

/* ---------------------------------------------------------------------
 * 3) Karşılaştırma (token bağlıyken, DNS: Read)
 * ------------------------------------------------------------------- */

function ghkale_cf_onboard_zone_records($token, $zone_id) {
    $all = array();
    for ($page = 1; $page <= 20; $page++) {
        $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?per_page=100&page={$page}", $token);
        if (!$r['ok']) {
            return null;
        }
        $rows = (array) ($r['result'] ?? array());
        $all = array_merge($all, $rows);
        if (count($rows) < 100) {
            break;
        }
    }
    return $all;
}

function ghkale_cf_onboard_compare() {
    $snap = ghkale_cf_onboard_snapshot_get();
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$snap || !$token || !$zone_id) {
        return null;
    }
    $zone = ghkale_cf_onboard_zone_records($token, $zone_id);
    if ($zone === null) {
        $out = array('ok' => false, 'error' => 'Cloudflare DNS kayıtları okunamadı (token\'da "Zone → DNS: Read" izni olmalı).', 'at' => time());
        update_option('ghkale_cf_dns_compare', $out, false);
        return $out;
    }
    $out = ghkale_cf_onboard_compare_records($snap, $zone);
    update_option('ghkale_cf_dns_compare', $out, false);
    return $out;
}


/** Saf karşılaştırma (test edilebilir): fotoğraf + Cloudflare dns_records dizisi. */
function ghkale_cf_onboard_compare_records($snap, $zone) {
    $have = array();
    $by_name = array();
    foreach ($zone as $z) {
        $type = (string) ($z['type'] ?? '');
        $name = strtolower((string) ($z['name'] ?? ''));
        $content = (string) ($z['content'] ?? '');
        if ($type === 'MX') {
            $content = (int) ($z['priority'] ?? 0) . ' ' . $content;
        }
        if ($type === 'SRV' && isset($z['data'])) {
            $d = $z['data'];
            $content = ($d['priority'] ?? '') . ' ' . ($d['weight'] ?? '') . ' ' . ($d['port'] ?? '') . ' ' . ($d['target'] ?? '');
        }
        $have[$name . '|' . $type . '|' . ghkale_cf_dns_norm($type, $content)] = true;
        $by_name[$name][] = $z;
    }

    // Fotoğraftaki her kayıt Cloudflare'de var mı? A/AAAA yerine aynı adda
    // CNAME konmuşsa (ya da tersi) "değişmiş" sayılır, eksik değil.
    $missing = array();
    $changed = array();
    foreach ($snap['records'] as $rec) {
        if ($rec['type'] === 'NS') {
            continue;
        }
        if (isset($have[$rec['name'] . '|' . $rec['type'] . '|' . $rec['value']])) {
            continue;
        }
        // Joker kayıt (*.alanadi.com) varsa yaygın alt adlar ondan çözülüyordu.
        if (isset($have['*.' . $snap['apex'] . '|' . $rec['type'] . '|' . $rec['value']])) {
            continue;
        }
        if (in_array($rec['type'], array('A', 'AAAA', 'CNAME'), true) && !empty($by_name[$rec['name']])) {
            $changed[] = $rec;
            continue;
        }
        $missing[] = $rec;
    }

    // E-posta / FTP adları turuncu bulutta mı?
    $mx_targets = array();
    foreach ($snap['records'] as $rec) {
        if ($rec['type'] === 'MX') {
            $mx_targets[] = preg_replace('~^\d+\s+~', '', $rec['value']);
        }
    }
    $bad_proxy = array();
    foreach ($zone as $z) {
        if (empty($z['proxied'])) {
            continue;
        }
        $name = strtolower((string) $z['name']);
        $label = strtok($name, '.');
        if (in_array($name, $mx_targets, true) || ($name !== $snap['apex'] && in_array($label, ghkale_cf_onboard_unproxyable_labels(), true))) {
            $bad_proxy[] = $name;
        }
    }

    $out = array('ok' => true, 'at' => time(), 'snapshot_at' => $snap['at'], 'checked' => count($snap['records']),
        'missing' => $missing, 'changed' => $changed, 'bad_proxy' => array_values(array_unique($bad_proxy)));
    return $out;
}

/* ---------------------------------------------------------------------
 * Zamanlama: bağlı değilken günde bir durum + fotoğraf
 * ------------------------------------------------------------------- */

/** Alan adı dış hizmetlere (Cloudflare DoH, Cert Spotter / crt.sh) yalnız kullanıcı ölçümü başlattıktan sonra gönderilir. */
function ghkale_cf_onboard_opted_in() {
    return (bool) get_option('ghkale_cf_onboard_optin', false);
}

add_action('ghkale_cf_onboard_daily', function () {
    if (ghkale_cf_connected() || !ghkale_cf_onboard_opted_in()) {
        return;
    }
    $s = ghkale_cf_onboard_detect();
    // Yalnız Cloudflare'e geçmeden ÖNCEKİ hal saklanır; geçtikten sonra
    // fotoğraf yenilenmez (karşılaştırmanın anlamı kalmaz).
    if ($s['state'] === 'not_cf' && $s['apex']) {
        ghkale_cf_onboard_snapshot($s['apex']);
    }
});
add_action('init', function () {
    $scheduled = wp_next_scheduled('ghkale_cf_onboard_daily');
    if (ghkale_cf_onboard_opted_in() && !$scheduled) {
        wp_schedule_event(time() + 600, 'daily', 'ghkale_cf_onboard_daily');
    } elseif (!ghkale_cf_onboard_opted_in() && $scheduled) {
        wp_clear_scheduled_hook('ghkale_cf_onboard_daily');
    }
});

/** Token bağlanınca fotoğraf varsa karşılaştırma hemen çalışsın (ilk bağlantıda seçenek eklenir, sonrakilerde güncellenir). */
function ghkale_cf_onboard_compare_on_connect() {
    if (ghkale_cf_onboard_snapshot_get()) {
        ghkale_cf_onboard_compare();
    }
}
add_action('add_option_ghkale_cf_zone_id', 'ghkale_cf_onboard_compare_on_connect');
add_action('update_option_ghkale_cf_zone_id', 'ghkale_cf_onboard_compare_on_connect');

/* ---------------------------------------------------------------------
 * Yönetim
 * ------------------------------------------------------------------- */

add_action('admin_post_ghkale_cf_onboard_refresh', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_onboard_refresh');
    update_option('ghkale_cf_onboard_optin', true, false);
    $s = ghkale_cf_onboard_detect();
    // Yalnız Cloudflare'e geçmeden önce: zaten Cloudflare DNS'indeyse liste
    // Cloudflare'in kendi kayıtları olur, karşılaştırmanın anlamı kalmaz.
    if ($s['apex'] && $s['state'] === 'not_cf') {
        ghkale_cf_onboard_snapshot($s['apex']);
    }
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare#gh-cf-onboard'));
    exit;
});

add_action('admin_post_ghkale_cf_onboard_stop', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_onboard_stop');
    delete_option('ghkale_cf_onboard_optin');
    delete_option('ghkale_cf_onboard_state');
    wp_clear_scheduled_hook('ghkale_cf_onboard_daily');
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare#gh-cf-onboard'));
    exit;
});

add_action('admin_post_ghkale_cf_onboard_compare', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_onboard_compare');
    ghkale_cf_onboard_compare();
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare#gh-cf-dns'));
    exit;
});

/** Bağlı değilken: durum + fotoğraf kartı. */
function ghkale_cf_onboard_render_status_card() {
    $s = ghkale_cf_onboard_state();
    $post = esc_url(admin_url('admin-post.php'));
    if (!$s || !ghkale_cf_onboard_opted_in()) {
        // Kullanıcı başlatmadan hiçbir dış sorgu yapılmaz.
        ?>
        <div class="card" id="gh-cf-onboard">
            <h2 style="margin:0">Siteniz Cloudflare'de mi?</h2>
            <p style="font-size:0.9rem;line-height:1.6;color:#3D3C37;max-width:75ch">Kale alan adınızın Cloudflare kalkanının arkasında olup olmadığını ölçebilir; değilse geçişte e-postanız ve diğer adresleriniz bozulmasın diye DNS kayıtlarınızın listesini çıkarır. Ölçüm için alan adınız (<?php echo esc_html(wp_parse_url(home_url(), PHP_URL_HOST)); ?>) Cloudflare'in DNS sorgu hizmetine, liste için ayrıca Cert Spotter ve crt.sh sertifika kayıtlarına gönderilir. Başlatırsanız ölçüm günde bir kez yenilenir; istediğiniz zaman durdurabilirsiniz.</p>
            <form method="post" action="<?php echo esc_url($post); ?>" style="margin-top:0.6rem">
                <?php wp_nonce_field('ghkale_cf_onboard_refresh'); ?>
                <input type="hidden" name="action" value="ghkale_cf_onboard_refresh">
                <button type="submit" class="button gh-b pri">Ölç</button>
            </form>
        </div>
        <?php
        return;
    }
    $snap = ghkale_cf_onboard_snapshot_get();
    $titles = array(
        'proxied' => array('ok', 'Siteniz Cloudflare kalkanının arkasında', 'Geriye yalnız Kale\'yi bağlamak kalıyor: aşağıdan token oluşturup yapıştırın.'),
        'dns_only' => array('mid', 'Alan adınız Cloudflare\'de ama kalkan kapalı', 'Ad sunucularınız Cloudflare\'de, ancak site kaydı "gri bulut" olduğu için ziyaretçiler Cloudflare\'den geçmiyor. Token\'ı bağlayın; Kale hangi kaydın turuncu buluta alınacağını gösterir.'),
        'not_cf' => array('low', 'Siteniz Cloudflare\'de değil', 'Botlar ve saldırılar doğrudan sunucunuza ulaşıyor. Cloudflare\'in ücretsiz kalkanına geçişi SiteHızı sizin için ücretsiz yapar; e-postanız ve diğer adresleriniz bozulmasın diye Kale DNS kayıtlarınızın listesini çıkarabilir.'),
        'unknown' => array('mid', 'Durum ölçülemedi', 'Alan adının DNS kayıtları okunamadı. Birazdan yeniden deneyin.'),
    );
    $t = $titles[$s['state']] ?? $titles['unknown'];
    ?>
    <div class="card" id="gh-cf-onboard">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:0.6rem">
            <h2 style="margin:0"><?php echo esc_html($t[1]); ?></h2>
            <span class="gh-pill <?php echo esc_attr($t[0]); ?>"><?php echo esc_html($s['apex'] ?: $s['host']); ?></span>
        </div>
        <p style="font-size:0.9rem;line-height:1.6;color:#3D3C37;max-width:75ch"><?php echo esc_html($t[2]); ?></p>
        <?php if ($s['ns']): ?>
            <p style="font-size:0.82rem;color:#666;margin:0">Ad sunucuları: <?php echo esc_html(implode(', ', $s['ns'])); ?> · Ölçüm: <?php echo esc_html(wp_date('d.m.Y H:i', (int) $s['at'])); ?></p>
        <?php endif; ?>

        <?php if ($s['state'] === 'not_cf'): ?>
            <ol class="gh-prose" style="margin:0.9rem 0 0.4rem;padding-left:1.3rem;line-height:1.75;font-size:0.9rem">
                <li><strong>DNS listesi</strong> — <?php echo $snap ? esc_html(sprintf('%d kayıt, %s', count($snap['records']), wp_date('d.m.Y H:i', (int) $snap['at']))) : 'henüz alınmadı'; ?>.</li>
                <li>Site Cloudflare'e eklenir; ad sunucuları <strong>henüz değiştirilmez</strong>.</li>
                <li>Aşağıdan token bağlanır. Kale listedeki her kaydı Cloudflare'de arar; eksik kayıtları ve turuncu buluta alınmış e-posta adreslerini gösterir.</li>
                <li>Sorun kalmayınca alan adı firmanızda ad sunucuları Cloudflare'inkilerle değiştirilir.</li>
            </ol>
            <div style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;margin:0.6rem 0">
                <a class="button gh-b pri" href="<?php echo esc_url('mailto:destek@sitehizi.com?subject=' . rawurlencode('Cloudflare kurulumu - ' . ($s['apex'] ?: $s['host']))); ?>">Ücretsiz kurulum iste</a>
                <form method="post" action="<?php echo esc_url($post); ?>" style="display:inline">
                    <?php wp_nonce_field('ghkale_cf_onboard_refresh'); ?>
                    <input type="hidden" name="action" value="ghkale_cf_onboard_refresh">
                    <button type="submit" class="button gh-b sm sec"><?php echo $snap ? 'Listeyi yenile' : 'DNS listesini çıkar'; ?></button>
                </form>
            </div>
        <?php else: ?>
            <form method="post" action="<?php echo esc_url($post); ?>" style="margin-top:0.6rem">
                <?php wp_nonce_field('ghkale_cf_onboard_refresh'); ?>
                <input type="hidden" name="action" value="ghkale_cf_onboard_refresh">
                <button type="submit" class="button gh-b sm sec">Yeniden ölç</button>
            </form>
        <?php endif; ?>

        <?php if ($snap && $snap['records']): ?>
            <details class="gh-disc" style="border-top:1px solid #EFEDE8;margin-top:0.6rem">
                <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_cf_svg_allowed()); ?> DNS listesini göster (<?php echo count($snap['records']); ?> kayıt)</summary>
                <?php ghkale_cf_onboard_render_records($snap['records']); ?>
                <?php if (!empty($snap['failed'])): ?><p style="color:#8a5a00;font-size:0.82rem"><?php echo (int) $snap['failed']; ?> sorgu cevapsız kaldı; listeyi yenilemek iyi olur.</p><?php endif; ?>
            </details>
        <?php endif; ?>
        <form method="post" action="<?php echo esc_url($post); ?>" style="margin-top:0.6rem">
            <?php wp_nonce_field('ghkale_cf_onboard_stop'); ?>
            <input type="hidden" name="action" value="ghkale_cf_onboard_stop">
            <button type="submit" class="button gh-b sm ghost">Günlük ölçümü durdur</button>
        </form>
    </div>
    <?php
}

function ghkale_cf_onboard_render_records($records) {
    ?>
    <table class="widefat striped" style="margin-top:0.5rem;font-size:0.82rem">
        <thead><tr><th>Ad</th><th style="width:70px">Tür</th><th>Değer</th></tr></thead>
        <tbody>
        <?php foreach ($records as $r): ?>
            <tr><td><?php echo esc_html($r['name']); ?></td><td><?php echo esc_html($r['type']); ?></td><td style="word-break:break-all"><code style="font-size:0.78rem"><?php echo esc_html(mb_strimwidth($r['value'], 0, 140, '…')); ?></code></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php
}

/** Bağlıyken: taşıma kontrolü kartı (yalnız fotoğraf varsa). */
function ghkale_cf_onboard_render_compare_card() {
    $snap = ghkale_cf_onboard_snapshot_get();
    if (!$snap) {
        return;
    }
    $c = get_option('ghkale_cf_dns_compare');
    $post = esc_url(admin_url('admin-post.php'));
    $problems = is_array($c) && !empty($c['ok']) ? count($c['missing']) + count($c['bad_proxy']) : null;
    // Geçişten 30 gün sonra, sorun yoksa kart kalabalık etmesin.
    if ($problems === 0 && (int) get_option('ghkale_cf_connected_since') < time() - 30 * DAY_IN_SECONDS) {
        return;
    }
    ?>
    <div class="card" id="gh-cf-dns">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:0.6rem">
            <h2 style="margin:0">DNS Taşıma Kontrolü</h2>
            <?php if ($problems === 0): ?><span class="gh-pill ok">Sorun yok</span>
            <?php elseif ($problems): ?><span class="gh-pill low"><?php echo (int) $problems; ?> sorun</span><?php endif; ?>
        </div>
        <p style="font-size:0.9rem;line-height:1.6;color:#3D3C37;max-width:75ch">Cloudflare'e geçmeden önce (<?php echo esc_html(wp_date('d.m.Y H:i', (int) $snap['at'])); ?>) alınan <?php echo count($snap['records']); ?> DNS kaydı Cloudflare'dekilerle karşılaştırılır. Ad sunucularını değiştirmeden önce burada sorun kalmamalı.</p>

        <?php if (is_array($c) && empty($c['ok'])): ?>
            <p style="background:var(--gh-danger-bg);color:var(--gh-danger-ink);border-radius:10px;padding:0.75rem 1rem"><?php echo esc_html($c['error']); ?></p>
        <?php elseif (is_array($c)): ?>
            <?php if ($c['bad_proxy']): ?>
                <p style="background:var(--gh-danger-bg);color:var(--gh-danger-ink);border-radius:10px;padding:0.75rem 1rem"><strong>E-posta ya da FTP adresi turuncu bulutta:</strong> <?php echo esc_html(implode(', ', $c['bad_proxy'])); ?>. Cloudflare yalnız web trafiğini geçirir; bu adresler gri buluta (DNS only) alınmazsa e-posta gelip gitmez.</p>
            <?php endif; ?>
            <?php if ($c['missing']): ?>
                <p style="margin-bottom:0"><strong>Cloudflare'de olmayan kayıtlar (<?php echo count($c['missing']); ?>):</strong> Cloudflare → DNS → Records'tan aynen ekleyin.</p>
                <?php ghkale_cf_onboard_render_records($c['missing']); ?>
            <?php endif; ?>
            <?php if ($c['changed']): ?>
                <details class="gh-disc" style="margin-top:0.6rem">
                    <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_cf_svg_allowed()); ?> Değeri farklı olan adlar (<?php echo count($c['changed']); ?>) — bilerek değiştirildiyse sorun değil</summary>
                    <?php ghkale_cf_onboard_render_records($c['changed']); ?>
                </details>
            <?php endif; ?>
            <?php if (!$c['missing'] && !$c['bad_proxy']): ?>
                <p>Listedeki bütün kayıtlar Cloudflare'de var, e-posta adresleri gri bulutta. Ad sunucuları değiştirilebilir.</p>
            <?php endif; ?>
            <p style="font-size:0.82rem;color:#666">Son karşılaştırma: <?php echo esc_html(wp_date('d.m.Y H:i', (int) $c['at'])); ?></p>
        <?php endif; ?>

        <form method="post" action="<?php echo esc_url($post); ?>">
            <?php wp_nonce_field('ghkale_cf_onboard_compare'); ?>
            <input type="hidden" name="action" value="ghkale_cf_onboard_compare">
            <button type="submit" class="button gh-b sm sec">Şimdi karşılaştır</button>
        </form>
    </div>
    <?php
}
