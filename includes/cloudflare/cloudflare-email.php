<?php
/**
 * Cloudflare Guard — E-posta Güvenliği denetimi (SPF/DKIM/DMARC).
 * origin_ip ile aynı desen: ayrı bir günlük WP-Cron işi (DoH sorguları,
 * özellikle DKIM'in birkaç seçici adayı denemesi, yavaş olabilir — ana
 * "Şimdi Kontrol Et" butonunu [ghkale_cf_run_audit, sadece Cloudflare API]
 * yavaşlatmamalı). Sonuç ghkale_cf_email_security_result option'ına
 * önbelleklenir, ghkale_cf_run_audit() sadece bu önbelleği okur.
 *
 * BİLEREK hiçbir otomatik DÜZELTME yolu yok — DNS proxy/origin IP/önbellek
 * senkronizasyonu gibi burada da brief'in kendi kuralı geçerli: DNS TXT
 * kaydı eklemek/değiştirmek riskli, otomatik yapılmaz. Sadece bilgi +
 * ne eklenmesi gerektiğine dair açıklama metni.
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Cloudflare'in kendi DoH çözücüsü — ghkale_cf_doh_resolve_a (cloudflare-origin.php)
 * ile aynı desen, TXT kaydı için. null = sorgu başarısız (bilinmiyor),
 * boş dizi = sorgu başarılı ama hiç TXT kaydı yok (bunlar KARIŞTIRILMAMALI).
 */
function ghkale_cf_doh_resolve_txt($hostname) {
    $r = wp_remote_get('https://cloudflare-dns.com/dns-query?name=' . rawurlencode($hostname) . '&type=TXT', array(
        'timeout' => 8,
        'headers' => array('Accept' => 'application/dns-json'),
    ));
    if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
        return null;
    }
    $data = json_decode(wp_remote_retrieve_body($r), true);
    if (!is_array($data)) {
        return null;
    }
    $out = array();
    foreach ((array) ($data['Answer'] ?? array()) as $a) {
        // TXT kaydı tipi = 16. DoH JSON çıktısı değeri tırnaklanmış verebilir ("\"v=spf1...\"").
        if ((int) ($a['type'] ?? 0) === 16 && isset($a['data'])) {
            $out[] = trim((string) $a['data'], '"');
        }
    }
    return $out;
}

function ghkale_cf_check_spf($domain) {
    $records = ghkale_cf_doh_resolve_txt($domain);
    if ($records === null) {
        return array('good' => null, 'status_label' => 'bilinmiyor', 'note' => 'DNS sorgusu başarısız oldu, yarın tekrar denenecek.');
    }
    foreach ($records as $r) {
        if (stripos($r, 'v=spf1') === 0) {
            $strength = '';
            if (stripos($r, '-all') !== false) {
                $strength = ' (sıkı: -all)';
            } elseif (stripos($r, '~all') !== false) {
                $strength = ' (yumuşak: ~all)';
            }
            return array('good' => true, 'status_label' => 'Var' . $strength, 'note' => '');
        }
    }
    return array(
        'good' => false,
        'status_label' => 'Yok',
        'note' => 'SPF kaydı bulunamadı — domain adına sahte mail gönderimini (spoofing) zorlaştıran bir mekanizma yok. Domain\'in gerçek mail sağlayıcısına göre bir "v=spf1 ..." TXT kaydı eklenmeli.',
    );
}

function ghkale_cf_check_dmarc($domain) {
    $records = ghkale_cf_doh_resolve_txt('_dmarc.' . $domain);
    if ($records === null) {
        return array('good' => null, 'status_label' => 'bilinmiyor', 'note' => 'DNS sorgusu başarısız oldu, yarın tekrar denenecek.');
    }
    foreach ($records as $r) {
        if (stripos($r, 'v=dmarc1') === 0) {
            $policy = 'yok';
            if (preg_match('/p=(\w+)/i', $r, $m)) {
                $policy = strtolower($m[1]);
            }
            $note = ($policy === 'none')
                ? 'Politika "none" — sahte mailler sadece raporlanıyor, engellenmiyor. "quarantine" veya "reject" daha güçlü bir korumadır.'
                : '';
            return array('good' => true, 'status_label' => 'Var (p=' . $policy . ')', 'note' => $note);
        }
    }
    return array(
        'good' => false,
        'status_label' => 'Yok',
        'note' => 'DMARC kaydı yok — domain adına gönderilen sahte/phishing maillerin alıcı sunuculara nasıl davranılacağını (raporla/karantina/reddet) belirten bir mekanizma bulunmuyor.',
    );
}

/**
 * Bilinen yaygın DKIM seçici (selector) adları — DKIM'in sabit bir konumu
 * yok, seçici mail sağlayıcısına göre değişir. Bu yüzden bu kontrol KESİN
 * değildir: listede olmayan bir seçici kullanılıyorsa "bulunamadı" değil
 * "bilinmiyor" döner (brief'in genel ilkesi: yanlış-pozitif kritik
 * göstermek, bilinmiyor göstermekten daha kötü).
 */
function ghkale_cf_common_dkim_selectors() {
    return array('google', 'selector1', 'selector2', 'k1', 'k2', 'zoho', 'default', 'dkim', 'mandrill', 's1', 's2', 'fm1', 'mail', 'smtp', 'mxvault', 'protonmail', 'resend', 'mailjet', 'hs1');
}

/**
 * Cloudflare bağlıysa (DNS: Read) DKIM seçicisini tahmin etmeye gerek yok:
 * zone'daki "*._domainkey.*" TXT/CNAME kayıtları doğrudan okunur. Forward
 * Email (fe-xxxxxxxx), Amazon SES ve benzerleri rastgele seçici adı verdiği
 * için yaygın ad listesi bunları hiç bulamıyordu. null = okunamadı.
 */
function ghkale_cf_dkim_selectors_from_zone() {
    if (!function_exists('ghkale_cf_connected') || !ghkale_cf_connected() || ghkale_cf_token_broken()) {
        return null;
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    $found = array();
    foreach (array('TXT', 'CNAME') as $type) {
        for ($page = 1; $page <= 5; $page++) {
            $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/dns_records?type={$type}&per_page=100&page={$page}", $token);
            if (!$r['ok']) {
                return null;
            }
            foreach ((array) $r['result'] as $rec) {
                if (preg_match('~^([^.]+)\._domainkey\.~i', (string) ($rec['name'] ?? ''), $m)
                    && ($type === 'CNAME' || stripos((string) $rec['content'], 'p=') !== false)) {
                    $found[] = $m[1];
                }
            }
            if (count((array) $r['result']) < 100) {
                break;
            }
        }
    }
    return array_values(array_unique($found));
}

function ghkale_cf_check_dkim($domain) {
    $zone_selectors = ghkale_cf_dkim_selectors_from_zone();
    if ($zone_selectors) {
        return array('good' => true, 'status_label' => 'Var (' . implode(', ', array_slice($zone_selectors, 0, 3)) . ')', 'note' => '');
    }
    $any_dns_error = false;
    foreach (ghkale_cf_common_dkim_selectors() as $selector) {
        $records = ghkale_cf_doh_resolve_txt($selector . '._domainkey.' . $domain);
        if ($records === null) {
            $any_dns_error = true;
            continue;
        }
        foreach ($records as $r) {
            if (stripos($r, 'v=dkim1') !== false || stripos($r, 'p=') !== false) {
                return array('good' => true, 'status_label' => 'Bulundu (' . $selector . ')', 'note' => '');
            }
        }
    }
    return array(
        'good' => null,
        'status_label' => 'bilinmiyor',
        'note' => $any_dns_error
            ? 'DNS sorgularının bir kısmı başarısız oldu, yarın tekrar denenecek.'
            : ($zone_selectors === array()
                ? 'Cloudflare DNS kayıtlarında DKIM kaydı (…._domainkey) yok. E-posta gönderdiğiniz servisin (Google Workspace, Forward Email, SMTP sağlayıcınız…) DKIM kurulum sayfasındaki kaydı Cloudflare DNS\'e ekleyin.'
                : 'Yaygın seçici adlarında DKIM bulunamadı; farklı bir adla kurulu olabilir. Cloudflare bağlarsanız (DNS: Read izniyle) Kale kaydı doğrudan okur.'),
    );
}

function ghkale_cf_run_email_security_check() {
    if (!ghkale_cf_connected()) {
        return new WP_Error('ghkale_cf_not_connected', 'Cloudflare bağlı değil.');
    }
    $domain = preg_replace('~^www\.~i', '', wp_parse_url(home_url(), PHP_URL_HOST));

    $result = array(
        'spf' => ghkale_cf_check_spf($domain),
        'dmarc' => ghkale_cf_check_dmarc($domain),
        'dkim' => ghkale_cf_check_dkim($domain),
        'checked_at' => time(),
    );
    update_option('ghkale_cf_email_security_result', $result, false);
    return $result;
}

function ghkale_cf_last_email_security_check() {
    return get_option('ghkale_cf_email_security_result', null);
}

add_action('ghkale_cf_daily_email_security_cron', function () {
    if (ghkale_cf_connected() && !ghkale_cf_token_broken()) {
        ghkale_cf_run_email_security_check();
    }
});
