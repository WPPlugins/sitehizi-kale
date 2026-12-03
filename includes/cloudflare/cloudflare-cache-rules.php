<?php
/**
 * Cloudflare Guard beyin fırtınasının 3. maddesi: "Cache Rules denetimi
 * (hız + güvenlik kesişimi)". Cloudflare'in VARSAYILAN davranışı zaten
 * güvenlidir -- çerezli/dinamik HTML istekleri (wp-admin, wp-login.php)
 * kendiliğinden önbelleğe alınmaz. Risk sadece site sahibinin (veya bir
 * "hız" eklentisinin/rehberinin önerisiyle) kurduğu bir "Cache Everything"
 * Page Rule'u ya da yeni nesil bir Cache Rule'un, kapsamı fark ettirmeden
 * kimlik-doğrulamalı sayfaları da içine almasıdır -- bu durumda bir
 * kullanıcının önbelleğe düşen sayfası (oturum/nonce içeren HTML) BAŞKA
 * bir ziyaretçiye servis edilebilir (cache poisoning / oturum sızıntısı).
 *
 * Hem eski (Page Rules) hem yeni (Rulesets tabanlı Cache Rules) API'yi
 * kontrol eder -- müşteri hangisini kullanıyor olursa olsun yakalansın diye.
 * BİLEREK sadece wp-admin/wp-login.php'ye bakar (WooCommerce sepet/checkout
 * slug'ları dile göre değişir -- "sepet"/"cart" gibi metin eşleştirmesi
 * güvenilmez olurdu, yanlış-pozitif riskini artırırdı).
 *
 * BİLEREK otomatik düzeltme YOK: müşterinin var olan bir Page Rule/Cache
 * Rule'unu otomatik değiştirmek/silmek, DNS ayarı değiştirmekten daha az
 * riskli değil -- kural sırası/öncelik etkileşimleri öngörülemez olabilir.
 * Sadece tespit+öneri (info_only), brief'in DNS-riski ilkesiyle aynı mantık.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_cf_get_page_rules($token, $zone_id) {
    return ghkale_cf_api_request('GET', "/zones/{$zone_id}/pagerules?status=active", $token);
}

/** Zone'da hiç Cache Rule yoksa Cloudflare 404 "could not find entrypoint" döner -- bu okuma hatası değil, boş kural listesi. */
function ghkale_cf_get_cache_ruleset($token, $zone_id) {
    $r = ghkale_cf_api_request('GET', "/zones/{$zone_id}/rulesets/phases/http_request_cache_settings/entrypoint", $token);
    if (!$r['ok'] && stripos($r['error'] ?? '', 'could not find entrypoint') !== false) {
        return array('ok' => true, 'result' => array('rules' => array()));
    }
    return $r;
}

/** Page Rule hedefinin ("example.com/*" gibi) domain kısmını atıp geriye kalan path kalıbını döner. */
function ghkale_cf_page_rule_path_pattern($target_value) {
    $path = preg_replace('~^[a-z0-9.*-]+~i', '', (string) $target_value);
    return $path === '' ? '/*' : $path;
}

/** Aktif bir Page Rule "cache everything" yapıyor VE kapsamı wp-admin/wp-login'i de tutabilecek kadar geniş mi. */
function ghkale_cf_page_rule_is_blanket_cache($rule) {
    if (($rule['status'] ?? '') !== 'active') {
        return false;
    }
    $caches_everything = false;
    foreach ((array) ($rule['actions'] ?? array()) as $action) {
        if (($action['id'] ?? '') === 'cache_level' && ($action['value'] ?? '') === 'cache_everything') {
            $caches_everything = true;
        }
    }
    if (!$caches_everything) {
        return false;
    }
    foreach ((array) ($rule['targets'] ?? array()) as $target) {
        $value = $target['constraint']['value'] ?? '';
        $path = ghkale_cf_page_rule_path_pattern($value);
        if ($path === '/*' || $path === '*' || $path === '' || $path === '/'
            || stripos($path, 'wp-admin') !== false || stripos($path, 'wp-login') !== false) {
            return true;
        }
    }
    return false;
}

/** Yeni nesil Cache Rule (rulesets) önbellek AÇAN bir kural mı VE ifadesi kapsamlı/wp-admin-wp-login'i mi hedefliyor. */
function ghkale_cf_cache_rule_is_risky($rule) {
    if (($rule['action'] ?? '') !== 'set_cache_settings') {
        return false;
    }
    $cache = $rule['action_parameters']['cache'] ?? null;
    if ($cache === false) {
        return false; // bu bir bypass kuralı, tehlikeli değil
    }
    if (ghkale_cf_desc_is($rule['description'] ?? '', GHKALE_CF_ATTACK_CACHE_DESC)) {
        return false; // Saldırı Modu'nun kendi kuralı — wp-admin/wp-login'i HARİÇ tutar, ifadede geçmesi o yüzden
    }
    $expr = (string) ($rule['expression'] ?? '');
    if (trim($expr) === 'true') {
        return true;
    }
    return stripos($expr, 'wp-admin') !== false || stripos($expr, 'wp-login') !== false;
}

function ghkale_cf_check_cache_rules($token, $zone_id) {
    $pr = ghkale_cf_get_page_rules($token, $zone_id);
    $cr = ghkale_cf_get_cache_ruleset($token, $zone_id);
    $pr_ok = !empty($pr['ok']);
    $cr_ok = !empty($cr['ok']);

    if (!$pr_ok && !$cr_ok) {
        return array(
            'good' => null,
            'status_label' => 'bilinmiyor',
            'note' => 'Cloudflare API bu token izniyle Page Rules/Cache Rules okuyamadı — token izinlerine "Page Rules: Read" ve "Cache Rules: Read" ekleyin.',
        );
    }

    $risky = array();
    if ($pr_ok) {
        foreach ((array) $pr['result'] as $rule) {
            if (ghkale_cf_page_rule_is_blanket_cache($rule)) {
                $target = $rule['targets'][0]['constraint']['value'] ?? '?';
                $risky[] = "Page Rule ({$target})";
            }
        }
    }
    if ($cr_ok) {
        foreach ((array) ($cr['result']['rules'] ?? array()) as $rule) {
            if (ghkale_cf_cache_rule_is_risky($rule)) {
                $desc = !empty($rule['description']) ? $rule['description'] : substr((string) ($rule['expression'] ?? ''), 0, 40);
                $risky[] = "Cache Rule ({$desc})";
            }
        }
    }

    if ($risky) {
        return array(
            'good' => false,
            'status_label' => 'Riskli kural bulundu',
            'note' => 'wp-admin/wp-login.php gibi oturum/nonce içeren sayfaları da kapsayabilecek bir önbellekleme kuralı var: ' . implode(', ', $risky) . ' — bu bir ziyaretçinin oturumlu sayfasının başkasına servis edilmesine (cache poisoning) yol açabilir. Kuralın kapsamını /wp-admin/ ve /wp-login.php\'yi hariç tutacak şekilde daraltın.',
        );
    }

    $checked_both = $pr_ok && $cr_ok;
    return array(
        'good' => true,
        'status_label' => 'Temiz',
        'note' => $checked_both ? '' : 'Not: yalnızca ' . ($pr_ok ? 'Page Rules' : 'Cache Rules') . ' kontrol edilebildi — diğeri için token izni eksik olabilir.',
    );
}
