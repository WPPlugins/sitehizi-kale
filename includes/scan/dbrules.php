<?php
/**
 * DB-specific rules, separate from rules.php's file-content rules. Two
 * different threat shapes live in the database and need different
 * detectors:
 *
 * - wp_options (esp. autoloaded) sometimes carries the SAME kind of raw
 *   PHP/obfuscation payload a file would — a compromised site occasionally
 *   stashes its backdoor in an option that a rogue mu-plugin/theme eval()s
 *   on load. ghkale_scan_default_rules()'s content rules are reused for this.
 * - wp_posts/postmeta carry a different, non-PHP threat: hidden SEO spam
 *   (invisible links/keywords injected into content) and injected script
 *   tags pointing at attacker infrastructure. Neither looks anything like a
 *   PHP webshell, so it needs its own rule set below.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_dbscan_content_rules() {
    return array(
        array(
            'id' => 'GH-DB-001',
            'severity' => 'high',
            'pattern' => '/display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|em)?|position\s*:\s*absolute;\s*left\s*:\s*-9999px/i',
            'label' => 'İçerikte CSS ile gizlenmiş bölüm var',
            // Tek başına zayıf (meşru accordion/tab UI'ları da bunu kullanır) —
            // bu yüzden aşağıdaki eşleştirici bunu SADECE spam anahtar
            // kelimeleriyle AYNI alanda bulunduğunda 'high' bulgu olarak
            // kaydeder (ghkale_dbscan_run() içindeki korelasyon mantığına bak).
            'requires_corroboration' => true,
        ),
        array(
            'id' => 'GH-DB-002',
            'severity' => 'high',
            'pattern' => '/\b(viagra|cialis|casino|poker|rolex replica|payday loan|bahis|deneme bonusu|порно|секс)\b/iu',
            'label' => 'İçerikte tipik SEO-spam anahtar kelimesi (ilaç/kumar/replika) var',
            'requires_corroboration' => true,
        ),
        array(
            'id' => 'GH-DB-003',
            'severity' => 'critical',
            'pattern' => '/<script[^>]+src=["\']https?:\/\/(?!(www\.)?(google|googletagmanager|googleapis|gstatic|facebook|cloudflare|jsdelivr|jquery|unpkg|wordpress|gravatar|youtube|vimeo|stripe|paypal)[a-z.]*\/)[^"\']+["\']/i',
            'label' => 'Bilinmeyen/güvenilmeyen bir dış domainden script yükleniyor',
            'requires_corroboration' => false,
        ),
        array(
            'id' => 'GH-DB-004',
            'severity' => 'high',
            'pattern' => '/<iframe[^>]+src=["\']https?:\/\/[^"\']+["\'][^>]*style=["\'][^"\']*(display\s*:\s*none|width\s*:\s*0|height\s*:\s*0)/i',
            'label' => 'Görünmez (0 boyutlu/gizli) iframe enjeksiyonu',
            'requires_corroboration' => false,
        ),
        // Türkiye'deki enjeksiyonların metni İngilizce listeye hiç uymuyordu.
        // Tek ifade (ör. spor haberinde "canlı bahis") yetmez: en az 2 FARKLI
        // ifade aynı alanda geçmeli (min_distinct).
        array(
            'id' => 'GH-DB-005',
            'severity' => 'high',
            'pattern' => '/(deneme bonusu|bonus veren|yatırım bonusu|çevrimsiz bonus|bahis siteleri?|casino siteleri?|slot siteleri?|kaçak bahis|canlı bahis|canlı casino|güncel giriş|giriş adresi|yeni giriş adresi|free ?spin)/iu',
            'min_distinct' => 2,
            'label' => 'İçerikte Türkçe kumar/bahis spam ifadeleri (enjekte edilmiş SEO-spam deseni)',
            'requires_corroboration' => false,
        ),
        // Bahis yönlendirmesinin en yaygın veritabanı biçimi: dış script
        // yüklemeden, sayfaya gömülü kısa bir script ile ziyaretçiyi başka
        // siteye göndermek. GH-DB-003 yalnız src="..." olanı yakalıyordu.
        array(
            'id' => 'GH-DB-006',
            'severity' => 'critical',
            'pattern' => '/<script\b[^>]*>[^<]{0,2000}?\b(window|document|top|self)\.location(\.href)?\s*=\s*["\']https?:\/\//i',
            'label' => 'Sayfaya gömülü script ziyaretçiyi başka bir siteye yönlendiriyor',
            'requires_corroboration' => false,
        ),
        array(
            'id' => 'GH-DB-007',
            'severity' => 'critical',
            'pattern' => '/<script\b[^>]*>[^<]{0,2000}?(eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(|String\.fromCharCode\s*\((\s*\d+\s*,){15,})/i',
            'label' => 'Sayfaya gömülü script gizlenmiş (kodlanmış) kod çalıştırıyor',
            'requires_corroboration' => false,
        ),
    );
}

/** Kural eşleşirse kısa örnek döner, yoksa null. min_distinct: o kadar FARKLI ifade gerekir. */
function ghkale_dbscan_rule_match($rule, $content) {
    if (!empty($rule['min_distinct'])) {
        if (!preg_match_all($rule['pattern'], $content, $all)) {
            return null;
        }
        $distinct = array_values(array_unique(array_map(function ($x) { return mb_strtolower($x); }, $all[0])));
        return count($distinct) >= $rule['min_distinct'] ? implode(', ', array_slice($distinct, 0, 5)) : null;
    }
    if (!preg_match($rule['pattern'], $content, $m)) {
        return null;
    }
    return mb_substr(trim($m[0]), 0, 200);
}

/** wp_options'ta da aranan DB kuralları (dış script GH-DB-003 hariç: eklenti ayarlarında meşru analitik kodu çok). */
function ghkale_dbscan_option_rule_ids() {
    return array('GH-DB-005', 'GH-DB-006', 'GH-DB-007');
}
