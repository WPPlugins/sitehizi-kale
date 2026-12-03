<?php
/**
 * Faz 1 rule set (as of 2026-08-18: hand-written + adapted from
 * php-malware-finder [nbs-system, LGPL v3] + signature-base [Neo23x0/Florian
 * Roth, Nextron Systems, Detection Rule License 1.1] — both credited here
 * per license — including two N-of-M "composite" rules, GH-040/GH-041,
 * which needed the scanner's composite-scoring support added specifically
 * to carry them safely). Deliberately narrow and high-precision
 * over broad-and-noisy: the quality gate is 0 false positives on 5+ clean
 * installs (WooCommerce/Elementor/Yoast/CF7/UpdraftPlus), and a scanner that
 * cries wolf gets disabled by the user on day one. Every rule here targets a
 * pattern that has no ordinary reason to exist in legitimate plugin/theme
 * code — a single superglobal routed straight into eval/exec, or a literal
 * known-shell marker string.
 *
 * type "content": regex run against file contents (PCRE, case-insensitive).
 * type "path": regex run against the path relative to the WordPress root.
 *
 * This set grows from two places going forward (see project memory): public
 * signature databases (UnProtect Project, GOTMLS, Wordfence disclosures),
 * and — once the bridge is feeding real anonymized findings back — actual
 * infections seen in the field. Ship v1 small; grow it deliberately.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_scan_default_rules() {
    return array(
        array(
            'id' => 'GH-001',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*(\$_POST|\$_GET|\$_REQUEST|\$_COOKIE)\s*\[/i',
            'label' => 'Superglobal doğrudan eval() içine veriliyor (klasik backdoor)',
        ),
        array(
            'id' => 'GH-002',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
            'label' => 'eval() ile kodlanmış/gizlenmiş payload çalıştırılıyor',
        ),
        array(
            'id' => 'GH-003',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/assert\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'assert() eval yerine kullanılan bir backdoor deseni',
        ),
        array(
            'id' => 'GH-004',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Kullanıcı girdisi doğrudan sistem komutuna veriliyor',
        ),
        array(
            'id' => 'GH-005',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/create_function\s*\([^)]*(\$_POST|\$_GET|\$_REQUEST)/i',
            'label' => 'create_function() ile dinamik kod üretimi (kullanımdan kaldırılmış, yaygın backdoor deseni)',
        ),
        array(
            'id' => 'GH-006',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/preg_replace\s*\([^)]*[\'"]\/[^\'"]*e[\'"]/i',
            'label' => 'preg_replace() /e değiştiricisi ile kod çalıştırma (eski RCE deseni)',
        ),
        array(
            'id' => 'GH-007',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(\$_REQUEST|\$_POST|\$_GET|\$GLOBALS)\s*\[[^\]]+\]\s*\(\s*(\$_REQUEST|\$_POST|\$_GET)\s*\[/i',
            'label' => 'Superglobal, fonksiyon adı olarak dinamik çağrılıyor',
        ),
        array(
            'id' => 'GH-008',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/base64_decode\s*\(\s*str_rot13\s*\(|str_rot13\s*\(\s*base64_decode\s*\(/i',
            'label' => 'Çok katmanlı string obfuscation zinciri',
        ),
        array(
            'id' => 'GH-009',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/file_put_contents\s*\([^)]*\.php[\'"][^)]*(\$_POST|\$_GET|\$_FILES|\$_REQUEST)/i',
            'label' => 'Kullanıcı girdisiyle diske .php dosyası yazılıyor (dropper deseni)',
        ),
        array(
            'id' => 'GH-010',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\b(c99shell|r57shell|b374k|WSO_VERSION|Alfa\s*Shell|IndoXploit|FilesMan\b.{0,40}Shell)\b/i',
            'label' => 'Bilinen web-shell imza dizesi',
        ),
        array(
            'id' => 'GH-011',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\$\w{1,3}\s*=\s*[\'"][^\'\"]{0,3}[\'"]\s*;\s*\$\w{1,3}\s*\.=.{0,200}(base64_decode|eval)\s*\(\s*\$\w{1,3}\s*\)/is',
            'label' => 'Karakter-karakter birleştirilerek gizlenmiş eval/decode çağrısı',
        ),
        array(
            'id' => 'GH-012',
            // 'high' değil 'medium': gerçek testte Perfmatters gibi popüler
            // "code snippets" eklentilerinin uploads/ altında meşru PHP
            // dosyaları sakladığı görüldü (yanlış pozitif). uploads/ altında
            // PHP varlığı yine de göz atmaya değer ama tek başına "kritik"
            // değil — asıl kanıt aynı dosyanın içerik kurallarını (GH-001..
            // GH-011) da tetiklemesi, ki bu durumda ayrı bir 'critical' bulgu
            // zaten kendiliğinden oluşur.
            'severity' => 'medium',
            'type' => 'path',
            'pattern' => '#^wp-content/uploads/.*\.(php|php[0-9]|phtml|phar)$#i',
            'label' => 'uploads/ dizininde çalıştırılabilir PHP dosyası — bu dizin normalde asla PHP barındırmaz',
        ),
        array(
            'id' => 'GH-013',
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/(fwrite|fputs)\s*\([^)]*,\s*base64_decode\s*\(/i',
            'label' => 'Kodlanmış içerik doğrudan bir dosyaya yazılıyor',
        ),

        // --- İkinci parti (2026-08-18) — dinamik çağrı / callback istismarı ---
        array(
            'id' => 'GH-014',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/call_user_func(_array)?\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Superglobal, call_user_func() callback\'i olarak kullanılıyor',
        ),
        array(
            'id' => 'GH-015',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/u(a|k)?sort\s*\([^,]+,\s*[\'"](assert|create_function|eval)[\'"]/i',
            'label' => 'usort/uasort ile assert callback istismarı (bilinen WAF-atlatma deseni)',
        ),
        array(
            'id' => 'GH-016',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(include|include_once|require|require_once)\s*(_once)?\s*\(\s*(@\s*)?(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Kullanıcı girdisiyle dosya dahil ediliyor (LFI → RCE deseni)',
        ),
        array(
            'id' => 'GH-017',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*(curl_exec|file_get_contents)\s*\(\s*[\'"]https?:/i',
            'label' => 'Uzaktan çekilen kod doğrudan çalıştırılıyor (remote-fetch-and-eval)',
        ),
        array(
            'id' => 'GH-018',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(copy|move_uploaded_file)\s*\([^)]*,\s*[^)]*\.php[\'"][^)]*\)/i',
            'label' => 'Bir dosya .php uzantılı hedefe kopyalanıyor/taşınıyor (dropper varyantı)',
        ),
        array(
            'id' => 'GH-019',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/HTTP_USER_AGENT.{0,80}(googlebot|bingbot).{0,200}header\s*\(\s*[\'"]Location:/is',
            'label' => 'Arama motoru botuna göre farklı yönlendirme (cloaking/SEO-spam deseni)',
        ),

        // --- Bilinen web-shell/backdoor imza dizeleri (marka adları, gruplandırılmış) ---
        array(
            'id' => 'GH-020',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\b(c99\s*shell|r57\s*shell|b374k|wso\s*shell|wso_version)\b/i',
            'label' => 'Bilinen web-shell imza dizesi (c99/r57/b374k/WSO ailesi)',
        ),
        array(
            'id' => 'GH-021',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\b(indoxploit|alfa\s*(team\s*)?shell|bypass\s*shell|mini\s*shell|ninja\s*shell|ani-?shell)\b/i',
            'label' => 'Bilinen web-shell imza dizesi (IndoXploit/Alfa/Mini/Ninja ailesi)',
        ),
        array(
            'id' => 'GH-022',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\b(cyber\s*shell|damn\s*shell|kacak\s*shell|zeroday\s*shell|configured\s*by\s*zeu[sx])\b/i',
            'label' => 'Bilinen web-shell imza dizesi (Cyber/Damn/Kacak/ZeroDay ailesi)',
        ),
        array(
            'id' => 'GH-023',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\bwp[_-]vcd\b|\bwp[_-]tmp\.php\b|\$div_code_name\b|class\.theme-modules\.php|\btmp_lkojfghx\b/i',
            'label' => 'Bilinen WordPress-hedefli malware kampanyası imzası (wp-vcd ailesi; kaynağı doğrulanamayan tema/eklenti kopyalarıyla yayılır, uzaktan kod indirip çalıştırır)',
        ),

        // --- Kök dizinde WP çekirdeğini taklit eden şüpheli dosya adları ---
        array(
            'id' => 'GH-024',
            'severity' => 'high',
            'type' => 'path',
            'pattern' => '#^(class\.wp\.php|wp-tmp\.php|wp-feed\.php|wp-vcd\.php|xmlrpc_\.php|wp-blog-header-backup\.php)$#i',
            'label' => 'Kök dizinde, WordPress çekirdek dosya adını taklit eden bilinen dropper adı',
        ),

        // --- Üçüncü parti (2026-08-18) — php-malware-finder'dan (nbs-system,
        // GitHub, LGPL v3, 342★, aktif topluluk projesi) elenerek uyarlandı.
        // Kaynak: github.com/nbs-system/php-malware-finder — sadece kendi
        // basit tek-regex kural motoruma güvenle taşınabilen, YARA'nın
        // "N of M" ağırlıklı puanlama gerektirmeyen, tek başına yeterince
        // yüksek-hassasiyetli desenler seçildi. Aşırı geniş olanlar (örn.
        // "5+ string birleştirme") bilerek atlandı.
        array(
            'id' => 'GH-025',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(chr\(\s*\d+\s*\)\s*\.\s*){8,}/i',
            'label' => 'Karakter karakter chr() birleştirmesiyle string gizleme (8+ zincir)',
        ),
        // GH-026 (${$x} değişken-değişken sözdizimi) BİLEREK ÇIKARILDI: gerçek
        // testte, bu tamamen kurulu (webonyx/graphql-php, phpseclib,
        // Sabberworm CSS parser — üçü de tanınmış açık kaynak kütüphaneler,
        // WooCommerce'e paket olarak gömülü) 8 kez tetiklendi. Bu sözdizimi
        // gerçek/yaygın bir PHP idiomu — php-malware-finder'ın kendisi de
        // bunu ancak devasa bir framework-whitelist'i arkasında kullanabiliyor,
        // burada o güvenlik ağı yok; tek başına gürültü/sinyal oranı çok kötü.
        array(
            'id' => 'GH-027',
            // 2026-08-18: signature-base'in gen_webshells_ext_vars.yar'ından
            // (Neo23x0, Detection Rule License 1.1) daha fazla gerçek
            // varyant görülüp eklendi — sadece 'ev'.'al' değil, 'e'.'val',
            // 'ass'.'ert', 'P'.'O'.'S'.'T'/'G'.'E'.'T'/'R'.'E'.'Q'.'U' gibi
            // superglobal adı parçalama da aynı ailenin bir parçası.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/([\'"]ev[\'"]\s*\.\s*[\'"]al[\'"]|[\'"]e[\'"]\s*\.\s*[\'"]val[\'"]|[\'"]ass[\'"]\s*\.\s*[\'"]ert[\'"]|[\'"]P[\'"]\s*\.\s*[\'"]O[\'"]\s*\.\s*[\'"]S[\'"]\s*\.\s*[\'"]T[\'"]|[\'"]G[\'"]\s*\.\s*[\'"]E[\'"]\s*\.\s*[\'"]T[\'"]|[\'"]R[\'"]\s*\.\s*[\'"]E[\'"]\s*\.\s*[\'"]Q[\'"]\s*\.\s*[\'"]U)/i',
            'label' => '"eval"/"assert" veya superglobal adı parçalanıp birleştirilerek gizleniyor',
        ),
        array(
            'id' => 'GH-028',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/extract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\)/i',
            'label' => 'extract() superglobal üzerinde doğrudan çalıştırılıyor (değişken enjeksiyonu)',
        ),
        array(
            'id' => 'GH-029',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/register_(shutdown|tick)_function\s*\(\s*[\'"](eval|assert|passthru|exec|system|shell_exec)[\'"]/i',
            'label' => 'Tehlikeli fonksiyon string callback olarak register_*_function\'a veriliyor',
        ),
        array(
            'id' => 'GH-030',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(include|require)(_once)?\s*\([^)]*\.(png|jpe?g|gif|bmp)[\'"]\s*\)/i',
            'label' => 'Görsel dosya PHP olarak dahil ediliyor (image-polyglot webshell tekniği)',
        ),
        array(
            'id' => 'GH-126',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/@?\\b(?:include|require)(?:_once)?\\s*\\(?\\s*[\'"][^\'"\\n]{1,300}\\.(?:ico|png|jpe?g|gif|bmp|webp|svg|txt|log|dat|tmp)[\'"]/i',
            'label' => 'PHP dosyası resim/metin uzantılı bir dosyayı kod olarak çalıştırıyor (ör. @include "favicon_x.ico") — gizlenmiş zararlıyı yükleyen satırın tipik biçimi',
        ),
        array(
            'id' => 'GH-127',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\\b(?:include|require)(?:_once)?\\s*\\(?\\s*[\'"](?:\\\\x[0-9a-f]{2}){4,}/i',
            'label' => 'include/require yolu hex kodlarıyla gizlenmiş ("\\x2f...") — dahil edilen dosyanın adını taramadan saklama',
        ),
        // --- Hacklink: dış adresten link çekip sayfaya basan kod (06.11.2026) ---
        // Linkler çoğu zaman dosyada ya da veritabanında durmaz; her istekte bir
        // "link panelinden" çekilir, sıklıkla yalnız arama motoru botuna basılır.
        // Dar tutuldu: adres koda açıkça yazılmış ya da kodlanmış olmalı (değişkenle
        // uzak istek atan meşru eklentiler eşleşmesin). Test sitesindeki 11.230 PHP
        // dosyasında (Woo, Elementor, Rank Math…) eşleşme yok.
        array(
            'id' => 'GH-128',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(?:HTTP_USER_AGENT.{0,200}(?:googlebot|google|bingbot|yandex|crawler|spider|\bbot\b)|(?:googlebot|google|bingbot|yandex|crawler|spider|\bbot\b).{0,200}HTTP_USER_AGENT).{0,400}(?:file_get_contents|curl_init|wp_remote_get|fopen)\s*\(\s*@?(?:[\'"]https?:\/\/|base64_decode|str_rot13|strrev|gzinflate|hex2bin)/is',
            'label' => 'Ziyaretçinin arama motoru botu olup olmadığına bakılıp dış adresten içerik çekiliyor (bota özel hacklink deseni: linkler yalnız Google\'a basılır)',
        ),
        array(
            'id' => 'GH-129',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\b(?:echo|print)\s*\(?\s*@?(?:file_get_contents|wp_remote_retrieve_body\s*\(\s*@?wp_remote_get)\s*\(\s*@?(?:[\'"]https?:\/\/|base64_decode|str_rot13|strrev|gzinflate|hex2bin)/i',
            'label' => 'Dış bir adresten çekilen içerik doğrudan sayfaya basılıyor (link panelinden hacklink çeken kodun tipik biçimi)',
        ),
        // --- Lisans doğrulaması değiştirilmiş eklenti/tema kopyaları (06.11.2026) ---
        // Ücretli eklentilerin resmi sağlama toplamı yok; bu yüzden kopyanın
        // kendine özgü izlerine bakılır. Müşteriye dönük metinde suçlayıcı
        // kelime yok ("kaynağı doğrulanamayan kopya"). 159'daki 6 sitenin
        // ~43.000 PHP dosyasında (GP Premium, GB Pro, Astra Pro, Spectra Pro,
        // Perfmatters, Woo, Elementor, Rank Math…) eşleşme yok. wp_vcd arka kapısı
        // GH-023'te (ek izler oraya eklendi).
        array(
            'id' => 'GH-130',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/[\'"]pre_http_request[\'"].{0,1200}(?:my\.elementor\.com|wpml\.org|wp-rocket\.me|api\.envato\.com|yithemes\.com|woocommerce\.com\/wp-json\/helper|gravityapi\.com|my\.yoast\.com|licensing\.|edd_action|activate_license|check_license|license_key|\/licen[cs]e)/is',
            'label' => 'Eklentinin lisans sunucusuyla bağlantısı kod içinde taklit ediliyor: lisans kontrolü değiştirilmiş kopya. Bu kopyalar resmi güvenlik güncellemesi almaz ve sık sık arka kapıyla birlikte dağıtılır',
        ),
        array(
            'id' => 'GH-131',
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/(?:nulled\s+by|\bbabiato\b|\bnull24\b|\bnulljungle\b|\bwpnull\b|\bweadown\b|\bgpldl\b|\bfreenulled\b|\bnulledfire\b|\bwplocker\b|\bjojothemes\b|\bthemelock\b|\bvestathemes\b|\bgplvault\b|\bfestingervault\b|\bgplpl\b|\bwpnulled\b)/i',
            'label' => 'Dosyada resmi geliştirici dışındaki bir dağıtım sitesinin izi var: eklenti/tema kaynağı doğrulanamayan bir kopya olabilir; güncellemeler geliştiriciden gelmez',
        ),
        array(
            'id' => 'GH-132',
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/update_(?:site_)?option\s*\(\s*[\'"][a-z0-9_\-]*licen[cs]e[a-z0-9_\-]*[\'"]\s*,\s*[\'"](?:valid|activated|active)[\'"]/i',
            'label' => 'Lisans durumu kodda sabit olarak "geçerli" yazılıyor (lisans kontrolü atlatılmış kopya belirtisi); resmi güncelleme ve destek alınamaz',
        ),
        array(
            'id' => 'GH-031',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\bLD_PRELOAD\b/',
            'label' => 'LD_PRELOAD ile güvenlik kısıtlaması atlatma girişimi',
        ),
        array(
            'id' => 'GH-032',
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/\(\)\s*\{\s*[a-z:]\s*;\s*\}\s*;/i',
            'label' => 'Shellshock (CVE-2014-6271) Bash fonksiyon imzası dosya içinde gömülü',
        ),
        array(
            'id' => 'GH-033',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/<!--#exec\s+cmd=/i',
            'label' => 'SSI exec direktifi (komut çalıştırma amaçlı sunucu-taraflı include)',
        ),
        array(
            'id' => 'GH-034',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/AddType\s+application\/x-httpd-(php|cgi)|php_value\s+auto_prepend_file|SecFilterEngine\s+Off/i',
            'label' => '.htaccess üzerinden PHP çalıştırma/WAF atlatma yapılandırması',
        ),
        array(
            'id' => 'GH-035',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(\/etc\/(passwd|shadow)\b|WScript\.Shell|meterpreter|xp_(cmdshell|execresultset|regenumkeys|filelist))/i',
            'label' => 'Sistem dosyası yolu veya bilinen saldırı aracı referansı',
        ),
        array(
            'id' => 'GH-035B',
            // 'critical' değil 'medium': gerçek testte phpseclib (WooCommerce
            // eklentisine gömülü FluentSMTP içindeki Google API client'ın
            // bağımlılığı) OpenSSH anahtar formatını ayrıştırırken kendi
            // kodunda meşru olarak "authorized_keys" kelimesine değiniyordu
            // — SSH/kripto kütüphaneleri için beklenen, zararsız bir referans.
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/(\.ssh\/authorized_keys|\bid_rsa\b)/i',
            'label' => 'SSH anahtar dosyası referansı — kripto/SSH kütüphanelerinde de meşru olarak geçebilir',
        ),
        array(
            'id' => 'GH-036',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\b(milw0rm\.com|1337day\.com|packetstormsecurity|darkc0de|mumaasp\.com|evilc0ders)\b/i',
            'label' => 'Bilinen exploit/hacker paylaşım sitesi referansı (genelde shell imza yorumunda)',
        ),
        array(
            'id' => 'GH-037',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(ZXZhbCg|c3lzdGVt|ZXhlYyg|Y21kLmV4ZQ|cG93ZXJzaGVsbC5leGU)/',
            'label' => 'Base64 ile kodlanmış tehlikeli fonksiyon/komut adı',
        ),
        array(
            'id' => 'GH-038',
            'severity' => 'high',
            'type' => 'content',
            // 2026-08-19: assert/passthru/shell_exec hex varyantları eklendi
            // (Python'da hesaplanıp doğrulandı: assert=\x61\x73\x73\x65\x72\x74,
            // passthru=\x70\x61\x73\x73\x74\x68\x72\x75, shell_exec=\x73\x68\x65\x6c\x6c\x5f\x65\x78\x65\x63).
            'pattern' => '/\\\\x65\\\\x76\\\\x61\\\\x6[cC]\\\\x28|\\\\x73\\\\x79\\\\x73\\\\x74\\\\x65\\\\x6d|\\\\x65\\\\x78\\\\x65\\\\x63|\\\\x61\\\\x73\\\\x73\\\\x65\\\\x72\\\\x74|\\\\x70\\\\x61\\\\x73\\\\x73\\\\x74\\\\x68\\\\x72\\\\x75|\\\\x73\\\\x68\\\\x65\\\\x6c\\\\x6c\\\\x5f\\\\x65\\\\x78\\\\x65\\\\x63/i',
            'label' => 'Hex ile kodlanmış tehlikeli fonksiyon adı (\\x65\\x76\\x61\\x6c = "eval", vb.)',
        ),
        array(
            'id' => 'GH-039',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\b(slabolg|ecalper_gerp|edoced_46esab|etalfnizg)\b/i',
            'label' => 'strrev() ile ters çevrilmiş tehlikeli fonksiyon adı',
        ),

        // --- Dördüncü parti (2026-08-18, kullanıcı "daha fazla ekle" dedikten
        // sonra) — motora N-of-M puanlama desteği eklendi, bu da
        // php-malware-finder'ın önceden ATLADIĞIM iki "tek başına zayıf ama
        // toplamda güçlü" kural ailesini (DangerousPhp, DodgyStrings'in "IRC
        // veya 2'si" mantığı) güvenle taşımayı mümkün kıldı. ---
        array(
            'id' => 'GH-040',
            'severity' => 'high',
            'type' => 'composite',
            'threshold' => 6,
            // php-malware-finder'daki gibi: escapeshellcmd/escapeshellarg
            // kullanan meşru "komut hazırlama" kodu bu kuraldan muaf —
            // aksi halde bazı legitimate CLI-wrapper eklentileri yakalanabilir.
            'exclude_if' => '/escapeshellcmd|escapeshellarg/i',
            'patterns' => array(
                'array_filter' => '/\barray_filter\b/i',
                'assert' => '/\bassert\b/i',
                'call_user_func' => '/\bcall_user_func\b/i',
                'eval' => '/\beval\b/i',
                'exec' => '/\bexec\b/i',
                'fsockopen' => '/\bfsockopen\b/i',
                'shell_exec' => '/\bshell_exec\b/i',
                'passthru' => '/\bpassthru\b/i',
                'pcntl_exec' => '/\bpcntl_exec\b/i',
                'pcntl_fork' => '/\bpcntl_fork\b/i',
                'php_uname' => '/\bphp_uname\b/i',
                'phpinfo' => '/\bphpinfo\s*\(/i',
                'posix_geteuid' => '/\bposix_geteuid\b/i',
                'posix_getuid' => '/\bposix_getuid\b/i',
                'posix_kill' => '/\bposix_kill\b/i',
                'posix_setuid' => '/\bposix_setuid\b/i',
                'proc_open' => '/\bproc_open\b/i',
                'popen' => '/\bpopen\b/i',
                'register_shutdown_function' => '/\bregister_shutdown_function\b/i',
                'register_tick_function' => '/\bregister_tick_function\b/i',
                'show_source' => '/\bshow_source\b/i',
                'win32_create_service' => '/\bwin32_create_service\b/i',
                'xmlrpc_decode' => '/\bxmlrpc_decode\b/i',
            ),
            'label' => 'Aynı dosyada 6+ farklı sistem/keşif fonksiyonu bir arada — hiçbiri tek başına anormal değil ama bu kadarının bir araya gelmesi olağan değil',
        ),
        array(
            'id' => 'GH-041',
            'severity' => 'high',
            'type' => 'composite',
            'threshold' => 2,
            'patterns' => array(
                'backdoor' => '/\bbackdoor\b/i',
                'rootkit' => '/\brootkit\b/i',
                'warez' => '/\bwarez\b/i',
                'trojan' => '/\btrojan\b/i',
                'exploit' => '/\bexploit\b/i',
                'hacking/hacker/hacked' => '/\bhack(ing|er|ed)\b/i',
                'defaced/defacer' => '/\bdefac(ed|er|ement|ing)\b/i',
                'reverse/web/cmd shell' => '/\b(r[e3]v[e3]rs[e3]|w[3e]b|cmd)\s*sh[e3]ll\b/i',
                'whoami' => '/\bwhoami\b/',
                'uname -a' => '/\buname\s+-a\b/',
                'ps -aux' => '/\bps\s+-aux\b/',
                'netstat -an' => '/\bnetstat\s+-an\b/',
                'ipconfig' => '/\bipconfig\b/i',
                'cmd.exe' => '/\bcmd\.exe\b/i',
                'powershell.exe' => '/\bpowershell\.exe\b/i',
                'scripting.filesystemobject' => '/scripting\.filesystemobject/i',
                'hashcrack' => '/hashcrack/i',
                // 2026-08-18: signature-base'in (Neo23x0, DRL 1.1)
                // gen_webshells.yar $gen_much_sus*/$gen_bit_sus* listesinden
                // eklendi — orada "tek başına yeterli" sayılıyor ama benim
                // motorumda güvenlik ağı (framework whitelist) olmadığı için
                // bilerek composite/2-eşik grubunda tutuluyor.
                'WebShell/Web Shell' => '/\bweb\s*shell\b/i',
                'PHPShell/PHP Shell' => '/\bphp\s*shell\b/i',
                'r00t' => '/\br00t\b/',
                '.htpasswd yazma' => '/\.htpasswd/i',
                'unsafe (tırnaklı)' => '/[\'"]unsafe\b/i',
                '%COMSPEC%' => '/%comspec%/i',
                'net user' => '/\bnet\s+user\b/i',
                'tek-harfli superglobal param' => '/\$_(GET|POST|REQUEST)\[[\'"]\w[\'"]\]/i',
                'setuid dosya arama (-perm)' => '/-perm\s+-0[24]000/',
                'grep -li password' => '/grep\s+-li\s+password/i',
                'iç içe eval(eval(' => '/eval\s*\(\s*eval\s*\(/i',
                'unlink(__FILE__) (kendini silme)' => '/unlink\s*\(\s*__FILE__\s*\)/i',
                // 2026-08-19: signature-base'in gen_webshells.yar'ından
                // (WebFetch ile teknik envanteri okunarak) eklendi -- ikisi
                // de tek başına meşru dev-ops/entegrasyon kodunda geçebilir,
                // composite/2-eşik grubunda tutulması bilinçli.
                '/bin/sh veya /bin/bash referansı' => '#/bin/(sh|bash)\b#i',
                'cmd /c (Windows komut çalıştırma)' => '/\bcmd\s+\/c\b/i',
            ),
            'label' => 'Saldırı/keşif jargonunda 2+ farklı ifade bir arada — güvenlik eklentisinin kendi açıklama metni değilse (bu dosya sitehizi-shield dışında) anormal',
        ),
        array(
            'id' => 'GH-042',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(\.bash_history|\.mysql_history|\/etc\/(proftpd|resolv|syslog)\.conf|\/var\/log\/lastlog|\/windows\/system32\/|\bkernel32\.dll\b|\bWinExec\b)/i',
            'label' => 'Sunucu/işletim sistemi keşif dosyası yolu veya Windows API referansı',
        ),

        // --- Beşinci parti (2026-08-18) — signature-base'den
        // (github.com/Neo23x0/signature-base, Florian Roth/Nextron Systems,
        // Detection Rule License 1.1, 3006★, çok aktif — son güncelleme bu
        // ay) elenerek uyarlandı. Kaynaklar: apt_webshell_chinachopper.yar
        // (kontrol edildi, mevcut GH-001 zaten kapsıyor — yeni ekleme
        // gerekmedi), gen_webshells_ext_vars.yar.
        array(
            'id' => 'GH-043',
            // eval\s*\( gibi kurallarımın (GH-001..004) kendisini atlatmak
            // için bazı gerçek örneklerde fonksiyon adıyla parantez arasına
            // bir C-stili yorum sokuluyor: eval/*yorum*/( — \s* yorumu
            // KAPSAMAZ, bu yüzden bu ayrı, dar bir kural olarak eklendi.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(eval|assert|system|exec|passthru|shell_exec)\s*\/\*[^*]{0,200}\*\/\s*\(/i',
            'label' => 'Fonksiyon adıyla parantez arasına yorum sokularak tarayıcı kaçırma girişimi',
        ),
        array(
            'id' => 'GH-044',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\briny\s*\(\s*\$_(CBFG|TRG|ERDHRFG)\s*\[/i',
            'label' => 'ROT13 ile gizlenmiş eval($_POST/$_GET/$_REQUEST backdoor\'u (çözülünce "eval($_POST[" vb. olur)',
        ),
        array(
            'id' => 'GH-045',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\$\{\s*[\'"]_[\'"]\s*\.\s*\$_\s*\}\s*\[\s*[\'"]_[\'"]\s*\]\s*\(\s*\$\{\s*[\'"]_[\'"]\s*\.\s*\$_\s*\}\s*\[/i',
            'label' => 'Aşırı gizlenmiş dinamik superglobal fonksiyon çağrısı (tanınmış minimal webshell kalıbı)',
        ),

        // --- Altıncı parti (2026-08-19, kullanıcı "kural setini genişletelim"
        // dedi) -- daha önce ele alınmamış tekniklere odaklanıldı: alternatif
        // callback tabanlı kod çalıştırma yolları (ob_start/array_map/
        // Reflection), çerez-tabanlı sabit-parola backdoor kimlik
        // doğrulaması, kripto-madenci göstergeleri, ve PHP dosyalarına
        // enjekte edilmiş kötü amaçlı JS (document.write/String.fromCharCode)
        // -- bunların hiçbiri gömülü 45 kuralda kapsanmıyordu. Kaynaklar
        // önceki partilerle aynı: php-malware-finder (nbs-system, LGPL v3)
        // ve signature-base (Neo23x0, DRL 1.1), + birkaç elle yazılmış
        // dar-kapsamlı idiom (kaynak yoksa açıkça belirtildi).
        array(
            'id' => 'GH-046',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*(gzdecode|convert_uudecode)\s*\(/i',
            'label' => 'gzdecode/convert_uudecode ile kodlanmış payload eval() içinde çalıştırılıyor (GH-002 ailesinin eksik varyantları)',
        ),
        array(
            'id' => 'GH-047',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(array_map|array_walk(_recursive)?)\s*\(\s*[\'"](assert|eval|create_function|system|exec|passthru|shell_exec)[\'"]/i',
            'label' => 'Tehlikeli fonksiyon array_map/array_walk callback\'i olarak string halinde veriliyor',
        ),
        array(
            'id' => 'GH-048',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/ob_start\s*\(\s*[\'"](assert|system|exec|passthru|shell_exec)[\'"]/i',
            'label' => 'Tehlikeli fonksiyon ob_start() çıktı-tamponlama callback\'i olarak kullanılıyor',
        ),
        array(
            'id' => 'GH-049',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/new\s+Reflection(Function|Method)\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Reflection API, kullanıcı girdisinden gelen fonksiyon/metod adını çalıştırmak için kullanılıyor',
        ),
        array(
            'id' => 'GH-050',
            // 2026-08-19: php-malware-finder'ın PasswordProtection kuralına
            // bakılarak genişletildi -- sadece $_COOKIE+MD5 değil, tüm
            // superglobal'ler (POST/GET/REQUEST) ve SHA1 (40 hex karakter)
            // de kapsandı; aynı "sabit parola backdoor" tekniğinin
            // varyantları.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(md5|sha1)\s*\(\s*(\$_POST|\$_GET|\$_REQUEST|\$_COOKIE)\s*\[[^\]]+\]\s*\)\s*==?=?\s*[\'"][a-f0-9]{32,40}[\'"]/i',
            'label' => 'Superglobal değeri, koda gömülü sabit bir MD5/SHA1 hash ile karşılaştırılıyor (klasik sabit-parola backdoor kimlik doğrulaması)',
        ),
        array(
            'id' => 'GH-051',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*pack\s*\(\s*[\'"]H\*[\'"]/i',
            'label' => 'Hex-paketlenmiş (pack H*) payload eval() içinde çözülüp çalıştırılıyor',
        ),
        array(
            'id' => 'GH-052',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/FILTER_CALLBACK.{0,80}(assert|create_function|eval)/is',
            'label' => 'filter_var() FILTER_CALLBACK seçeneği tehlikeli bir fonksiyona yönlendiriyor (dolaylı eval)',
        ),
        array(
            'id' => 'GH-053',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/stratum\+tcp:\/\//i',
            'label' => 'Kripto para madenciliği havuzu (mining pool) bağlantı dizesi',
        ),
        array(
            'id' => 'GH-054',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\b(coinhive|cryptonight|cryptoloot|webminepool|coin-hive)\b/i',
            'label' => 'Bilinen tarayıcı-içi kripto para madenciliği script\'i referansı',
        ),
        array(
            'id' => 'GH-055',
            'severity' => 'medium',
            'type' => 'path',
            'pattern' => '#(^|/)(1x1|c99|r57|b374k|wso|cmd|adminer)\.php$#i',
            'label' => 'Bilinen dropper/yönetim aracı dosya adı (adminer.php gibi meşru araçlar da içerebilir — açıkta bırakılmışsa yine risk)',
        ),
        array(
            'id' => 'GH-056',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/move_uploaded_file\s*\([^)]*,\s*[^)]*\.(jpg|jpeg|png|gif)\.php[\'"]/i',
            'label' => 'Yüklenen dosya çift-uzantı aldatmacasıyla (.jpg.php) hedefe taşınıyor',
        ),
        array(
            'id' => 'GH-057',
            // 2026-08-19: php-malware-finder'ın DodgyPhp kuralına bakılarak
            // disable_functions/open_basedir eklendi. Not: ikisi de gerçekte
            // PHP_INI_SYSTEM seviyesinde -- ini_set() çalışma zamanında
            // bunları GERÇEKTEN DEĞİŞTİREMEZ (sessizce etkisiz kalır). Ama
            // bu, sinyali geçersiz kılmıyor: meşru hiçbir kodun bunu HİÇ
            // denemesi için sebep yok, denemenin kendisi zaten kötü niyet
            // göstergesi (başarılı olup olmaması ayrı bir konu).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/ini_set\s*\(\s*[\'"](auto_prepend_file|disable_functions|open_basedir)[\'"]/i',
            'label' => 'Güvenlik direktifi (auto_prepend_file/disable_functions/open_basedir) çalışma zamanında değiştirilmeye çalışılıyor',
        ),
        array(
            'id' => 'GH-058',
            // Bilerek 'critical' değil 'high': add_action/add_filter içinde eval()
            // meşru bazı eski/kötü-yazılmış page-builder şablonlarında da (nadiren)
            // görülebiliyor -- ama normal eklenti/tema kodunda hâlâ çok anormal.
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/add_(action|filter)\s*\([^,]+,\s*function\s*\(\s*\)\s*\{\s*eval\s*\(/is',
            'label' => 'WordPress hook\'una bağlı anonim fonksiyon içinde eval() çağrısı (hook-tetiklemeli gizli kod çalıştırma)',
        ),
        array(
            'id' => 'GH-059',
            'severity' => 'critical',
            'type' => 'content',
            // "owned by" BİLEREK ÇIKARILDI: gerçek testte 6 kez tetiklendi,
            // hepsi TAMAMEN ZARARSIZ kod yorumlarıydı ("owned by Pro",
            // "extensions owned by the connected site" -- WooCommerce/
            // GenerateBlocks Pro/SureForms/Loco Translate). "owned by" tek
            // başına çok yaygın bir İngilizce ifade, gerçek defacement
            // imzası olarak yeterince ayırt edici değil.
            'pattern' => '/\b(hacked\s+by|pwned\s+by|this\s+site\s+(is\s+|has\s+been\s+)?hacked)\b/i',
            'label' => 'Site tahrifatı (defacement) banner metni — yürütülebilir kod dosyasında bulundu',
        ),
        array(
            'id' => 'GH-060',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/<iframe[^>]*src\s*=\s*[\'"]data:text\/html;base64,/i',
            'label' => 'Base64 kodlanmış data-URI ile gizlenmiş iframe enjeksiyonu (malvertising/drive-by yönlendirme deseni)',
        ),
        array(
            'id' => 'GH-061',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*unescape\s*\(/i',
            'label' => 'eval(unescape(...)) — PHP dosyasına enjekte edilmiş klasik JS gizleme deseni',
        ),
        array(
            'id' => 'GH-062',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(String\.fromCharCode\s*\(\s*\d+\s*,\s*){7,}/i',
            'label' => 'String.fromCharCode() ile 8+ karakter kod zinciri — JS string gizleme (GH-025\'in JavaScript karşılığı)',
        ),
        array(
            'id' => 'GH-063',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/document\.write\s*\(\s*unescape\s*\(/i',
            'label' => 'document.write(unescape(...)) — enjekte edilmiş kötü amaçlı yönlendirme/reklam script\'i deseni',
        ),
        array(
            'id' => 'GH-064',
            // Elle yazıldı, kaynak yok -- kısa-etiket (echo shorthand) minimal
            // shell idiomu: $_GET[0]($_POST[1]) gibi son derece minimal,
            // tırnaksız-fonksiyon shell'lerin imzası. Normal WordPress/eklenti
            // kodunda kısa etiket
            // içinde doğrudan bir superglobal'in fonksiyon adı olarak dinamik
            // çağrılması pratik olarak hiç görülmez.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/<\?=\s*\$_(GET|POST|REQUEST)\[[^\]]+\]\s*\(\s*\$_(GET|POST|REQUEST)\[/i',
            'label' => 'Kısa PHP etiketiyle (<?=) yazılmış minimal webshell (dinamik superglobal fonksiyon çağrısı)',
        ),
        array(
            'id' => 'GH-065',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\bftp_(nb_)?put\s*\([^)]*,\s*(\$_POST|\$_GET|\$_FILES)/i',
            'label' => 'FTP fonksiyonlarıyla kullanıcı girdisinden dosya yükleniyor (alternatif dropper yolu)',
        ),
        array(
            'id' => 'GH-066',
            // WordPress KÖKÜNDE .sql -- alt dizinlerde değil (uploads/ altında yedek
            // eklentilerinin GEÇİCİ .sql dosyaları bırakması yaygın/meşru bir
            // yanlış-pozitif kaynağı olurdu, kök dizin için bu risk çok daha düşük).
            'severity' => 'medium',
            'type' => 'path',
            'pattern' => '#^[^/]+\.sql$#i',
            'label' => 'Site kök dizininde bırakılmış .sql yedek dosyası — veritabanı kimlik bilgisi/veri sızıntısı riski (malware değil ama gerçek bir güvenlik hijyeni sorunu)',
        ),

        // --- Yedinci parti (2026-08-19) -- PHP Object Injection,
        // WordPress-özel $wpdb SQL injection, WP-native uzaktan-çek-ve-çalıştır
        // (wp_remote_retrieve_body), phar:// deserileştirme tetikleyicisi ve
        // birkaç ek obfuscation/kalıcılık deseni. Kaynaklar önceki partilerle
        // aynı disiplin: php-malware-finder/signature-base teknikleri veya
        // elle yazılmış dar-kapsamlı idiomlar.
        array(
            'id' => 'GH-067',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/unserialize\s*\(\s*(\$_POST|\$_GET|\$_REQUEST|\$_COOKIE)\s*\[/i',
            'label' => 'unserialize() doğrudan superglobal üzerinde çalıştırılıyor (PHP Object Injection riski)',
        ),
        array(
            'id' => 'GH-068',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\$wpdb->(query|get_var|get_row|get_results)\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => '$wpdb sorgu fonksiyonuna superglobal doğrudan veriliyor (WordPress-özel SQL injection)',
        ),
        array(
            'id' => 'GH-069',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\$wpdb->query\s*\(\s*[\'"][^\'"]*[\'"]\s*\.\s*(\$_POST|\$_GET|\$_REQUEST)/i',
            'label' => '$wpdb->query() SQL dizesi superglobal ile birleştirilerek (concatenation) oluşturuluyor',
        ),
        array(
            'id' => 'GH-070',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*wp_remote_retrieve_body\s*\(/i',
            'label' => 'Uzaktan çekilen içerik (WordPress HTTP API ile) doğrudan eval() içinde çalıştırılıyor',
        ),
        array(
            'id' => 'GH-071',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/file_put_contents\s*\([^)]*\.php[\'"][^)]*curl_exec\s*\(/i',
            'label' => 'curl_exec() çıktısı doğrudan bir .php dosyasına yazılıyor (indir-ve-bırak deseni)',
        ),
        array(
            'id' => 'GH-072',
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/assert_options\s*\(\s*ASSERT_CALLBACK/i',
            'label' => 'assert_options() ile ASSERT_CALLBACK kaydı (eski PHP sürümlerinde eval-benzeri kod çalıştırma yolu)',
        ),
        array(
            'id' => 'GH-073',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\$GLOBALS\s*\[\s*[\'"]_(POST|GET|REQUEST|COOKIE|SESSION)[\'"]\s*\]\s*=/i',
            'label' => 'Superglobal $GLOBALS üzerinden elle üzerine yazılıyor (istek sahteciliği/girdi-doğrulama atlatma tekniği)',
        ),
        array(
            'id' => 'GH-074',
            // 'critical' değil 'high': meşru bazı yönetim/debug araçları da kendi
            // yapılandırma dosyasını okuyabilir -- ama normal eklenti/tema kodunun
            // wp-config.php'yi ÇALIŞMA ZAMANINDA file_get_contents ile okumasının
            // hiçbir sıradan gerekçesi yok (WP zaten bunu bootstrap'ta bir kez dahil
            // ediyor).
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/file_get_contents\s*\([^)]*wp-config\.php/i',
            'label' => 'wp-config.php içeriği çalışma zamanında okunuyor — veritabanı kimlik bilgisi sızıntısı/keşif amaçlı olabilir',
        ),
        array(
            'id' => 'GH-075',
            'severity' => 'medium',
            'type' => 'content',
            'pattern' => '/error_log\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Superglobal veri doğrudan error_log()\'a yazılıyor (log dosyası üzerinden veri sızdırma/komut saklama deseni)',
        ),
        array(
            'id' => 'GH-076',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/phar:\/\/.{0,100}(file_exists|file_get_contents|fopen|is_file|filemtime|unlink)/is',
            'label' => 'phar:// akış sarmalayıcısı bir dosya fonksiyonuyla birlikte kullanılıyor (PHP nesne deserileştirme istismarı tetikleyicisi)',
        ),
        array(
            'id' => 'GH-077',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/(c2hlbGxfZXhlYyg|cGFzc3RocnUo|PD9waHAgZXZhbCg|QGV2YWwo)/',
            'label' => 'Base64 ile kodlanmış tehlikeli fonksiyon imzası (shell_exec(/passthru(/<?php eval(/@eval()',
        ),
        array(
            'id' => 'GH-078',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/fn\s*\(\s*\)\s*=>\s*eval\s*\(/i',
            'label' => 'PHP 7.4+ ok fonksiyonu (arrow function) ile eval() sarmalanıyor (modern gizleme varyantı)',
        ),
        array(
            'id' => 'GH-079',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/chmod\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'chmod() hedef yolu kullanıcı girdisinden geliyor (izin manipülasyonu ile kalıcılık kurma)',
        ),

        // --- Sekizinci parti (2026-08-19) -- dinamik callback/sınıf adı
        // superglobal'den türetilen varyantlar, HTTP başlığı üzerinden
        // gizlenmiş eval tetikleme (User-Agent/Referer/X-Forwarded-For),
        // session fixation, ve bir güncel/aktif malware ailesi imzası
        // (AnonymousFox).
        array(
            'id' => 'GH-080',
            // DÜZELTME (canlı testte bizzat bulundu): usort/uasort/uksort'ta
            // callback İKİNCİ argüman, ama array_map/array_walk'ta callback
            // BİRİNCİ argümandır -- ilk yazımda tek bir regex'te "birinci
            // argümandan sonra virgül, sonra superglobal" kalıbı ikisine
            // birden uygulanmıştı. array_map/array_walk için bu, superglobal'i
            // İKİNCİ (veri) argüman olarak kullanan TAMAMEN NORMAL WordPress
            // idiomunu ("array_map('absint', $_GET[...])" gibi) yanlışlıkla
            // yakalıyordu -- gerçek taramada WooCommerce/RankMath/GP Premium
            // gibi çok sayıda eklentide 10 kez tetiklendi, hepsi zararsızdı.
            // Şimdi sadece usort/uasort/uksort'u kapsıyor (callback GERÇEKTEN
            // ikinci argüman olduğu için doğru); array_map/array_walk'ın
            // callback-BİRİNCİ-argüman varyantı ayrı bir kural (GH-090).
            // 2026-08-19: array_filter (callback, array_filter(array,callback,mode)
            // imzasında GERÇEKTEN ikinci argüman) ve preg_replace_callback
            // (pattern,callback,subject imzasında GERÇEKTEN ikinci argüman)
            // aynı doğru argüman-sırası mantığıyla eklendi -- ikisi de
            // doğrulanmadan eklenmedi.
            // 2026-08-19 (ikinci düzeltme, aynı gün): "[^,(]+" -- birinci
            // argüman kısmına parantez YASAKLANDI. Gerçek testte
            // "array_filter(array_map('absint', $_GET['ids']))" (standart
            // WooCommerce rapor filtreleme kodu) yanlışlıkla yakalandı: iç
            // içe array_map() çağrısının KENDİ virgülü, dıştaki array_filter()
            // için "ikinci argüman" sanıldı. Basit regex parantez-derinliği
            // anlamıyor -- bu yüzden "birinci argüman" bir fonksiyon çağrısı
            // OLAMAZ diye kısıtlandı (gerçek saldırı kalıplarında ilk argüman
            // zaten neredeyse hiç iç içe bir çağrı olmuyor, kayıp minimal).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(usort|uasort|uksort|array_filter|preg_replace_callback|array_reduce)\s*\([^,(]+,\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Fonksiyona callback adı (ikinci argüman) doğrudan superglobal\'den geliyor (GH-047\'nin dinamik varyantı — literal string değil, kullanıcı girdisi)',
        ),
        array(
            'id' => 'GH-081',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/new\s+\$_(POST|GET|REQUEST)\s*\[/i',
            'label' => 'Sınıf adı doğrudan superglobal\'den alınıp örnekleniyor (dinamik nesne oluşturma istismarı)',
        ),
        array(
            'id' => 'GH-082',
            'severity' => 'critical',
            'type' => 'content',
            // "[^,(]+": GH-080'de bulunan iç-içe-çağrı yanlış-pozitifi
            // önlemek için birinci argümana parantez yasaklandı (bkz. GH-080 notu).
            'pattern' => '/call_user_func(_array)?\s*\(\s*array\s*\([^,(]+,\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'call_user_func() dizi-tipi callback\'inde metod adı superglobal\'den geliyor',
        ),
        array(
            'id' => 'GH-083',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(include|require)(_once)?\s*\(\s*(@\s*)?\$_SERVER\s*\[\s*[\'"]REQUEST_URI[\'"]/i',
            'label' => 'REQUEST_URI doğrudan dosya dahil etmede kullanılıyor (LFI → RCE deseni, GH-016\'nın URI varyantı)',
        ),
        array(
            'id' => 'GH-084',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\$\{\s*\$_(POST|GET|REQUEST)\s*\[/i',
            'label' => 'Değişken adı doğrudan superglobal\'den türetiliyor (değişken-değişken ile scope kirletme — GH-026\'nın aksine burada superglobal bağlantısı açık)',
        ),
        array(
            'id' => 'GH-085',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*\$_SERVER\s*\[\s*[\'"]HTTP_USER_AGENT[\'"]/i',
            'label' => 'User-Agent HTTP başlığı doğrudan eval() içinde çalıştırılıyor (payload başlıkta gizlenmiş backdoor tetikleme deseni)',
        ),
        array(
            'id' => 'GH-086',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*\$_SERVER\s*\[\s*[\'"](HTTP_REFERER|HTTP_X_FORWARDED_FOR|HTTP_ACCEPT_LANGUAGE)[\'"]/i',
            'label' => 'HTTP başlığı (Referer/X-Forwarded-For/Accept-Language) doğrudan eval() içinde çalıştırılıyor',
        ),
        array(
            'id' => 'GH-087',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/session_id\s*\(\s*(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)\s*\[/i',
            'label' => 'Oturum kimliği (session ID) kullanıcı girdisinden ayarlanıyor (session fixation saldırısı deseni)',
        ),
        array(
            'id' => 'GH-088',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/file_put_contents\s*\(\s*\$_SERVER\s*\[\s*[\'"]DOCUMENT_ROOT[\'"]\s*\]\s*\.\s*(\$_POST|\$_GET|\$_REQUEST)/i',
            'label' => 'DOCUMENT_ROOT + kullanıcı-kontrollü yola dosya yazılıyor (rastgele dosya yazma/dropper)',
        ),
        array(
            'id' => 'GH-089',
            // 2026-08-19: AnonymousFox -- WordPress/cPanel hedefli, hosting
            // firmalarının güvenlik duyurularında sıkça belgelenen, gerçek/aktif bir
            // malware/toolkit ailesi (cPanel kimlik bilgisi hırsızlığı + kitlesel WP
            // enfeksiyonu ile tanınıyor). Kaynak: çok sayıda hosting firması güvenlik
            // blog yazısı ve WPScan/Sucuri raporları, tek bir spesifik lisanslı
            // veritabanından alınmadı.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\banonymousfox\b/i',
            'label' => 'Bilinen AnonymousFox malware/toolkit ailesi imzası (WordPress/cPanel hedefli, kitlesel enfeksiyon araç seti)',
        ),
        array(
            // GH-080'in argüman-sırası düzeltmesinin tamamlayıcısı: burada
            // callback GERÇEKTEN birinci argüman (array_map/array_walk'ın
            // doğru imzası), bu yüzden superglobal'i birinci argüman olarak
            // kontrol ediyor.
            'id' => 'GH-090',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(array_map|array_walk(_recursive)?)\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'array_map/array_walk callback\'i (birinci argüman) doğrudan superglobal\'den geliyor — saldırgan çalışacak fonksiyonu seçebiliyor',
        ),

        // --- Dokuzuncu parti (2026-08-19) -- her fonksiyonun GERÇEK argüman
        // sırası tek tek doğrulanarak eklendi (GH-080'in dersi): ham SQL API
        // varyantları (mysqli_query/mysql_query/PDO), dosya sistemi
        // fonksiyonlarında hedef/kaynak yolun superglobal'den gelmesi
        // (move_uploaded_file/copy/rename/symlink/fopen), $_SESSION üzerinden
        // LFI, ve bir saldırı-sonrası çerçeve referansı (Cobalt Strike).
        array(
            'id' => 'GH-091',
            // mysqli_query(link, query) -- query GERÇEKTEN ikinci argüman.
            // "[^,(]+": iç-içe-çağrı yanlış-pozitifini önler (bkz. GH-080 notu).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/mysqli_query\s*\([^,(]+,\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'mysqli_query() sorgu argümanı (ikinci argüman) doğrudan superglobal\'den geliyor',
        ),
        array(
            'id' => 'GH-092',
            // eski mysql_query(query, link=null) -- query GERÇEKTEN birinci argüman
            // (mysqli_query'nin tam tersi argüman sırası -- kasıtlı olarak ayrı kural).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/mysql_query\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Eski mysql_query() sorgusu doğrudan superglobal\'den geliyor (kullanımdan kaldırılmış API, hâlâ eski/bozuk kodda görülebilir)',
        ),
        array(
            'id' => 'GH-093',
            // PDO->query()/->exec() -- SQL ifadesi tek/birinci argüman.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/->(query|exec)\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'PDO query()/exec() çağrısına superglobal doğrudan veriliyor (SQL injection)',
        ),
        array(
            'id' => 'GH-094',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\bcobalt\s*strike\b/i',
            'label' => 'Bilinen saldırı sonrası (post-exploitation) çerçevesi referansı (Cobalt Strike)',
        ),
        array(
            'id' => 'GH-095',
            // (include|require)(_once)? -- GH-016/GH-083'ün $_SESSION varyantı.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(include|require)(_once)?\s*\(\s*(@\s*)?\$_SESSION\s*\[/i',
            'label' => 'Oturum (session) değişkeninden dosya dahil ediliyor (LFI → RCE deseni, $_SESSION varyantı)',
        ),
        array(
            'id' => 'GH-096',
            // move_uploaded_file(source, destination) -- destination GERÇEKTEN
            // ikinci argüman. GH-018'in aksine burada hedef .php ile SINIRLI değil
            // -- doğrudan superglobal'den gelen HERHANGİ bir hedef yolu (path
            // traversal ile keyfi konuma yükleme).
            // "[^,(]+": iç-içe-çağrı yanlış-pozitifini önler (bkz. GH-080 notu).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/move_uploaded_file\s*\([^,(]+,\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'Yüklenen dosyanın hedef yolu (ikinci argüman) doğrudan superglobal\'den geliyor (keyfi konuma yükleme)',
        ),
        array(
            'id' => 'GH-097',
            // copy(source, dest) -- dest GERÇEKTEN ikinci argüman.
            // "[^,(]+": iç-içe-çağrı yanlış-pozitifini önler (bkz. GH-080 notu).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/copy\s*\([^,(]+,\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'copy() hedef yolu (ikinci argüman) doğrudan superglobal\'den geliyor (keyfi konuma dosya kopyalama)',
        ),
        array(
            'id' => 'GH-098',
            // rename(oldname, newname) -- newname GERÇEKTEN ikinci argüman.
            // "[^,(]+": iç-içe-çağrı yanlış-pozitifini önler (bkz. GH-080 notu).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/rename\s*\([^,(]+,\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'rename() yeni ad/yol (ikinci argüman) doğrudan superglobal\'den geliyor (keyfi yeniden adlandırma/taşıma)',
        ),
        array(
            'id' => 'GH-099',
            // symlink(target, link) -- target (okunacak/işaret edilecek asıl dosya)
            // GERÇEKTEN birinci argüman -- path-traversal ile keyfi dosya okuma
            // tekniğinde saldırgan TARGET'i kontrol eder.
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/symlink\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'symlink() hedefi (birinci argüman) doğrudan superglobal\'den geliyor (path-traversal ile keyfi dosya okuma tekniği)',
        ),
        array(
            'id' => 'GH-100',
            // fopen(filename, mode) -- filename GERÇEKTEN birinci argüman; yazma/ekleme
            // kipiyle (w/a) birleşince keyfi dosya yazma sinyali güçleniyor.
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/fopen\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[[^,]*,\s*[\'"]([wa]\+?)[\'"]/i',
            'label' => 'fopen() yazma/ekleme kipiyle, dosya yolu superglobal\'den geliyor (keyfi dosya yazma)',
        ),

        // --- Onuncu parti (2026-08-19) -- ek callback-kaçırma vektörleri
        // (error/exception handler, autoloader, shutdown/tick fonksiyonunun
        // dinamik varyantı) ve iki ek bilinen webshell aracı imzası
        // (Weevely, PhpSpy). Kategori havuzu daralmaya başladı -- bu parti
        // önceki partilerden daha küçük, kalan alanlar giderek daha
        // spekülatif hale geliyor.
        array(
            'id' => 'GH-101',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/set_(error|exception)_handler\s*\(\s*[\'"](eval|assert|system|exec|passthru|shell_exec)[\'"]/i',
            'label' => 'Tehlikeli fonksiyon hata/istisna işleyicisi (error/exception handler) olarak kaydediliyor',
        ),
        array(
            'id' => 'GH-102',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/spl_autoload_register\s*\(\s*[\'"](eval|assert|system|exec|passthru|shell_exec)[\'"]/i',
            'label' => 'Tehlikeli fonksiyon autoloader (spl_autoload_register) callback\'i olarak kaydediliyor — herhangi bir tanımsız sınıf referansında tetiklenir',
        ),
        array(
            'id' => 'GH-103',
            // GH-029'un (register_shutdown/tick_function + literal string callback)
            // dinamik varyantı -- callback adı burada superglobal'den geliyor.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/register_(shutdown|tick)_function\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)\s*\[/i',
            'label' => 'register_shutdown_function/register_tick_function callback\'i doğrudan superglobal\'den geliyor',
        ),
        array(
            'id' => 'GH-104',
            // Weevely -- iyi belgelenmiş, gerçek/aktif bir açık kaynak PHP webshell
            // üretici aracı (güvenlik araştırmacıları ve sızma testi topluluğunda
            // yaygın bilinir).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\bweevely\b/i',
            'label' => 'Bilinen Weevely webshell üretici aracı imzası',
        ),
        array(
            'id' => 'GH-105',
            // PhpSpy -- iyi belgelenmiş, gerçek/aktif bir PHP webshell ailesi.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\bphpspy\b/i',
            'label' => 'Bilinen PhpSpy webshell ailesi imzası',
        ),
        array(
            'id' => 'GH-106',
            // 2026-08-19: php-malware-finder'ın KENDİ test paketinden
            // (samples/artificial/bypasses.php) bulunan gerçek bir kapsam
            // boşluğu -- "$_POST['funct']()" gibi bir superglobal'in DOĞRUDAN
            // (call_user_func() sarmalayıcısı ya da içinde ikinci bir
            // superglobal argümanı OLMADAN) çağrılabilir olarak kullanılması
            // GH-007 (ikinci superglobal argümanı gerektiriyordu) ve GH-014
            // (call_user_func gerektiriyordu) tarafından yakalanmıyordu.
            // Kaynak: nbs-system/php-malware-finder'ın kendi doğrulama
            // dosyası, WebFetch ile içerik özeti okunarak (indirme
            // engeli nedeniyle ham dosya alınamadı, ama teknik envanteri
            // güvenilir şekilde elde edildi).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(\$_POST|\$_GET|\$_REQUEST)\s*\[[^\]]+\]\s*\(/i',
            'label' => 'Superglobal doğrudan çağrılabilir (callable) olarak kullanılıyor — fonksiyon adı kullanıcı girdisinden geliyor',
        ),

        // --- 2026-08-19 (devam) -- signature-base'in gen_webshells_ext_vars.yar
        // kuralına (Neo23x0, DRL 1.1) WebFetch ile bakılarak (ham dosya değil,
        // güvenilir teknik özet) GH-027'de kapsanmayan iki ek bölünmüş-string
        // gizleme varyantı bulundu: kodlama fonksiyonu adlarının (gz*/base64_decode)
        // ve "http" kelimesinin ortadan bölünmesi. HTTP kuralı BİLİNÇLİ olarak dar
        // tutuldu ("ht"."tp" tam orta bölünme) -- yaygın MEŞRU bir desenle
        // ("http".($ssl?'s':'')."://") karışmasını önlemek için.
        array(
            'id' => 'GH-107',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/[\'"]gz[\'"]\s*\.\s*[\'"](inflate|uncompress|decode)[\'"]|[\'"]base64_dec[\'"]\s*\.\s*[\'"]ode[\'"]|[\'"]base64[\'"]\s*\.\s*[\'"]_decode[\'"]/i',
            'label' => 'Kodlama/çözme fonksiyon adı (gzinflate/gzuncompress/base64_decode) parçalanıp birleştirilerek gizleniyor',
        ),
        array(
            'id' => 'GH-108',
            'severity' => 'high',
            'type' => 'content',
            // Kapanış tırnağı ZORUNLU DEĞİL -- gerçek testte bulundu:
            // ilk yazım "'tp'" tam olarak kapanmasını istiyordu, ama gerçek
            // kod genelde "'tp://evil.example/...'" gibi geri kalan URL'yi
            // AYNI ikinci string içinde tutar. "tp" ikinci string'in
            // BAŞINDA olması yeterli.
            'pattern' => '/[\'"]ht[\'"]\s*\.\s*[\'"]tp/i',
            'label' => '"http" kelimesi tam ortadan bölünüp birleştirilerek gizleniyor (uzak URL\'yi statik string taramasından saklama deseni)',
        ),

        // --- 2026-08-19 (devam) -- signature-base'in ana gen_webshells.yar
        // dosyasına (Neo23x0, DRL 1.1) bakılarak bulunan ek boşluklar:
        // php://input üzerinden ham istek gövdesini eval etme (çok yaygın
        // tek-satırlık shell tekniği -- php://input'un TEK BAŞINA meşru
        // kullanımı çok yaygın olduğundan -- webhook/API imza doğrulama --
        // sadece eval/assert ile SARMALANDIĞINDA flagleniyor), HTTP başlığını
        // getenv() üzerinden eval etme (GH-085/086'nın $_SERVER dışı
        // varyantı), ve octal-kodlu fonksiyon adı (Python'da hesaplanıp
        // doğrulandı: eval=\145\166\141\154).
        array(
            'id' => 'GH-109',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(eval|assert)\s*\(\s*(file_get_contents\s*\(\s*[\'"]php:\/\/input|stream_get_contents\s*\(\s*fopen\s*\(\s*[\'"]php:\/\/input)/i',
            'label' => 'Ham istek gövdesi (php://input) doğrudan eval()/assert() içinde çalıştırılıyor (çok yaygın tek-satırlık backdoor deseni)',
        ),
        array(
            'id' => 'GH-110',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*getenv\s*\(\s*[\'"]HTTP_/i',
            'label' => 'HTTP başlığı getenv() üzerinden okunup doğrudan eval() içinde çalıştırılıyor',
        ),
        array(
            'id' => 'GH-111',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\\\\145\\\\166\\\\141\\\\154/',
            'label' => 'Octal ile kodlanmış "eval" fonksiyon adı (\\145\\166\\141\\154)',
        ),

        // --- 2026-08-19 (devam) -- bu kez php-malware-finder'ın kendi
        // KURAL TANIM dosyasına (php.yar, sadece test örneklerine değil)
        // bakıldı. Çoğu kategori (ObfuscatedPhp, DangerousPhp composite
        // mantığı) zaten tam kapsandığı doğrulandı; GH-050 ve GH-057 yukarıda
        // genişletildi (PasswordProtection, DodgyPhp). Tek yeni standalone
        // kural: curl_init/curl_setopt ile file:// akış sarmalayıcısı
        // (open_basedir/disable_functions kısıtlamasını curl üzerinden
        // aşarak yerel dosya okuma tekniği).
        array(
            'id' => 'GH-112',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/curl_(setopt|init)\s*\([^)]*[\'"]file:\/\//i',
            'label' => 'curl file:// akış sarmalayıcısıyla kullanılıyor (open_basedir/disable_functions kısıtlamasını aşarak yerel dosya okuma tekniği)',
        ),

        // --- 2026-08-19 (devam) -- Yara-Rules/rules (signature-base'den
        // FARKLI, topluluk derlemesi) webshells/ kategorisine bakıldı.
        // ÖNEMLİ METODOLOJİK NOT: WShell_PHP_Anuna.yar'ın 4 string'inden
        // 3'ü ("<?php $x = '...'" dosya başlangıcı, "$x=(sayı+sayı)"
        // aritmetik atama, "if (!function_exists('x'))") TEK BAŞINA aşırı
        // geniş -- normal WordPress kodunda (özellikle function_exists
        // deseni HER YERDE) sürekli tetiklenirdi. Bunlar YARA kuralında
        // muhtemelen "N'i birden" mantığıyla kullanılıyor ama WebFetch
        // sadece string'leri veriyor, condition: mantığını vermiyor --
        // bu yüzden çoklu-koşullu bir YARA kuralından TEK TEK string
        // çekmek risklidir, her string ayrı ayrı "tek başına yeterince
        // dar mı" diye değerlendirilmeli. Sadece GERÇEKTEN dar olan
        // 4. desen (explode+chr+aritmetik gizleme) eklendi, diğer 3'ü
        // BİLİNÇLİ olarak atlandı.
        array(
            'id' => 'GH-113',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\$[a-z]+\s*=\s*explode\s*\(\s*chr\s*\(\s*\([0-9]+\s*[-+]\s*[0-9]+\)\s*\)/i',
            'label' => 'Ayırıcı karakter, chr() içinde aritmetik işlemle gizlenip explode() ile string parçalanıyor (Anuna webshell ailesinden bilinen bir obfuscation deseni)',
        ),

        // --- 2026-08-19 (devam) -- Yara-Rules/rules'un WShell_APT_Laudanum.yar
        // dosyasına bakıldı -- bu kez kaynak YARA'nın condition: (kombinasyon
        // mantığı) bölümünü de verdi, bir önceki turdaki "tek string riski"
        // burada geçerli değil çünkü seçilen desenler zaten TEK BAŞINA
        // (kombinasyon gerekmeden) yeterince dar/ayırt edici. pentestmonkey'nin
        // ünlü php-reverse-shell.php scriptinin (Laudanum paketine de dahil)
        // ayırt edici değişken adlandırması ve komut dizesi kullanıldı.
        array(
            'id' => 'GH-114',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/proc_open\s*\(\s*\$shell\s*,\s*\$descriptorspec\s*,\s*\$pipes\s*\)/i',
            'label' => 'Bilinen (pentestmonkey tarzı) PHP reverse-shell script kalıbının ayırt edici değişken adlandırması',
        ),
        array(
            'id' => 'GH-115',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/uname\s+-a;\s*w;\s*id;\s*\/bin\/sh\s+-i/i',
            'label' => 'Bilinen reverse-shell scriptinin özgün başlangıç komut dizesi (uname -a; w; id; /bin/sh -i)',
        ),
        array(
            'id' => 'GH-116',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/laudanum@secureideas\.net|\*\*\*\s*Laudanum\s*Project|\bWP_Laudanum\b/i',
            'label' => 'Bilinen Laudanum sızma testi araç seti imzası (WordPress eklentisi kılığındaki varyant dahil)',
        ),
        array(
            'id' => 'GH-117',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/exec\s*\(\s*[\'"]killall\s+nc[\'"]/i',
            'label' => 'netcat dinleyicisini sonlandıran özgün komut (Laudanum "Kill nc" aracına özgü)',
        ),

        // --- 2026-08-19 (devam) -- WShell_THOR_Webshells.yar (Neo23x0,
        // THOR taramacısının genel webshell veritabanı, 50+ kural) tarandı.
        // Büyük çoğunluğu ya zaten kapsanıyor (eval(gzinflate(base64_decode(,
        // assert($_REQUEST["c"]), @include($_GET['bug']), eval(getenv('HTTP_
        // gibi) ya da tek başına çok geniş/genel (error_reporting(0)+
        // session_start() gibi). Sadece gerçekten dar/ayırt edici 3 desen
        // seçildi.
        array(
            'id' => 'GH-118',
            // Caidao (菜刀, "China Chopper" ailesinin Çin kökenli bir
            // varyantı) -- 'ice' parametre adı bu ailenin belgelenmiş bir
            // imzası. eval() ile birlikte olması şartı arandı (bare
            // $_POST['ice'] tek başına aşırı zayıf bir sinyal olurdu).
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/eval\s*\(\s*\$_POST\s*\[\s*[\'"]?ice[\'"]?\s*\]/i',
            'label' => 'Bilinen Caidao (China Chopper varyantı) webshell parametre imzası ("ice")',
        ),
        array(
            'id' => 'GH-119',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/\$\w+\s*=\s*md5\s*\(\s*md5\s*\(\s*md5\s*\(\s*\$\w+\s*\)\s*\)\s*\)/i',
            'label' => 'Üç kez iç içe md5() hashleme — sıradan kodda karşılığı olmayan, bazı webshell ailelerinde görülen bir desen',
        ),
        array(
            'id' => 'GH-120',
            // "Simple PHP Backdoor" ailesi -- ara değişkene atayıp SONRA
            // system() ile çalıştırma, GH-004'ün (doğrudan çağrı) kaçırdığı
            // iki-adımlı varyant.
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/\$cmd\s*=\s*\(?\s*\$_REQUEST\s*\[\s*[\'"]cmd[\'"]\s*\]\s*\)?\s*;.{0,80}system\s*\(\s*\$cmd\s*\)/is',
            'label' => '"Simple Backdoor" ailesi: $_REQUEST[\'cmd\'] ara değişkene atanıp sonra system() ile çalıştırılıyor',
        ),

        // --- 2026-08-19 (devam) -- Wshell_ChineseSpam.yar (Yara-Rules/rules)
        // incelendi. 2 kuralın toplam 7 string'inden 6'sı tek başına çok
        // genel (set_time_limit(0), $_POST[Submit] unquoted -- eski-stil
        // form kodunda son derece yaygın, vb.) -- BİLİNÇLİ olarak atlandı.
        // Sadece 1 gerçekten dar/rastgele-görünümlü desen eklendi.
        // Wshell_fire2013.yar da incelendi ama tek bir malware örneğinin
        // byte-seviyesi imzasıydı (genellenebilir bir teknik değil) --
        // eklenmedi.
        array(
            'id' => 'GH-121',
            'severity' => 'high',
            'type' => 'content',
            'pattern' => '/User-Agent:\s*aQ0O010O/i',
            'label' => 'Bilinen bir Çin kökenli spam-yayma script ailesinin kendi kendini tanıma amaçlı özgün User-Agent dizesi',
        ),

        // --- Yedinci parti (2026-08-28) -- gerçek bir malware korpusuyla
        // (tennc/webshell, izole/webroot-dışı bir kopyada, hiç çalıştırılmadan)
        // ölçüm yapıldıktan sonra kaçan örnekler incelendi. Çoğu (Godzilla
        // ailesi, WAF-atlatma shell'leri) yapısal olarak statik regex'le
        // yakalanamaz -- ama iki dar/yüksek-hassasiyetli desen genellenebilir
        // bulundu, gerçek sitede (9494 dosya, WooCommerce/Perfmatters/RankMath
        // dahil) 0 yanlış-pozitifle test edildi.
        array(
            'id' => 'GH-122',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/base64_decode\s*\(\s*[\'"](YXNzZXJ0|c3lzdGVt|ZXhlYw==|c2hlbGxfZXhlYw==|cGFzc3RocnU=|ZXZhbA==|Y3JlYXRlX2Z1bmN0aW9u|Y2FsbF91c2VyX2Z1bmM=|cG9wZW4=|cHJvY19vcGVu)[\'"]\s*\)/i',
            'label' => 'base64_decode() tek başına bilinen tehlikeli bir fonksiyon adına (assert/system/exec/eval vb.) çözülüyor — antSword tarzı tek-satır webshell\'lerin yaygın kalıbı',
        ),
        array(
            'id' => 'GH-123',
            'severity' => 'critical',
            'type' => 'content',
            'pattern' => '/(array_u(?:diff|intersect)_u?assoc|array_(?:diff|intersect)_ukey|call_user_func(?:_array)?|forward_static_call(?:_array)?|array_walk(?:_recursive)?|usort|uasort|uksort)\s*\([^;]{0,300}[\'"](assert|system|exec|shell_exec|passthru|create_function)[\'"]/is',
            'label' => 'Callback kabul eden bir PHP fonksiyonuna (array_udiff_assoc, call_user_func vb.) tehlikeli bir fonksiyon adı düz metin olarak veriliyor — eval()/assert() yazmadan kod çalıştırma tekniği',
        ),
        // Bahis/spam yönlendirmesinin klasik .htaccess biçimi: yalnız arama
        // motorundan ya da mobilden geleni başka siteye gönderir (site sahibi
        // doğrudan girince fark etmez). 'basename' ile YALNIZ .htaccess'te
        // aranır -- .htaccess yazan eklentilerin PHP kodu bu dizeleri
        // meşru olarak içeriyor. LiteSpeed'in mobil kuralları "RewriteRule .* -"
        // biçiminde (hedef dış adres değil), eşleşmez.
        array(
            'id' => 'GH-124',
            'severity' => 'critical',
            'type' => 'content',
            'basename' => '.htaccess',
            'pattern' => '/RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}[^\n]*(google|bing|yandex|yahoo|duckduckgo|android|iphone|mobile)[^\n]*\n(?:[ \t]*RewriteCond[^\n]*\n)*[ \t]*RewriteRule\s+\S+\s+https?:\/\//i',
            'label' => '.htaccess: arama motorundan ya da mobilden gelen ziyaretçileri başka bir siteye yönlendiren kural (bahis/spam yönlendirmesinin klasik biçimi)',
        ),
        array(
            'id' => 'GH-125',
            'severity' => 'high',
            'type' => 'content',
            'basename' => '.htaccess',
            'pattern' => '/^[ \t]*ErrorDocument\s+(400|403|404|500)\s+https?:\/\//im',
            'label' => '.htaccess: hata sayfası başka bir siteye yönlendiriliyor (kırık adreslere gelen trafiği dışarı aktarma deseni)',
        ),
        // --- JavaScript dosyaları ('exts' => js): tema/eklenti .js'ine eklenen
        // yönlendirme ve gizlenmiş kod. Dar tutuldu: wordpress.org özetini
        // tutan eklenti dosyaları ve çekirdek zaten bu taramaya girmiyor.
        array(
            'id' => 'GH-JS-001',
            'severity' => 'high',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/\beval\s*\(\s*(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i',
            'label' => 'JS: çözülen gizli metni çalıştıran kod (eval(atob(...)) ve benzeri) — enjekte edilmiş zararlı JS\'in tipik biçimi',
        ),
        array(
            'id' => 'GH-JS-002',
            'severity' => 'high',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){40,}\d{2,3}/',
            'label' => 'JS: karakter kodlarına bölünmüş uzun gizli metin (String.fromCharCode zinciri) — adres ya da kodu taramadan saklama yöntemi',
        ),
        array(
            'id' => 'GH-JS-003',
            'severity' => 'high',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/createElement\s*\(\s*[\'"]script[\'"]\s*\)[\s\S]{0,300}?\.src\s*=\s*(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i',
            'label' => 'JS: adresi gizlenmiş dış script\'i sayfaya ekleyen kod — saldırganın uzaktan kod yüklemesi',
        ),
        array(
            'id' => 'GH-JS-004',
            'severity' => 'critical',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/document\.referrer[\s\S]{0,300}?(?:google|bing|yandex|yahoo|duckduckgo)[\s\S]{0,300}?(?:location(?:\.href)?\s*=(?!=)|location\.replace\s*\(|location\.assign\s*\()/i',
            'label' => 'JS: arama motorundan gelen ziyaretçiyi başka yere yönlendiren kod (bahis/spam yönlendirmesinin klasik biçimi; site sahibi doğrudan girince görmez)',
        ),
        array(
            'id' => 'GH-JS-005',
            'severity' => 'high',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/document\.write\s*\(\s*(?:window\.)?(?:unescape|atob|decodeURIComponent|String\.fromCharCode)\s*\(/i',
            'label' => 'JS: gizlenmiş HTML/script\'i sayfaya yazan kod (document.write(unescape(...)))',
        ),
        array(
            'id' => 'GH-JS-006',
            'severity' => 'critical',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/(?:location(?:\.href)?\s*=(?!=)|location\.(?:replace|assign)\s*\(|window\.open\s*\()\s*[\'"`]https?:\/\/[^\'"`\s]*(?:bahis|casino|kumar|bet[0-9]|betting|slot|deneme-?bonus|bonus-?veren)/i',
            'label' => 'JS: ziyaretçiyi bahis/casino sitesine yönlendiren kod',
        ),
        array(
            'id' => 'GH-JS-007',
            'severity' => 'high',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/(?:\beval|\bFunction|setTimeout|setInterval)\s*\(\s*[\'"](?:\\\\x[0-9a-f]{2}){30,}/i',
            'label' => 'JS: hex kodlu uzun metni kod olarak çalıştıran ifade — gizlenmiş zararlı JS',
        ),
        array(
            'id' => 'GH-JS-008',
            'severity' => 'high',
            'type' => 'content',
            'exts' => array('js'),
            'pattern' => '/(?:coinhive(?:\.min)?\.js|CoinHive\.(?:Anonymous|User)|coin-hive\.com|cryptoloot|webminepool|crypto-loot\.com|minero\.cc)/i',
            'label' => 'JS: ziyaretçinin işlemcisiyle kripto para kazan kod (tarayıcı madencisi)',
        ),
    );
}
