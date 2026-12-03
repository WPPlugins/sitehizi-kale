<?php
/**
 * "Bu dosya ne?" -- 1. adım: yapay zekâsız KESİN analiz.
 *
 * Bir tarama bulgusunun dosyasından, uydurulması mümkün olmayan gerçekleri
 * çıkarır: dosyanın sitedeki yeri ve sahibi (eklenti/tema/çekirdek/yükleme
 * klasörü), wordpress.org orijinaliyle karşılaştırma, son değişme zamanı,
 * gizleme katmanları ve çözülmüş içerik, çağrılan tehlikeli fonksiyonlar,
 * dışarıya giden adresler. Ekranda "Kesin" kutusu bunu gösterir; 2. adımda
 * yapay zekâya da bu özet + dosya gider ve "hard" sinyaller yapay zekânın
 * vereceği seviyeyi aşağı çekmesini engeller.
 *
 * GÜVENLİK: Gizlenmiş kod hiçbir koşulda ÇALIŞTIRILMAZ. Yalnız saf çözme
 * fonksiyonları (base64_decode, gzinflate, str_rot13...) bir dize üstünde
 * uygulanır; her katman 1 MB ile sınırlı (sıkıştırma bombası), en fazla 6
 * katman. Ekrana çıkan adresler etkisizleştirilir (hxxps, [.]).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_EXPLAIN_MAX_LAYERS', 6);
define('GHKALE_EXPLAIN_LAYER_MAX_BYTES', MB_IN_BYTES);

/** Tehlikeli fonksiyonlar: anahtar = ad, değer = Türkçe kısa anlamı. */
function ghkale_explain_dangerous_functions() {
    return array(
        'eval' => 'metni kod olarak çalıştırır',
        'assert' => 'metni kod olarak çalıştırabilir',
        'create_function' => 'metinden kod üretir',
        'system' => 'sunucuda komut çalıştırır',
        'exec' => 'sunucuda komut çalıştırır',
        'shell_exec' => 'sunucuda komut çalıştırır',
        'passthru' => 'sunucuda komut çalıştırır',
        'popen' => 'sunucuda komut çalıştırır',
        'proc_open' => 'sunucuda komut çalıştırır',
        'pcntl_exec' => 'sunucuda komut çalıştırır',
        'file_put_contents' => 'diske dosya yazar',
        'fwrite' => 'diske dosya yazar',
        'move_uploaded_file' => 'yüklenen dosyayı yerine koyar',
        'curl_exec' => 'dış adrese bağlanır',
        'fsockopen' => 'dış adrese bağlanır',
        'stream_socket_client' => 'dış adrese bağlanır',
        'mail' => 'e-posta gönderir',
        'unlink' => 'dosya siler',
        'chmod' => 'dosya izinlerini değiştirir',
        'ini_set' => 'PHP ayarını değiştirir',
        'set_time_limit' => 'çalışma süresi sınırını kaldırır',
        'error_reporting' => 'hata mesajlarını gizleyebilir',
    );
}

/** Bu fonksiyonlardan biri ÇÖZÜLMÜŞ (gizlenmiş) katmanda geçiyorsa sinyal kesindir. */
function ghkale_explain_exec_functions() {
    return array('eval', 'assert', 'create_function', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec');
}

function ghkale_explain_decoders() {
    return array('base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'strrev', 'hex2bin', 'urldecode', 'rawurldecode', 'convert_uudecode');
}

/** Tek bir çözme fonksiyonunu SAF olarak uygular. Başarısızsa null. */
function ghkale_explain_apply_decoder($fn, $data) {
    switch ($fn) {
        case 'base64_decode':
            $r = base64_decode(preg_replace('/\s+/', '', $data), true);
            break;
        case 'gzinflate':
            $r = @gzinflate($data, GHKALE_EXPLAIN_LAYER_MAX_BYTES);
            break;
        case 'gzuncompress':
            $r = @gzuncompress($data, GHKALE_EXPLAIN_LAYER_MAX_BYTES);
            break;
        case 'gzdecode':
            $r = @gzdecode($data, GHKALE_EXPLAIN_LAYER_MAX_BYTES);
            break;
        case 'str_rot13':
            // ROT13'ü elle çöz: yalnız gösterim için harf kaydırma, kod çalıştırılmaz.
            $r = strtr($data, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', 'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm');
            break;
        case 'strrev':
            $r = strrev($data);
            break;
        case 'hex2bin':
            $r = ctype_xdigit($data) && strlen($data) % 2 === 0 ? @hex2bin($data) : false;
            break;
        case 'urldecode':
            $r = urldecode($data);
            break;
        case 'rawurldecode':
            $r = rawurldecode($data);
            break;
        case 'convert_uudecode':
            $r = @convert_uudecode($data);
            break;
        default:
            $r = false;
    }
    if (!is_string($r) || $r === '' || strlen($r) > GHKALE_EXPLAIN_LAYER_MAX_BYTES) {
        return null;
    }
    return $r;
}

/**
 * Metinde "decoder(decoder('...'))" ya da "decoder($degisken)" zincirlerini
 * bulup içten dışa çözer. Dönüş: en uzun başarılı zincirin katmanları
 * array(array('chain' => 'base64 → gzinflate', 'out' => '...')) ya da boş dizi.
 */
function ghkale_explain_decode_once($text) {
    $names = implode('|', ghkale_explain_decoders());
    $best = null;
    // 1) Doğrudan dize: gzinflate(base64_decode('...'))
    if (preg_match_all('/((?:\b(?:' . $names . ')\s*\(\s*)+)([\'"])([^\'"]{16,})\2/s', $text, $mm, PREG_SET_ORDER)) {
        foreach ($mm as $m) {
            $best = ghkale_explain_pick_best($best, $m[1], $m[3]);
        }
    }
    // 2) Değişken üzerinden: $x = '...'; eval(gzinflate(base64_decode($x)));
    if (preg_match_all('/((?:\b(?:' . $names . ')\s*\(\s*)+)\$([A-Za-z_][A-Za-z0-9_]*)\s*\)/', $text, $mm, PREG_SET_ORDER)) {
        foreach ($mm as $m) {
            if (preg_match('/\$' . preg_quote($m[2], '/') . '\s*=\s*([\'"])([^\'"]{16,})\1/s', $text, $am)) {
                $best = ghkale_explain_pick_best($best, $m[1], $am[2]);
            }
        }
    }
    return $best;
}

function ghkale_explain_pick_best($best, $chain_src, $literal) {
    preg_match_all('/\b(' . implode('|', ghkale_explain_decoders()) . ')\b/', $chain_src, $fm);
    $fns = array_reverse($fm[1]); // içten dışa
    $data = $literal;
    foreach ($fns as $fn) {
        $data = ghkale_explain_apply_decoder($fn, $data);
        if ($data === null) {
            return $best;
        }
    }
    $cand = array('chain' => $fns, 'out' => $data);
    if (!$best || strlen($literal) > ($best['in_len'] ?? 0)) {
        $cand['in_len'] = strlen($literal);
        return $cand;
    }
    return $best;
}

/** Katman katman çözer (çıktı yine gizlenmiş kod içerebilir). */
function ghkale_explain_unwrap($content) {
    $layers = array();
    $text = $content;
    for ($i = 0; $i < GHKALE_EXPLAIN_MAX_LAYERS; $i++) {
        $r = ghkale_explain_decode_once($text);
        if (!$r || $r['out'] === $text) {
            break;
        }
        $layers[] = array('chain' => $r['chain'], 'out' => $r['out']);
        $text = $r['out'];
    }
    return $layers;
}

/** Metindeki tehlikeli fonksiyon çağrıları (ad => kaç kez). */
function ghkale_explain_find_functions($text) {
    $found = array();
    foreach (array_keys(ghkale_explain_dangerous_functions()) as $fn) {
        // ->exec( ya da ::exec( gibi yöntem çağrıları (PDO::exec, $db->exec) sayılmaz.
        if (preg_match_all('/(?<![\w$>:\\\\])' . preg_quote($fn, '/') . '\s*\(/i', $text, $m)) {
            $found[$fn] = count($m[0]);
        }
    }
    return $found;
}

function ghkale_explain_find_superglobals($text) {
    preg_match_all('/\$_(POST|GET|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*[\'"](HTTP_[A-Z_]+)/', $text, $m, PREG_SET_ORDER);
    $out = array();
    foreach ($m as $x) {
        $out[] = !empty($x[2]) ? "\$_SERVER['" . $x[2] . "']" : '$_' . $x[1];
    }
    return array_values(array_unique($out));
}

/** Dosyada ve çözülmüş katmanlarda geçen dış adresler (alan adı başına bir örnek). */
function ghkale_explain_find_urls($text) {
    preg_match_all('~\b(?:https?|ftp)://([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?[^\s\'"<>)\\\\]*~i', $text, $m, PREG_SET_ORDER);
    $out = array();
    $self = wp_parse_url(home_url(), PHP_URL_HOST);
    foreach ($m as $u) {
        $host = strtolower($u[1]);
        if ($host === $self || isset($out[$host])) {
            continue;
        }
        $out[$host] = substr($u[0], 0, 120);
        if (count($out) >= 8) {
            break;
        }
    }
    return $out;
}

/** Ekranda tıklanamaz/kopyalanınca çalışmaz hale getirir: yalnız adreslerin şeması ve alan adındaki noktalar. */
function ghkale_explain_defang($s) {
    // Tek başına alan adı (ör. URL listesinin anahtarı)
    if (preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/i', $s)) {
        return str_replace('.', '[.]', $s);
    }
    return preg_replace_callback('~\b(https?|ftp)://([a-z0-9.-]+)~i', function ($m) {
        return str_replace('t', 'x', strtolower($m[1])) . '://' . str_replace('.', '[.]', $m[2]);
    }, $s);
}

/**
 * Dosyanın sitedeki yeri. Dönüş: kind (core|plugin|theme|uploads|mu|root|other),
 * label (Türkçe), verify (wordpress.org karşılaştırma sonucu ya da null).
 */
function ghkale_explain_location($relative, $abs) {
    $loc = array('kind' => 'other', 'label' => 'Site dosyası', 'verify' => null);
    $crel = ghkale_canon_rel($relative); // eklenti/tema/uploads desenleri için
    if (preg_match('~^(wp-admin|wp-includes)/~', $relative) || preg_match('~^wp-[a-z-]+\.php$~', $relative) || $relative === 'index.php' || $relative === 'xmlrpc.php') {
        $loc['kind'] = 'core';
        $loc['label'] = 'WordPress çekirdek klasörü';
        $sums = function_exists('ghkale_scan_get_core_checksums') ? ghkale_scan_get_core_checksums() : null;
        if (is_array($sums)) {
            if (!isset($sums[$relative])) {
                $loc['verify'] = 'WordPress\'in orijinal dosyaları arasında bu dosya yok';
            } else {
                $loc['verify'] = ghkale_scan_core_file_matches($relative, $sums) ? 'wordpress.org orijinaliyle birebir aynı' : 'wordpress.org orijinalinden farklı';
            }
        }
        return $loc;
    }
    if (preg_match('~^wp-content/plugins/([^/]+)/(.+)$~', $crel, $m)) {
        $loc['kind'] = 'plugin';
        $versions = ghkale_plugin_checksums_versions();
        if (isset($versions[$m[1]])) {
            $v = $versions[$m[1]];
            $loc['label'] = $v['name'] . ' ' . $v['version'] . ' eklentisinin klasörü';
            $map = ghkale_plugin_checksums_get($m[1], $v['version']);
            if ($map === false) {
                $loc['verify'] = 'wordpress.org\'da orijinali yok (ücretli ya da özel eklenti), karşılaştırılamadı';
            } elseif (is_array($map)) {
                if (!isset($map[$m[2]])) {
                    $loc['verify'] = 'eklentinin orijinal dosyaları arasında bu dosya YOK';
                } else {
                    $loc['verify'] = ghkale_plugin_checksums_md5_ok($map[$m[2]], (string) @md5_file($abs)) ? 'wordpress.org orijinaliyle birebir aynı' : 'wordpress.org orijinalinden FARKLI';
                }
            }
        } else {
            $loc['label'] = 'Kurulu eklentiler listesinde olmayan bir klasör (' . $m[1] . ')';
        }
        return $loc;
    }
    if (preg_match('~^wp-content/themes/([^/]+)/~', $crel, $m)) {
        $loc['kind'] = 'theme';
        $t = wp_get_theme($m[1]);
        $loc['label'] = $t->exists() ? $t->get('Name') . ' ' . $t->get('Version') . ' temasının klasörü' : 'Kurulu temalar listesinde olmayan bir klasör (' . $m[1] . ')';
        return $loc;
    }
    if (strpos($crel, 'wp-content/uploads/') === 0) {
        $known = function_exists('ghkale_scan_known_source_note') ? ghkale_scan_known_source_note($relative) : null;
        $loc['kind'] = 'uploads';
        $loc['label'] = $known ? $known['title'] . ' (yükleme klasöründe)' : 'Yükleme klasörü (resimler için; burada PHP dosyası normalde bulunmaz)';
        return $loc;
    }
    if (strpos($crel, 'wp-content/mu-plugins/') === 0) {
        $loc['kind'] = 'mu';
        $loc['label'] = 'Zorunlu eklentiler klasörü (her sayfada kendiliğinden çalışır, eklenti listesinde görünmez)';
        return $loc;
    }
    if (strpos($relative, '/') === false) {
        $loc['kind'] = 'root';
        $loc['label'] = 'Site kök klasörü (WordPress\'in kendi dosyalarından değil)';
    }
    return $loc;
}

/**
 * Kesin sinyaller: yapay zekâ bunlardan biri varken "normal kod" diyemez
 * (2. adımda seviye kodla kilitlenir). Yanlış alarm burada pahalı: tüm
 * gerçek eklenti/tema/çekirdek dosyalarında sıfıra yakın tutulmalı.
 */
function ghkale_explain_hard_signals($content, $decoded_all, $fn_decoded, $loc, $relative) {
    $hard = array();
    // Kale'nin kendi kural dosyaları saldırı kalıplarını metin olarak içerir.
    if (strpos(ghkale_canon_rel($relative), 'wp-content/plugins/' . basename(ghkale_self_dir()) . '/') === 0) {
        return $hard;
    }
    $exec_hidden = array_values(array_intersect(array_keys($fn_decoded), ghkale_explain_exec_functions()));
    if ($exec_hidden) {
        $hard[] = 'Gizlenmiş katmanın içinde kod/komut çalıştıran çağrı var: ' . implode(', ', $exec_hidden);
    }
    if ($loc['kind'] === 'uploads' && preg_match('~\.(php\d?|phtml|phar)$~i', $relative) && !(function_exists('ghkale_scan_known_source_note') && ghkale_scan_known_source_note($relative))) {
        $hard[] = 'Resim yükleme klasöründe çalıştırılabilir PHP dosyası';
    }
    if (preg_match('/\b(eval|assert|system|exec|shell_exec|passthru)\s*\(\s*[^;]{0,80}\$_(POST|GET|REQUEST|COOKIE)/i', $content . "\n" . $decoded_all)) {
        $hard[] = 'Ziyaretçiden gelen veri doğrudan kod/komut olarak çalıştırılıyor';
    }
    return $hard;
}

/**
 * Ana giriş: bir bulgu satırından (findings tablosu) kesin gerçekler.
 * Dosya değişmedikçe sonuç 1 gün önbellekte (dosya özeti anahtarın parçası).
 * Dosya yoksa/okunamıyorsa null.
 */
function ghkale_explain_facts($finding) {
    $relative = (string) $finding['file_path'];
    if (strpos($finding['source'], 'db') === 0 || $relative === '' || strpos($relative, '#') !== false) {
        return null; // veritabanı bulgusu: dosya yok
    }
    $abs = ghkale_abs_path($relative);
    if (!is_file($abs) || !is_readable($abs)) {
        return null;
    }
    $size = (int) filesize($abs);
    $md5 = (string) @md5_file($abs);
    $key = 'ghkale_expl_' . md5(GHKALE_SHIELD_VERSION . '|' . $relative . '|' . $md5);
    $cached = get_transient($key);
    if (is_array($cached)) {
        return $cached;
    }
    $content = $size <= GHKALE_SCAN_MAX_FILE_BYTES ? (string) ghkale_scan_read_file($abs) : '';

    $layers = ghkale_explain_unwrap($content);
    $decoded_all = implode("\n", array_map(function ($l) { return $l['out']; }, $layers));
    $final = $layers ? end($layers)['out'] : '';

    $fn_plain = ghkale_explain_find_functions($content);
    $fn_decoded = $decoded_all !== '' ? ghkale_explain_find_functions($decoded_all) : array();
    $loc = ghkale_explain_location($relative, $abs);

    $hard = ghkale_explain_hard_signals($content, $decoded_all, $fn_decoded, $loc, $relative);
    $sg = ghkale_explain_find_superglobals($content . "\n" . $decoded_all);

    $urls = ghkale_explain_find_urls($content . "\n" . $decoded_all);
    $facts = array(
        'path' => $relative,
        'size' => $size,
        'md5' => $md5,
        'mtime' => (int) @filemtime($abs),
        'location' => $loc,
        'layers' => array_map(function ($l) { return implode(' → ', $l['chain']); }, $layers),
        'decoded_excerpt' => $final !== '' ? ghkale_explain_excerpt($final) : '',
        'functions' => $fn_plain,
        'functions_hidden' => $fn_decoded,
        'superglobals' => $sg,
        'urls' => $urls,
        'hard' => $hard,
    );
    set_transient($key, $facts, DAY_IN_SECONDS);
    return $facts;
}

/** Çözülmüş içeriğin ilk 12 satırı; adresler etkisiz, yazdırılamayan baytlar temizlenmiş. */
function ghkale_explain_excerpt($text) {
    if (!mb_check_encoding($text, 'UTF-8') || preg_match('/[\x00-\x08\x0E-\x1F]/', substr($text, 0, 2000))) {
        return '(çözülen içerik okunabilir metin değil, ' . number_format_i18n(strlen($text)) . ' bayt)';
    }
    $lines = array_slice(preg_split('/\r\n|\r|\n/', trim($text)), 0, 12);
    $lines = array_map(function ($l) { return mb_substr($l, 0, 160); }, $lines);
    return ghkale_explain_defang(implode("\n", $lines));
}

/** Teknik ayrıntı bölümüne eklenen "Dosyadan çıkarılanlar" satırları. */
function ghkale_explain_render_facts($finding) {
    $f = ghkale_explain_facts($finding);
    if (!$f) {
        return;
    }
    $danger = ghkale_explain_dangerous_functions();
    $fmt_fns = function ($list) use ($danger) {
        $out = array();
        foreach ($list as $fn => $n) {
            $out[] = $fn . ' (' . $danger[$fn] . ')';
        }
        return implode(', ', $out);
    };
    ?>
    <dt>Konum</dt><dd style="font-family:var(--gh-font-ui)"><?php echo esc_html($f['location']['label']); ?><?php if ($f['location']['verify']): ?> · <?php echo esc_html($f['location']['verify']); ?><?php endif; ?></dd>
    <dt>Son değişme</dt><dd style="font-family:var(--gh-font-ui)"><?php echo esc_html($f['mtime'] ? wp_date('d.m.Y H:i', $f['mtime']) : '?'); ?> · <?php echo esc_html(size_format($f['size'])); ?></dd>
    <?php $steps = $f['layers'] ? count(explode(' → ', implode(' → ', $f['layers']))) : 0; ?>
    <dt>Gizleme</dt><dd style="font-family:var(--gh-font-ui)"><?php echo $steps ? esc_html($steps . ' adımda gizlenmiş: ' . implode(' → ', $f['layers'])) : 'Yok'; ?></dd>
    <?php if ($f['functions_hidden']): ?><dt>Gizli katmanda</dt><dd><?php echo esc_html($fmt_fns($f['functions_hidden'])); ?></dd><?php endif; ?>
    <?php if ($f['functions']): ?><dt>Çağrılar</dt><dd><?php echo esc_html($fmt_fns($f['functions'])); ?></dd><?php endif; ?>
    <?php if ($f['superglobals']): ?><dt>Ziyaretçi verisi</dt><dd><?php echo esc_html(implode(', ', $f['superglobals'])); ?></dd><?php endif; ?>
    <?php if ($f['urls']): ?><dt>Dış adresler</dt><dd><?php echo esc_html(implode('  ', array_map('ghkale_explain_defang', array_keys($f['urls'])))); ?></dd><?php endif; ?>
    <?php if ($f['hard']): ?><dt>Kesin işaret</dt><dd style="font-family:var(--gh-font-ui);color:var(--gh-danger-ink)"><?php echo esc_html(implode(' · ', $f['hard'])); ?></dd><?php endif; ?>
    <?php if ($f['decoded_excerpt'] !== ''): ?><dt>Çözülmüş içerik</dt><dd><pre style="margin:0;white-space:pre-wrap;font-size:.74rem;background:var(--gh-muted-bg);padding:.5rem .6rem;border-radius:6px"><?php echo esc_html($f['decoded_excerpt']); ?></pre></dd><?php endif; ?>
    <?php
}
