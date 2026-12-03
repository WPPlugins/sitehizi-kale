<?php
/**
 * Resim kılığındaki PHP: saldırganlar zararlı kodu .ico/.jpg/.png gibi
 * uzantılarla saklar (sunucu çalıştırmaz, tarayıcılar PHP aramaz) ve bir PHP
 * dosyasından include eder; ya da gerçek bir GIF/JPEG başlığının arkasına
 * PHP gömer (polyglot). Bu dosyalar kural taramasına hiç girmiyordu.
 *
 * Yanlış alarm koruması: ikili resim verisinde "<?=" gibi kısa diziler
 * tesadüfen geçebilir; bu yüzden PHP etiketi tek başına yetmez, yakınında
 * çalıştırma/girdi ifadesi (eval, base64_decode, $_POST...) aranır.
 * SVG ayrıca: içinde <script> ya da on...= olay işleyicisi (XSS).
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_IMAGE_SCAN_EXTS', array('jpg', 'jpeg', 'png', 'gif', 'bmp', 'ico', 'webp', 'svg'));
define('GHKALE_IMAGE_SCAN_FULL_BYTES', 2 * MB_IN_BYTES);
define('GHKALE_IMAGE_SCAN_EDGE_BYTES', 256 * KB_IN_BYTES);

function ghkale_image_scan_is_image($abs_path) {
    return in_array(strtolower(pathinfo($abs_path, PATHINFO_EXTENSION)), GHKALE_IMAGE_SCAN_EXTS, true);
}

/** Büyük dosyada baş ve son kısım okunur (gömülü kod genelde başta ya da sonda). */
function ghkale_image_scan_read($abs_path) {
    $size = (int) @filesize($abs_path);
    if ($size <= GHKALE_IMAGE_SCAN_FULL_BYTES) {
        return (string) @file_get_contents($abs_path);
    }
    $h = @fopen($abs_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    if (!$h) {
        return '';
    }
    $head = (string) fread($h, GHKALE_IMAGE_SCAN_EDGE_BYTES); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    fseek($h, -GHKALE_IMAGE_SCAN_EDGE_BYTES, SEEK_END);
    $tail = (string) fread($h, GHKALE_IMAGE_SCAN_EDGE_BYTES); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    fclose($h); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    return $head . "\n" . $tail;
}

/** Bulgu varsa array(kural, eşleşen parça), yoksa null. */
function ghkale_image_scan_check($abs_path) {
    $c = ghkale_image_scan_read($abs_path);
    if ($c === '') {
        return null;
    }
    $exec = '(?:eval|assert|base64_decode|gzinflate|gzuncompress|str_rot13|system|exec|passthru|shell_exec|popen|proc_open|create_function|file_put_contents|move_uploaded_file|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES))\s*[\[(]';
    if (preg_match('/<\?(?:php\b|=)[\s\S]{0,2000}?' . $exec . '/i', $c, $m)) {
        return array(array('id' => 'GH-IMG-001', 'severity' => 'critical',
            'label' => 'Resim dosyasının içinde çalıştırılabilir PHP kodu — zararlı kodu resim kılığında saklama yöntemi (genelde başka bir PHP dosyası bunu include eder)'),
            mb_substr(preg_replace('/[^\x20-\x7E]+/', ' ', $m[0]), 0, 200));
    }
    $ext = strtolower(pathinfo($abs_path, PATHINFO_EXTENSION));
    if ($ext === 'svg' && preg_match('/<script\b|\son[a-z]+\s*=\s*["\']|javascript:/i', $c, $m)) {
        return array(array('id' => 'GH-IMG-002', 'severity' => 'medium',
            'label' => 'SVG resminin içinde JavaScript — sayfada gösterilince kod çalıştırabilir (yüklenen SVG\'lerle yapılan saldırı biçimi)'),
            mb_substr($m[0], 0, 120));
    }
    return null;
}
