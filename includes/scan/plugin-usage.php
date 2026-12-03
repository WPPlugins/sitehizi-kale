<?php
/**
 * "Bu eklenti sitede nerede kullanılıyor?" -- silinmesi önerilen
 * (Sağlık H-32: kaldırılmış / bakımı bırakılmış) eklentiler için.
 *
 * Amaç: "eklentiyi sildik, teklif formu gitti" olmasın. Eklentinin
 * sitede izi aranır:
 *  - Kısa kodları ve blokları: eklenti dosyalarındaki add_shortcode() /
 *    register_block_type() / block.json'dan; etkinse kayıtlı kısa kodların
 *    hangi dosyadan geldiğine de bakılır.
 *  - Yazı/sayfa/özel içerik gövdeleri (taslak ve gizliler dahil),
 *    Elementor sayfa verisi, blok ve metin widget'ları.
 *  - Etkinse: widget'ları (kenar çubuklarında) ve Elementor öğeleri.
 * Bulunamaması "silmek güvenli" demek DEĞİL: ödeme, e-posta, zamanlanmış
 * görev gibi arka planda çalışan işlevler içerikte iz bırakmaz. Metinler
 * bunu açıkça söyler.
 *
 * Tarama günlük görevde, yalnız işaretli eklentiler için yapılır; sonuç
 * GHKALE_PU_OPTION'da saklanır. Yönetim ekranları yalnız sonucu okur.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_PU_OPTION', 'ghkale_plugin_usage');
define('GHKALE_PU_MAX_FILES', 3000);
define('GHKALE_PU_MAX_TAGS', 40);

/** Eklentinin kısa kod, blok ad alanı, widget ve Elementor öğe işaretleri. */
function ghkale_pu_markers($file) {
    if (!function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $path = WP_PLUGIN_DIR . '/' . $file;
    $dir = dirname($file) === '.' ? null : WP_PLUGIN_DIR . '/' . dirname($file);
    $root = $dir ?: $path;
    $sc = array();
    $ns = array();
    $file_widgets = array();
    $file_el = array();

    $files = array();
    if ($dir && is_dir($dir)) {
        try {
            $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (count($files) >= GHKALE_PU_MAX_FILES) {
                    break;
                }
                $p = $f->getPathname();
                if (strpos($p, '/node_modules/') !== false || $f->getSize() > 2097152) {
                    continue;
                }
                $ext = strtolower($f->getExtension());
                if ($ext === 'php' || $f->getFilename() === 'block.json') {
                    $files[] = $p;
                }
            }
        } catch (Exception $e) {
            // okunamayan klasör: bulunanlarla devam
        }
    } elseif (is_file($path)) {
        $files[] = $path;
    }
    foreach ($files as $p) {
        $src = (string) @file_get_contents($p);
        if ($src === '') {
            continue;
        }
        if (substr($p, -10) === 'block.json') {
            $j = json_decode($src, true);
            if (is_array($j) && !empty($j['name']) && strpos($j['name'], '/') !== false) {
                $ns[strtok($j['name'], '/')] = true;
            }
            continue;
        }
        if (preg_match_all('/add_shortcode\(\s*[\'"]([A-Za-z0-9_-]+)[\'"]/', $src, $m)) {
            foreach ($m[1] as $t) {
                $sc[$t] = true;
            }
        }
        if (preg_match_all('/register_block_type(?:_from_metadata)?\(\s*[\'"]([a-z0-9-]+)\/[a-z0-9-]+[\'"]/', $src, $m)) {
            foreach ($m[1] as $t) {
                $ns[$t] = true;
            }
        }
        // Kapalı eklentide widget ve Elementor öğeleri kayıtlı değildir; adlarını dosyadan okuruz.
        if (stripos($src, 'WP_Widget') !== false && preg_match_all('/parent::__construct\(\s*[\'"]([A-Za-z0-9_-]+)[\'"]\s*,\s*(?:(?:esc_html_)?__\(\s*)?[\'"]([^\'"]+)[\'"]/', $src, $m, PREG_SET_ORDER)) {
            foreach ($m as $x) {
                $file_widgets[$x[1]] = $x[2];
            }
        }
        // parent::__construct(false, ...) → WordPress kimliği sınıf adından türetir.
        if (preg_match('/class\s+(\w+)\s+extends\s+\\\\?WP_Widget\b/', $src, $cm)
            && preg_match('/parent::__construct\(\s*(?:false|\'\'|"")\s*,\s*(?:(?:esc_html_)?__\(\s*)?[\'"]([^\'"]+)[\'"]/', $src, $nm)) {
            $file_widgets[strtolower($cm[1])] = $nm[1];
        }
        if (strpos($src, 'Widget_Base') !== false && preg_match_all('/function\s+get_name\s*\(\s*\)\s*(?::\s*string\s*)?\{\s*return\s+[\'"]([A-Za-z0-9_-]+)[\'"]/', $src, $m)) {
            foreach ($m[1] as $t) {
                $file_el[$t] = true;
            }
        }
    }

    $in_root = function ($f) use ($root) {
        return $f && strpos(wp_normalize_path($f), wp_normalize_path($root)) === 0;
    };
    $file_of = function ($cb) {
        try {
            if (is_string($cb) && function_exists($cb)) {
                return (new ReflectionFunction($cb))->getFileName();
            }
            if (is_array($cb) && isset($cb[0], $cb[1])) {
                return (new ReflectionClass(is_object($cb[0]) ? get_class($cb[0]) : $cb[0]))->getFileName();
            }
            if ($cb instanceof Closure) {
                return (new ReflectionFunction($cb))->getFileName();
            }
        } catch (Exception $e) {
            return null;
        }
        return null;
    };

    $active = is_plugin_active($file);
    $widgets = $file_widgets;
    $el = $file_el;
    if ($active) {
        global $shortcode_tags, $wp_widget_factory;
        foreach ((array) $shortcode_tags as $tag => $cb) {
            if ($in_root($file_of($cb))) {
                $sc[$tag] = true;
            }
        }
        if ($wp_widget_factory && !empty($wp_widget_factory->widgets)) {
            foreach ($wp_widget_factory->widgets as $w) {
                if ($in_root((new ReflectionClass($w))->getFileName())) {
                    $widgets[$w->id_base] = $w->name;
                }
            }
        }
        if (class_exists('\Elementor\Plugin') && isset(\Elementor\Plugin::instance()->widgets_manager)) {
            try {
                foreach ((array) \Elementor\Plugin::instance()->widgets_manager->get_widget_types() as $name => $w) {
                    if ($in_root((new ReflectionClass($w))->getFileName())) {
                        $el[$name] = true;
                    }
                }
            } catch (Throwable $e) {
                // Elementor sürüm farkı: öğe denetimi atlanır
            }
        }
    }
    unset($ns['core']);
    return array(
        'shortcodes' => array_slice(array_keys($sc), 0, GHKALE_PU_MAX_TAGS),
        'blocks'     => array_slice(array_keys($ns), 0, 10),
        'widgets'    => $widgets,
        'elementor'  => array_slice(array_keys($el), 0, GHKALE_PU_MAX_TAGS),
        'active'     => $active,
    );
}

/** Metinde eklentinin kısa kodu ya da bloğu geçiyor mu. */
function ghkale_pu_text_hits($text, $mk) {
    $text = (string) $text;
    foreach ($mk['shortcodes'] as $t) {
        if (preg_match('/\[' . preg_quote($t, '/') . '[\s\]\/]/', $text)) {
            return true;
        }
    }
    foreach ($mk['blocks'] as $n) {
        if (strpos($text, '<!-- wp:' . $n . '/') !== false) {
            return true;
        }
    }
    return false;
}

/** İşaretlerin sitedeki karşılığı. */
function ghkale_pu_scan($file) {
    global $wpdb;
    $mk = ghkale_pu_markers($file);
    $posts = array();
    $likes = array();
    foreach ($mk['shortcodes'] as $t) {
        $likes[] = $wpdb->prepare('post_content LIKE %s', '%[' . $wpdb->esc_like($t) . '%');
    }
    foreach ($mk['blocks'] as $n) {
        $likes[] = $wpdb->prepare('post_content LIKE %s', '%<!-- wp:' . $wpdb->esc_like($n) . '/%');
    }
    if ($likes) {
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- parçalar yukarıda prepare edildi
        $rows = $wpdb->get_results("SELECT ID, post_content FROM {$wpdb->posts} WHERE post_type NOT IN ('revision','nav_menu_item') AND post_status IN ('publish','draft','private','future','pending') AND (" . implode(' OR ', $likes) . ') LIMIT 300');
        foreach ((array) $rows as $r) {
            if (ghkale_pu_text_hits($r->post_content, $mk)) {
                $posts[(int) $r->ID] = true;
            }
        }
    }
    // Elementor: kısa kod öğesi içindeki kısa kodlar ve eklentinin kendi öğeleri.
    $el_like = array();
    foreach ($mk['shortcodes'] as $t) {
        $el_like[] = $wpdb->prepare('meta_value LIKE %s', '%[' . $wpdb->esc_like($t) . '%');
    }
    foreach ($mk['elementor'] as $n) {
        $el_like[] = $wpdb->prepare('meta_value LIKE %s', '%"widgetType":"' . $wpdb->esc_like($n) . '"%');
    }
    if ($el_like) {
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $ids = $wpdb->get_col("SELECT pm.post_id FROM {$wpdb->postmeta} pm JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE pm.meta_key = '_elementor_data' AND p.post_type <> 'revision' AND p.post_status IN ('publish','draft','private','future','pending') AND (" . implode(' OR ', $el_like) . ') LIMIT 300');
        foreach ((array) $ids as $id) {
            $posts[(int) $id] = true;
        }
    }
    // Widget'lar: blok/metin/HTML widget içerikleri ve (etkinse) eklentinin kendi widget'ları.
    $widget_hits = array();
    foreach (array('widget_block' => 'content', 'widget_text' => 'text', 'widget_custom_html' => 'content') as $opt => $key) {
        foreach ((array) get_option($opt, array()) as $w) {
            if (is_array($w) && isset($w[$key]) && ghkale_pu_text_hits($w[$key], $mk)) {
                $widget_hits['içerik'] = 'İçinde kısa kodu ya da bloğu olan widget';
            }
        }
    }
    if ($mk['widgets']) {
        foreach ((array) get_option('sidebars_widgets', array()) as $sb => $list) {
            if ($sb === 'wp_inactive_widgets' || !is_array($list)) {
                continue;
            }
            foreach ($list as $wid) {
                $base = preg_replace('/-\d+$/', '', (string) $wid);
                if (isset($mk['widgets'][$base])) {
                    $widget_hits[$base] = $mk['widgets'][$base];
                }
            }
        }
    }
    $list = array();
    foreach (array_slice(array_keys($posts), 0, 20) as $id) {
        $list[] = array('id' => $id, 'title' => get_the_title($id) ?: ('#' . $id), 'type' => get_post_type($id), 'status' => get_post_status($id));
    }
    return array(
        'at'        => time(),
        'checked'   => (bool) ($mk['shortcodes'] || $mk['blocks'] || $mk['widgets'] || $mk['elementor']),
        'active'    => $mk['active'],
        'posts'     => $list,
        'total'     => count($posts),
        'widgets'   => array_values($widget_hits),
        'markers'   => array('shortcodes' => count($mk['shortcodes']), 'blocks' => count($mk['blocks'])),
    );
}

/** H-32'nin işaretlediği eklentileri tarar; diğerlerinin eski kayıtlarını atar. */
function ghkale_pu_refresh() {
    if (!function_exists('ghkale_pa_findings')) {
        return array();
    }
    $f = ghkale_pa_findings();
    $out = array();
    foreach (array_merge($f['closed'] ?? array(), $f['stale'] ?? array()) as $x) {
        $out[$x['file']] = ghkale_pu_scan($x['file']);
    }
    update_option(GHKALE_PU_OPTION, $out, false);
    return $out;
}

function ghkale_pu_get($file) {
    $all = get_option(GHKALE_PU_OPTION, array());
    return is_array($all) && isset($all[$file]) ? $all[$file] : null;
}

/** Sağlık maddesine eklenecek kısa düz metin. */
function ghkale_pu_summary_text($file) {
    $u = ghkale_pu_get($file);
    if (!$u) {
        return '';
    }
    $places = array();
    foreach (array_slice($u['posts'], 0, 3) as $p) {
        $places[] = '"' . wp_strip_all_tags($p['title']) . '"';
    }
    $more = $u['total'] - count($places);
    if ($more > 0) {
        $places[] = $more . ' içerik daha';
    }
    foreach ($u['widgets'] as $w) {
        $places[] = 'widget: ' . $w;
    }
    if ($places) {
        $s = ' Kullanıldığı yerler: ' . implode(', ', $places) . '. Silmeden önce bu yerlere başka bir çözüm koyun.';
        if (!$u['active']) {
            $s .= ' Eklenti etkin olmadığı için bu sayfalarda kısa kodu düz yazı olarak görünüyor olabilir.';
        }
        return $s;
    }
    return $u['checked']
        ? ' Sayfa, yazı ve widget\'larda izine rastlanmadı; yine de arka planda çalışan bir işlevi olabilir, silmeden önce yedek alın.'
        : ' Sayfalarda izi aranacak bir kısa kodu ya da bloğu yok; arka planda çalışan bir işlevi olabilir, silmeden önce yedek alın.';
}

/** Eklentiler ekranında, işaretli eklentinin satırının altında uyarı (yalnız o ekranda yüklenir). */
add_action('load-plugins.php', function () {
    if (!current_user_can('activate_plugins') || !function_exists('ghkale_pa_findings')) {
        return;
    }
    $f = ghkale_pa_findings();
    if (!$f) {
        return;
    }
    foreach (array_merge($f['closed'], $f['stale']) as $x) {
        add_action('after_plugin_row_' . $x['file'], function ($file, $data, $status) use ($x) {
            ghkale_pu_render_row($x);
        }, 10, 3);
    }
});

function ghkale_pu_render_row($x) {
    global $wp_list_table;
    $cols = $wp_list_table ? $wp_list_table->get_column_count() : 4;
    $u = ghkale_pu_get($x['file']);
    if (isset($x['closed_date'])) {
        $head = 'WordPress.org\'dan ' . ($x['closed_date'] ? date_i18n('j F Y', strtotime($x['closed_date'])) . ' tarihinde ' : '') . ($x['reason'] ? $x['reason'] . ' ' : '') . 'kaldırılmış; kaldırıldığı sürece güncelleme gelmez.';
    } else {
        $head = $x['years'] . ' yıldır güncelleme almıyor (son sürüm ' . date_i18n('F Y', $x['last_updated']) . ').';
    }
    echo '<tr class="plugin-update-tr' . ($x['active'] ? ' active' : '') . '"><td colspan="' . (int) $cols . '" class="plugin-update colspanchange">'
        . '<div class="notice inline notice-warning notice-alt"><p><strong>Kale:</strong> ' . esc_html($head);
    if ($x['tip']) {
        echo ' ' . esc_html($x['tip']);
    }
    echo '</p>';
    if ($u && ($u['posts'] || $u['widgets'])) {
        $links = array();
        foreach ($u['posts'] as $p) {
            $pt = get_post_type_object($p['type']);
            $label = $pt ? $pt->labels->singular_name : $p['type'];
            $edit = get_edit_post_link($p['id']);
            $links[] = ($edit ? '<a href="' . esc_url($edit) . '">' . esc_html($p['title']) . '</a>' : esc_html($p['title'])) . ' <span style="color:#646970">(' . esc_html($label . ($p['status'] !== 'publish' ? ', ' . (array('draft' => 'taslak', 'private' => 'gizli', 'future' => 'zamanlanmış', 'pending' => 'onay bekliyor')[$p['status']] ?? $p['status']) : '')) . ')</span>';
        }
        if ($u['total'] > count($u['posts'])) {
            $links[] = esc_html(($u['total'] - count($u['posts'])) . ' içerik daha');
        }
        foreach ($u['widgets'] as $w) {
            $links[] = '<a href="' . esc_url(admin_url('widgets.php')) . '">' . esc_html('Widget: ' . $w) . '</a>';
        }
        echo '<p><strong>Kullanıldığı yerler:</strong> ' . wp_kses_post(implode(', ', $links)) . '</p>'
            . '<p>Silmeden ya da kapatmadan önce bu yerlere başka bir çözüm koyun; yoksa bu sayfalardaki form, galeri ya da içerik kaybolur.'
            . (!$u['active'] ? ' Eklenti şu an etkin olmadığı için bu sayfalarda kısa kodu düz yazı olarak görünüyor olabilir.' : '') . '</p>';
    } elseif ($u) {
        echo '<p>' . esc_html($u['checked']
            ? 'Sayfa, yazı ve widget\'larda bu eklentinin izine rastlanmadı. Yine de ödeme, e-posta ya da zamanlanmış görev gibi arka planda çalışan bir işlevi olabilir; silmeden önce yedek alın.'
            : 'Bu eklentinin sayfalarda aranacak bir kısa kodu ya da bloğu yok. Arka planda çalışan bir işlevi olabilir; silmeden önce yedek alın.') . '</p>';
    }
    echo '</div></td></tr>';
}
