<?php
/**
 * Yönetici uyarılarını toptan gizleyen eklenti tespiti (Sağlık H-30). 2026-11-14.
 *
 * "Panel sadeleştirme" eklentileri admin_notices kancasını tamamen boşaltıyor
 * (remove_all_actions). O zaman WordPress'in, eklentilerin ve Kale'nin
 * güvenlik uyarıları hiç görünmez. Kale, admin_notices'in en sonuna boş bir
 * işaret çağrısı koyar; sayfa bittiğinde bu çağrı hiç çalışmamışsa uyarılar
 * gizleniyor demektir. Uyarı kancasına sıfırdan önce bağlanan yabancı
 * çağrıların sahibi "olası neden" olarak kaydedilir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_NW_OPT', 'ghkale_notice_watch');

/** Çağrının kaynak kodunda uyarı kancasını boşaltan satır var mı. */
function ghkale_nw_body_clears($cb) {
    try {
        if (is_string($cb) && strpos($cb, '::') !== false) {
            $cb = explode('::', $cb, 2);
        }
        if (is_array($cb) && count($cb) === 2) {
            $r = new ReflectionMethod(is_object($cb[0]) ? get_class($cb[0]) : $cb[0], $cb[1]);
        } elseif ($cb instanceof Closure || (is_string($cb) && function_exists($cb))) {
            $r = new ReflectionFunction($cb);
        } else {
            return false;
        }
        $file = $r->getFileName();
        if (!$file || !is_readable($file)) {
            return false;
        }
        $lines = array_slice(file($file), $r->getStartLine() - 1, $r->getEndLine() - $r->getStartLine() + 1);
        return (bool) preg_match('~remove_all_(actions|filters)\s*\(\s*[\'"](all_)?admin_notices~', implode('', $lines));
    } catch (Throwable $e) {
        return false;
    }
}

add_action('in_admin_header', function () {
    if (!current_user_can('manage_options') || is_network_admin() || is_user_admin()) {
        return;
    }
    $GLOBALS['ghkale_nw_ran'] = false;
    // Yalnız kopya al (ucuz); kaynak okuması uyarılar gerçekten gizlenirse yapılır.
    global $wp_filter;
    $GLOBALS['ghkale_nw_hooks'] = array();
    foreach (array('admin_notices', 'all_admin_notices', 'in_admin_header', 'admin_head', 'admin_init', 'current_screen') as $hook) {
        if (!empty($wp_filter[$hook]) && is_object($wp_filter[$hook])) {
            $GLOBALS['ghkale_nw_hooks'][$hook] = $wp_filter[$hook]->callbacks;
        }
    }
    // Her öncelik adımının sonuna yoklama. WordPress aynı öncelikteki
    // çağrıları kanca boşaltılsa bile çalıştırır; bu yüzden yoklama, Kale'nin
    // işaret çağrısının hâlâ kayıtlı olup olmadığına bakar. Kaydı ilk kez
    // "yok" gören yoklamanın önceliği, silmenin yapıldığı adımdır.
    $GLOBALS['ghkale_nw_cut'] = null;
    $GLOBALS['ghkale_nw_prios'] = array();
    if (!empty($wp_filter['admin_notices']) && is_object($wp_filter['admin_notices'])) {
        $prios = array_keys($wp_filter['admin_notices']->callbacks);
        sort($prios);
        $GLOBALS['ghkale_nw_prios'] = $prios;
        foreach ($prios as $p) {
            if ($p === PHP_INT_MAX) {
                continue;
            }
            add_action('admin_notices', function () use ($p) {
                if ($GLOBALS['ghkale_nw_cut'] === null && !has_action('admin_notices', $GLOBALS['ghkale_nw_mark_cb'])) {
                    $GLOBALS['ghkale_nw_cut'] = $p;
                }
            }, $p);
        }
    }
}, PHP_INT_MAX);

$ghkale_nw_mark = function () {
    $GLOBALS['ghkale_nw_ran'] = true;
};
$GLOBALS['ghkale_nw_mark_cb'] = $ghkale_nw_mark;
add_action('admin_notices', $ghkale_nw_mark, PHP_INT_MAX);
add_action('all_admin_notices', $ghkale_nw_mark, PHP_INT_MAX);

add_action('admin_footer', function () {
    if (!isset($GLOBALS['ghkale_nw_ran']) || !current_user_can('manage_options')) {
        return;
    }
    $was = get_option(GHKALE_NW_OPT, array());
    if (!$GLOBALS['ghkale_nw_ran']) {
        // Önce uyarı kancasının kendisinde silenler (kesin neden); yoksa
        // diğer kancalarda silme kodu olanlar (çoğu yalnız kendi ekranında siler).
        $direct = $other = array();
        foreach ($GLOBALS['ghkale_nw_hooks'] ?? array() as $hook => $callbacks) {
            foreach ($callbacks as $cbs) {
                foreach ($cbs as $c) {
                    $o = ghkale_callback_owner($c['function']);
                    if ($o !== '__self' && ghkale_nw_body_clears($c['function'])) {
                        $name = $o !== '' ? $o : 'bir eklenti';
                        if (in_array($hook, array('admin_notices', 'all_admin_notices'), true)) {
                            $direct[] = $name;
                        } else {
                            $other[] = $name;
                        }
                    }
                }
            }
        }
        // Yoklamaya göre silmenin olduğu öncelik: son çalışan yoklamadan sonraki ilk adım.
        $culprit_prio = $GLOBALS['ghkale_nw_cut'] ?? null;
        $exact = array();
        if ($culprit_prio !== null) {
            foreach ($GLOBALS['ghkale_nw_hooks']['admin_notices'][$culprit_prio] ?? array() as $c) {
                $o = ghkale_callback_owner($c['function']);
                if ($o !== '__self') {
                    $exact[] = $o !== '' ? $o : 'bir eklenti';
                }
            }
        }
        $by = array_values(array_unique($exact ? $exact : ($direct ? $direct : $other)));
        if (empty($was['at']) || time() - (int) $was['at'] > HOUR_IN_SECONDS || ($was['by'] ?? array()) !== $by) {
            update_option(GHKALE_NW_OPT, array('at' => time(), 'by' => $by), false);
        }
    } elseif ($was) {
        delete_option(GHKALE_NW_OPT);
    }
});

/** Sağlık maddesi H-30. */
function ghkale_nw_health_check() {
    $base = array('id' => 'H-30', 'label' => 'Yönetim paneli uyarıları görünüyor mu');
    $w = get_option(GHKALE_NW_OPT, array());
    if (empty($w['at']) || time() - (int) $w['at'] > 3 * DAY_IN_SECONDS) {
        return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null,
            'desc' => 'WordPress\'in ve eklentilerin yönetim panelindeki uyarıları gizlenmiyor.');
    }
    $by = $w['by'] ? implode(', ', $w['by']) : 'bir eklenti';
    return $base + array('pass' => false, 'severity' => 'medium',
        'desc' => 'Yönetim panelindeki uyarılar gizleniyor (olası neden: ' . $by . '). WordPress\'in ve eklentilerin güvenlik uyarılarını, örneğin açık çıkan bir eklenti için güncelleme uyarısını göremezsiniz. Kale\'nin uyarıları kendi panelinde görünmeye devam eder.',
        'fix' => 'Gizleyen eklentinin "bildirimleri kapat" ayarını kapatın ya da en azından yöneticiler için açık bırakın.');
}
