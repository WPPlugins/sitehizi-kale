<?php
/**
 * Güncellemeleri kapatan ayar/eklenti tespiti (Sağlık H-29). 2026-11-14.
 *
 * Bazı "panel sadeleştirme" ya da "güvenlik" eklentileri kurulur kurulmaz
 * WordPress'in eklenti/tema/çekirdek güncellemelerini kapatıyor, güncelleme
 * sayaçlarını gizliyor. Hacklenen sitelerin çoğu yaması çıkmış ama kurulmamış
 * bir eklentiden girildiği için bu, sitenin en büyük açığına dönüşür. Kale
 * kapatanı (eklenti adı ya da wp-config.php) bulur ve Sağlık'ta söyler.
 *
 * Kale'nin kendi "Eklenti/Tema Kurulumunu Kapat" anahtarı (DISALLOW_FILE_MODS)
 * kullanıcının bilinçli seçimi olduğu için burada sayılmaz.
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Bir dosyanın hangi eklentiye/temaya ait olduğu. '' = WordPress çekirdeği
 * ya da bilinmiyor, '__self' = Kale'nin kendisi.
 */
function ghkale_file_owner($file) {
    $file = wp_normalize_path((string) $file);
    if ($file === '') {
        return '';
    }
    $self = wp_normalize_path(plugin_dir_path(GHKALE_SHIELD_PLUGIN_FILE));
    if (strpos($file, $self) === 0) {
        return '__self';
    }
    $pd = trailingslashit(ghkale_plugins_dir());
    if (strpos($file, $pd) === 0) {
        $slug = strtok(substr($file, strlen($pd)), '/');
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        static $plugins = null;
        if ($plugins === null) {
            $plugins = get_plugins();
        }
        foreach ($plugins as $pf => $p) {
            if (strtok($pf, '/') === $slug && !empty($p['Name'])) {
                return $p['Name'];
            }
        }
        return $slug;
    }
    $mu = trailingslashit(ghkale_mu_dir());
    if (strpos($file, $mu) === 0) {
        return 'mu-plugins/' . basename($file);
    }
    $td = trailingslashit(wp_normalize_path(get_theme_root()));
    if (strpos($file, $td) === 0) {
        return 'tema: ' . strtok(substr($file, strlen($td)), '/');
    }
    if (basename($file) === 'wp-config.php') {
        return 'wp-config.php';
    }
    return '';
}

/** Kanca geri çağrısının sahibi (ghkale_file_owner ile aynı dönüş değerleri). */
function ghkale_callback_owner($cb) {
    try {
        if (is_string($cb) && strpos($cb, '::') !== false) {
            $cb = explode('::', $cb, 2);
        }
        if (is_array($cb) && count($cb) === 2) {
            $r = new ReflectionMethod(is_object($cb[0]) ? get_class($cb[0]) : $cb[0], $cb[1]);
        } elseif ($cb instanceof Closure || (is_string($cb) && function_exists($cb))) {
            $r = new ReflectionFunction($cb);
        } else {
            return '';
        }
        return ghkale_file_owner((string) $r->getFileName());
    } catch (Throwable $e) {
        return '';
    }
}

/**
 * Kancaya bağlı, Kale dışındaki geri çağrıların sahipleri. Sahibi bulunamayan
 * hazır WordPress fonksiyonları (__return_false gibi) "bir eklenti" sayılır.
 */
function ghkale_hook_owners($hook, $min_priority = null, $max_priority = null) {
    global $wp_filter;
    $out = array();
    if (empty($wp_filter[$hook]) || !is_object($wp_filter[$hook])) {
        return $out;
    }
    foreach ($wp_filter[$hook]->callbacks as $prio => $cbs) {
        if (($min_priority !== null && $prio < $min_priority) || ($max_priority !== null && $prio > $max_priority)) {
            continue;
        }
        foreach ($cbs as $c) {
            $o = ghkale_callback_owner($c['function']);
            if ($o === '__self') {
                continue;
            }
            $out[] = $o !== '' ? $o : 'bir eklenti';
        }
    }
    $out = array_values(array_unique($out));
    // Adı bulunan varsa "bir eklenti"yi tekrar yazma.
    if (count($out) > 1) {
        $out = array_values(array_diff($out, array('bir eklenti')));
    }
    return $out;
}

/** Filtreyi hata üretmeden dener. */
function ghkale_ub_try($fn) {
    try {
        return $fn();
    } catch (Throwable $e) {
        return null;
    }
}

/** Güncellemeyi engelleyenler: [ ['what' => ..., 'by' => ..., 'sev' => high|medium], ... ] */
function ghkale_update_blockers() {
    $b = array();
    $kale_mods = function_exists('ghkale_hardening_is_enabled') && ghkale_hardening_is_enabled('disable_file_mods');

    if (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS && !$kale_mods) {
        $b[] = array('what' => 'Eklenti, tema ve WordPress güncellemeleri tamamen kapalı (DISALLOW_FILE_MODS)', 'by' => 'wp-config.php ya da bir eklenti', 'sev' => 'high');
    }
    if (defined('AUTOMATIC_UPDATER_DISABLED') && AUTOMATIC_UPDATER_DISABLED) {
        $b[] = array('what' => 'WordPress\'in otomatik güncellemesi kapalı (AUTOMATIC_UPDATER_DISABLED)', 'by' => 'wp-config.php ya da bir eklenti', 'sev' => 'high');
    } elseif (ghkale_ub_try(function () { return apply_filters('automatic_updater_disabled', false); })) {
        $b[] = array('what' => 'WordPress\'in otomatik güncellemesi kapalı', 'by' => implode(', ', ghkale_hook_owners('automatic_updater_disabled')) ?: 'bir eklenti', 'sev' => 'high');
    }

    $types = array('plugins' => 'Eklenti', 'themes' => 'Tema', 'core' => 'WordPress çekirdek');
    foreach ($types as $t => $label) {
        $hook = 'pre_site_transient_update_' . $t;
        $owners = ghkale_hook_owners($hook);
        if (!$owners) {
            continue;
        }
        $v = ghkale_ub_try(function () use ($hook, $t) { return apply_filters($hook, false, 'update_' . $t); });
        if ($v !== false && $v !== null) {
            $b[] = array('what' => $label . ' güncellemeleri gizleniyor (WordPress yeni sürümleri göremiyor)', 'by' => implode(', ', $owners), 'sev' => $t === 'themes' ? 'medium' : 'high');
        }
    }

    // WordPress'in küçük (güvenlik) sürümlerini kendiliğinden kurması.
    if (defined('WP_AUTO_UPDATE_CORE') && WP_AUTO_UPDATE_CORE === false) {
        $b[] = array('what' => 'WordPress\'in güvenlik sürümlerini kendiliğinden kurması kapalı (WP_AUTO_UPDATE_CORE)', 'by' => 'wp-config.php', 'sev' => 'medium');
    } else {
        $item = (object) array('current' => '99.0.1', 'version' => '99.0.1', 'response' => 'autoupdate', 'locale' => get_locale(), 'php_version' => PHP_VERSION, 'mysql_version' => '8.0');
        $core = ghkale_ub_try(function () use ($item) { return apply_filters('auto_update_core', true, $item); });
        $minor = ghkale_ub_try(function () { return apply_filters('allow_minor_auto_core_updates', true); });
        if ($core === false || $minor === false) {
            $owners = array_merge(ghkale_hook_owners('auto_update_core'), ghkale_hook_owners('allow_minor_auto_core_updates'));
            $b[] = array('what' => 'WordPress\'in güvenlik sürümlerini kendiliğinden kurması kapalı', 'by' => implode(', ', array_unique($owners)) ?: 'bir eklenti', 'sev' => 'medium');
        }
    }

    return $b;
}

/** Sağlık maddesi H-29. */
function ghkale_ub_health_check() {
    $base = array('id' => 'H-29', 'label' => 'Güncellemeler açık mı');
    $b = ghkale_update_blockers();
    if (!$b) {
        return $base + array('pass' => true, 'severity' => 'high', 'fix' => null,
            'desc' => 'Eklenti, tema ve WordPress güncellemelerini kapatan bir ayar ya da eklenti yok.');
    }
    $high = false;
    $parts = array();
    foreach ($b as $x) {
        $high = $high || $x['sev'] === 'high';
        $parts[] = $x['what'] . ' — kapatan: ' . $x['by'];
    }
    return $base + array('pass' => false, 'severity' => $high ? 'high' : 'medium',
        'desc' => implode('; ', $parts) . '. Güncellemesi kapalı sitede açığı kapatılmış sürümler kurulmaz; hacklenen sitelerin çoğu bu yoldan girilir.',
        'fix' => 'Kapatan eklentinin ayarlarından güncellemeleri yeniden açın ya da eklentiyi kaldırın. wp-config.php\'deki satırı hosting firmanız ya da geliştiricinizle kaldırın.');
}
