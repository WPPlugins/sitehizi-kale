<?php
/**
 * Kritik ayar kilidi ve gözcüsü.
 *
 * Arka kapıların bilinen kalıcılık yolu: "herkes kayıt olabilir" açılır,
 * varsayılan rol yönetici yapılır; saldırgan istediği an yeniden kayıt olup
 * yönetici olur. Yönetici e-postası ya da site adresi de aynı yolla
 * değiştirilir (parola sıfırlama saldırgana gider, site başka yere yönlenir).
 *
 * İzlenen ayarlar: default_role, users_can_register, admin_email, siteurl, home.
 *
 * Gözcü (her zaman açık): her değişiklik e-postayla bildirilir.
 * Kilit (Koruma → Sertleştirme → "Kritik Ayarları Kilitle"):
 *  - Oturum açmış bir yönetici olmadan (kod, zamanlanmış görev, dış istek)
 *    yapılan değişiklik ENGELLENİR. Yönetim paneli ve WP-CLI serbesttir.
 *  - Varsayılan rol hiçbir koşulda yönetici yetkili (manage_options /
 *    promote_users / edit_users) bir role çevrilemez.
 *  - Kilit anahtarının kendisi de kodla kapatılamaz.
 * Doğrudan veritabanı değişiklikleri (kancalar çalışmaz) saatlik kontrolde
 * bulunur ve yalnız BİLDİRİLİR: taşıma araçları (wp search-replace) site
 * adresini bu yolla meşru olarak değiştirir. Tek istisna: yönetici yetkili
 * varsayılan rol kilit açıkken her durumda geri alınır.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SL_OPTIONS', array('default_role', 'users_can_register', 'admin_email', 'siteurl', 'home'));
define('GHKALE_SL_SNAPSHOT', 'ghkale_settings_lock_snapshot');
define('GHKALE_SL_LOG', 'ghkale_settings_lock_log');

ghkale_hardening_register('lock_critical_settings', 'Kritik Ayarları Kilitle', 'Üyelik (herkes kayıt olabilir), varsayılan kullanıcı rolü, yönetici e-postası ve site adresi yalnız yönetim panelinden ya da sunucu komut satırından değiştirilebilir; sitede çalışan bir kod bu ayarları değiştiremez. Varsayılan rol hiçbir koşulda yönetici yapılamaz. Saldırganların içeride kalıcı olmak için kullandığı yolu kapatır; siz panelden değiştirdiğinizde bir şey değişmez.');

function ghkale_sl_labels() {
    return array(
        'default_role' => 'Yeni kullanıcı varsayılan rolü',
        'users_can_register' => 'Üyelik (herkes kayıt olabilir)',
        'admin_email' => 'Yönetici e-posta adresi',
        'siteurl' => 'WordPress adresi (siteurl)',
        'home' => 'Site adresi (home)',
        'lock_critical_settings' => 'Kritik Ayar Kilidi',
    );
}

/** Bir rol yönetici yetkisi taşıyor mu? */
function ghkale_sl_role_is_privileged($role) {
    $r = get_role((string) $role);
    if (!$r) {
        return $role === 'administrator';
    }
    foreach (array('manage_options', 'promote_users', 'edit_users', 'create_users', 'activate_plugins', 'edit_plugins') as $cap) {
        if (!empty($r->capabilities[$cap])) {
            return true;
        }
    }
    return false;
}

/** Güvenilir bağlam: WP-CLI ya da yönetim panelinde oturum açmış, ayar yetkisi olan kullanıcı. */
function ghkale_sl_trusted_context() {
    if (defined('WP_CLI') && WP_CLI) {
        return true;
    }
    if (wp_doing_cron()) {
        return false;
    }
    return is_admin() && is_user_logged_in() && current_user_can('manage_options');
}

function ghkale_sl_context_label() {
    if (defined('WP_CLI') && WP_CLI) {
        return 'WP-CLI (sunucu komut satırı)';
    }
    if (wp_doing_cron()) {
        return 'zamanlanmış görev (WP-Cron)';
    }
    $u = wp_get_current_user();
    $who = ($u && $u->exists()) ? $u->user_login : 'oturum açmış kullanıcı yok';
    $uri = isset($_SERVER['REQUEST_URI']) ? substr(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), 0, 160) : '';
    return $who . ($uri !== '' ? ', istek: ' . $uri : '');
}

function ghkale_sl_fmt($option, $value) {
    if ($option === 'users_can_register') {
        return $value ? 'açık' : 'kapalı';
    }
    return (string) $value === '' ? '(boş)' : (string) $value;
}

/** Kayıt + e-posta. $action: blocked | changed | reverted | outside */
function ghkale_sl_record($option, $old, $new, $action) {
    // outside/reverted saatlik kontrolde bulunur: o anki istek (cron/CLI) değişikliği yapan değildir.
    $found_later = in_array($action, array('outside', 'reverted'), true);
    $entry = array(
        'option' => $option, 'old' => ghkale_sl_fmt($option, $old), 'new' => ghkale_sl_fmt($option, $new),
        'action' => $action, 'where' => $found_later ? 'doğrudan veritabanı (WordPress dışından; saatlik kontrolde bulundu)' : ghkale_sl_context_label(),
        'ip' => function_exists('ghkale_shield_client_ip') && !$found_later ? ghkale_shield_client_ip() : '',
        'at' => time(),
    );
    $log = get_option(GHKALE_SL_LOG, array());
    $log = is_array($log) ? $log : array();
    array_unshift($log, $entry);
    update_option(GHKALE_SL_LOG, array_slice($log, 0, 30), false);

    $labels = ghkale_sl_labels();
    $what = array(
        'blocked' => 'Bir kod bu ayarı değiştirmeye çalıştı; Kritik Ayar Kilidi değişikliği ENGELLEDİ.',
        'reverted' => 'Ayar yönetici yetkili bir role çevrilmişti; Kritik Ayar Kilidi eski değere GERİ ALDI.',
        'changed' => 'Ayar değiştirildi.',
        'outside' => 'Ayar WordPress\'in normal yolları dışında (doğrudan veritabanından) değişti.',
    );
    $lines = array(
        $what[$action],
        '',
        'Site: ' . home_url(),
        'Ayar: ' . ($labels[$option] ?? $option),
        ($action === 'reverted' ? 'Geri dönülen değer: ' : 'Eski değer: ') . $entry['old'],
        ($action === 'blocked' ? 'Denenen değer: ' : ($action === 'reverted' ? 'Bulunan değer: ' : 'Yeni değer: ')) . $entry['new'],
        'Kaynak: ' . $entry['where'],
    );
    if ($entry['ip'] !== '') {
        $lines[] = 'IP adresi: ' . $entry['ip'];
    }
    $lines[] = 'Zaman: ' . wp_date('d.m.Y H:i', $entry['at']);
    $lines[] = '';
    if ($action === 'changed') {
        $lines[] = 'Bu değişikliği siz yaptıysanız bu e-postayı yok sayabilirsiniz.';
    } else {
        $lines[] = 'Sitede bu ayarı değiştirmeye çalışan bir kod olabilir. SiteHızı Kale → Tarama ile tam tarama başlatın, yönetici hesaplarını ve parolalarını kontrol edin.';
    }
    $subject = ($action === 'changed' ? '' : '[ÖNEMLİ] ') . 'SiteHızı Kale: ' . ($labels[$option] ?? $option) . ' ' . ($action === 'blocked' ? 'değiştirilmek istendi, engellendi' : ($action === 'reverted' ? 'geri alındı' : 'değişti'));
    // Değişen ayar admin_email ise yeni adres saldırganın olabilir: e-posta ESKİ adrese gider.
    $to = $option === 'admin_email' ? (string) $old : get_option('admin_email');
    if (is_email($to)) {
        ghkale_notify($subject, $lines, array('to' => $to));
    }
    if (function_exists('ghkale_bridge_log')) {
        ghkale_bridge_log('out', 'settings-lock', array('option' => $option, 'action' => $action));
    }
}

/* --- Kilit + gözcü: WordPress üzerinden yapılan değişiklikler --- */

foreach (GHKALE_SL_OPTIONS as $ghkale_sl_opt) {
    add_filter('pre_update_option_' . $ghkale_sl_opt, function ($value, $old, $option) {
        if ($value == $old) {
            return $value;
        }
        $locked = ghkale_hardening_is_enabled('lock_critical_settings');
        if ($locked && $option === 'default_role' && ghkale_sl_role_is_privileged($value)) {
            ghkale_sl_record($option, $old, $value, 'blocked');
            return $old;
        }
        if ($locked && !ghkale_sl_trusted_context()) {
            ghkale_sl_record($option, $old, $value, 'blocked');
            return $old;
        }
        return $value;
    }, 999, 3);

    add_action('update_option_' . $ghkale_sl_opt, function ($old, $value, $option) {
        if ($old == $value) {
            return;
        }
        ghkale_sl_record($option, $old, $value, 'changed');
        ghkale_sl_snapshot_set($option, $value);
    }, 999, 3);
}
unset($ghkale_sl_opt);

// Kilit anahtarı kodla kapatılamaz (yönetim paneli ve WP-CLI serbest).
add_filter('pre_update_option_' . ghkale_hardening_option_name('lock_critical_settings'), function ($value, $old) {
    if ($old && !$value && !ghkale_sl_trusted_context()) {
        ghkale_sl_record('lock_critical_settings', 'açık', 'kapalı', 'blocked');
        return $old;
    }
    return $value;
}, 999, 2);

// Kilit açıkken, bir şekilde yönetici yetkili varsayılan rol kayıtlıysa kullanılmasın.
add_filter('option_default_role', function ($role) {
    if (ghkale_hardening_is_enabled('lock_critical_settings') && ghkale_sl_role_is_privileged($role)) {
        return get_role('customer') ? 'customer' : 'subscriber';
    }
    return $role;
});

/* --- Saatlik: doğrudan veritabanı değişiklikleri --- */

function ghkale_sl_snapshot() {
    $s = get_option(GHKALE_SL_SNAPSHOT, null);
    if (!is_array($s)) {
        $s = array();
        foreach (GHKALE_SL_OPTIONS as $o) {
            $s[$o] = ghkale_sl_raw($o);
        }
        update_option(GHKALE_SL_SNAPSHOT, $s, false);
    }
    return $s;
}

function ghkale_sl_snapshot_set($option, $value) {
    $s = ghkale_sl_snapshot();
    $s[$option] = (string) $value;
    update_option(GHKALE_SL_SNAPSHOT, $s, false);
}

/** Filtrelerden geçmemiş ham değer. */
function ghkale_sl_raw($option) {
    global $wpdb;
    return (string) $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $option));
}

function ghkale_sl_reconcile() {
    $had = is_array(get_option(GHKALE_SL_SNAPSHOT, null));
    $snap = ghkale_sl_snapshot();
    if (!$had) {
        return array();
    }
    $changed = array();
    foreach (GHKALE_SL_OPTIONS as $o) {
        $now = ghkale_sl_raw($o);
        if ($now === (string) ($snap[$o] ?? '')) {
            continue;
        }
        $changed[] = $o;
        if ($o === 'default_role' && ghkale_hardening_is_enabled('lock_critical_settings') && ghkale_sl_role_is_privileged($now) && !ghkale_sl_role_is_privileged($snap[$o] ?? '')) {
            global $wpdb;
            $wpdb->update($wpdb->options, array('option_value' => $snap[$o]), array('option_name' => 'default_role'));
            wp_cache_delete('default_role', 'options');
            wp_cache_delete('alloptions', 'options');
            ghkale_sl_record($o, $snap[$o], $now, 'reverted');
            continue;
        }
        ghkale_sl_record($o, $snap[$o] ?? '', $now, 'outside');
        ghkale_sl_snapshot_set($o, $now);
    }
    return $changed;
}

add_action('ghkale_settings_lock_cron', 'ghkale_sl_reconcile');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_settings_lock_cron')) {
        wp_schedule_event(time() + 15 * MINUTE_IN_SECONDS, 'hourly', 'ghkale_settings_lock_cron');
    }
});
add_action('admin_init', 'ghkale_sl_snapshot');

/** Sağlık maddesi H-24: üyelik ve varsayılan rol. */
function ghkale_sl_health_check() {
    $role = ghkale_sl_raw('default_role');
    $reg = (bool) ghkale_sl_raw('users_can_register');
    $base = array('id' => 'H-24', 'label' => 'Üyelik ve varsayılan rol');
    $lock = ghkale_hardening_is_enabled('lock_critical_settings');
    $fix_lock = $lock ? '' : ' Koruma → Sertleştirme\'den "Kritik Ayarları Kilitle"yi açın.';
    if (ghkale_sl_role_is_privileged($role)) {
        return $base + array('pass' => false, 'severity' => 'critical',
            'desc' => 'Yeni kullanıcıların varsayılan rolü "' . $role . '" ve yönetici yetkisi taşıyor' . ($reg ? '; üyelik de açık, yani herkes kayıt olup yönetici olabilir.' : '.') . ' Saldırganların bilinen kalıcılık yöntemidir.',
            'fix' => 'Ayarlar → Genel\'den varsayılan rolü "Abone" yapın, gerekmiyorsa üyeliği kapatın.' . $fix_lock);
    }
    if ($reg && !in_array($role, array('subscriber', 'customer'), true)) {
        return $base + array('pass' => false, 'severity' => 'high',
            'desc' => 'Üyelik açık ve varsayılan rol "' . $role . '": kayıt olan herkes bu rolle içerik ekleyebilir.',
            'fix' => 'Ayarlar → Genel\'den varsayılan rolü "Abone" yapın ya da üyeliği kapatın.');
    }
    return $base + array('pass' => true, 'severity' => 'high', 'fix' => null,
        'desc' => 'Üyelik ' . ($reg ? 'açık' : 'kapalı') . ', varsayılan rol "' . $role . '".' . ($lock ? ' Kritik Ayar Kilidi açık.' : ' Kritik Ayar Kilidi kapalı.'));
}
