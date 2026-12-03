<?php
/**
 * Uygulama parolaları (WordPress 5.6+): gözcü + kapatma anahtarı.
 *
 * Uygulama parolası REST/XML-RPC ile giriş yapar ve iki adımlı doğrulamayı
 * atlar. İçeri girmiş bir saldırgan kendine bir tane açarsa, kullanıcının
 * parolası değiştirilse bile girmeye devam eder; parola listesinde masum bir
 * adla (ör. "WordPress") durur, kimse fark etmez.
 *
 * Gözcü (her zaman açık): yeni uygulama parolası açıldığında e-posta gider.
 * WordPress kancası çalışmadan (doğrudan veritabanına) eklenen parolalar
 * saatlik kontrolde bulunur.
 * Anahtar "Uygulama Parolalarını Kapat": özellik tamamen kapanır, var olan
 * parolalar da çalışmaz. Varsayılan KAPALI: Novamira, Jetpack, mobil uygulama,
 * Zapier gibi bağlantılar bu yöntemi kullanabilir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_AP_SNAPSHOT', 'ghkale_app_passwords_snapshot');
define('GHKALE_AP_LOG', 'ghkale_app_passwords_log');

ghkale_hardening_register('disable_app_passwords', 'Uygulama Parolalarını Kapat', 'WordPress\'in "uygulama parolası" özelliğini kapatır; var olan uygulama parolaları da çalışmaz. Bu parolalar iki adımlı doğrulamayı atlar; saldırganlar içeride kalıcı olmak için kendilerine bir tane açar. SiteHızı Analiz (AnalizTR), Novamira, Jetpack, WordPress mobil uygulaması ya da Zapier gibi bir bağlantı kullanıyorsanız açmayın: o bağlantı kesilir. Hangi parolaların olduğunu Sağlık → Uygulama parolaları satırında görebilirsiniz.');

add_filter('wp_is_application_passwords_available', function ($available) {
    return ghkale_hardening_is_enabled('disable_app_passwords') ? false : $available;
}, 999);

/** Tüm kullanıcıların uygulama parolası kimlikleri: [user_id => [uuid => ad]] */
function ghkale_ap_current() {
    global $wpdb;
    $rows = $wpdb->get_results($wpdb->prepare("SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s", '_application_passwords'));
    $out = array();
    foreach ((array) $rows as $r) {
        $items = maybe_unserialize($r->meta_value);
        foreach ((array) $items as $it) {
            if (is_array($it) && !empty($it['uuid'])) {
                $out[(int) $r->user_id][(string) $it['uuid']] = substr((string) ($it['name'] ?? ''), 0, 80);
            }
        }
    }
    return $out;
}

function ghkale_ap_snapshot() {
    $s = get_option(GHKALE_AP_SNAPSHOT, null);
    if (!is_array($s)) {
        $s = ghkale_ap_current();
        update_option(GHKALE_AP_SNAPSHOT, $s, false);
    }
    return $s;
}

function ghkale_ap_alert($user_id, $uuid, $name, $how) {
    $snap = get_option(GHKALE_AP_SNAPSHOT, null);
    if (!is_array($snap)) {
        // Liste henüz yoksa (kurulumdan hemen sonra) bu parola hariç mevcut durumla başlat.
        $snap = ghkale_ap_current();
        unset($snap[$user_id][$uuid]);
    }
    if ($uuid === '' || isset($snap[$user_id][$uuid])) {
        return false;
    }
    $snap[$user_id][$uuid] = $name;
    update_option(GHKALE_AP_SNAPSHOT, $snap, false);

    $u = get_userdata($user_id);
    $actor = wp_get_current_user();
    $entry = array(
        'user' => $u ? $u->user_login : '#' . $user_id,
        'admin' => $u ? user_can($u, 'manage_options') : false,
        'name' => $name,
        'how' => $how,
        'by' => ($how === 'hook' && $actor && $actor->exists()) ? $actor->user_login : '',
        'ip' => $how === 'hook' && function_exists('ghkale_shield_client_ip') ? ghkale_shield_client_ip() : '',
        'at' => time(),
    );
    $log = get_option(GHKALE_AP_LOG, array());
    $log = is_array($log) ? $log : array();
    array_unshift($log, $entry);
    update_option(GHKALE_AP_LOG, array_slice($log, 0, 20), false);

    $lines = array(
        $how === 'hook'
            ? 'Sitenizde yeni bir uygulama parolası oluşturuldu.'
            : 'Sitenizde WordPress\'in normal yolları dışında (doğrudan veritabanına) bir uygulama parolası eklendi. Bu, saldırganların kullandığı bir yöntemdir.',
        '',
        'Site: ' . home_url(),
        'Hesap: ' . $entry['user'] . ($entry['admin'] ? ' (yönetici)' : ''),
        'Parola adı: ' . ($name !== '' ? $name : '(adsız)'),
        'Zaman: ' . wp_date('d.m.Y H:i', $entry['at']),
    );
    if ($how === 'hook') {
        $lines[] = 'Oluşturan: ' . ($entry['by'] !== '' ? $entry['by'] : 'oturum açmış bir kullanıcı yok');
        if ($entry['ip'] !== '') {
            $lines[] = 'IP adresi: ' . $entry['ip'];
        }
    }
    $lines[] = '';
    $lines[] = 'Uygulama parolası iki adımlı doğrulamayı atlar ve hesabın parolası değişse bile çalışmaya devam eder.';
    $lines[] = 'Bunu siz ya da kullandığınız bir bağlantı (SiteHızı Analiz, Novamira, Jetpack, mobil uygulama vb.) oluşturduysa sorun yok.';
    $lines[] = 'Tanımıyorsanız: Kullanıcılar → ' . $entry['user'] . ' → Uygulama Parolaları bölümünden iptal edin (' . admin_url('profile.php') . '), ardından tam tarama başlatın.';
    ghkale_notify(($entry['admin'] ? '[ÖNEMLİ] ' : '') . 'SiteHızı Kale: Yeni uygulama parolası (' . $entry['user'] . ')', $lines);
    return true;
}

add_action('wp_create_application_password', function ($user_id, $item) {
    ghkale_ap_alert((int) $user_id, (string) ($item['uuid'] ?? ''), (string) ($item['name'] ?? ''), 'hook');
}, 10, 2);

add_action('wp_delete_application_password', function ($user_id, $item) {
    $snap = get_option(GHKALE_AP_SNAPSHOT, null);
    if (is_array($snap) && isset($snap[$user_id][$item['uuid'] ?? ''])) {
        unset($snap[$user_id][$item['uuid']]);
        update_option(GHKALE_AP_SNAPSHOT, $snap, false);
    }
}, 10, 2);

/** Saatlik: kancasız eklenen parolalar; silinenler listeden düşer. */
function ghkale_ap_reconcile() {
    $had = is_array(get_option(GHKALE_AP_SNAPSHOT, null));
    $snap = ghkale_ap_snapshot();
    if (!$had) {
        return array();
    }
    $cur = ghkale_ap_current();
    $new = array();
    foreach ($cur as $uid => $items) {
        foreach ($items as $uuid => $name) {
            if (!isset($snap[$uid][$uuid])) {
                $new[] = $uuid;
                ghkale_ap_alert($uid, $uuid, $name, 'outside');
            }
        }
    }
    // Silinenleri düş (alert sırasında eklenenler korunur).
    $snap = get_option(GHKALE_AP_SNAPSHOT, array());
    foreach ($snap as $uid => $items) {
        foreach (array_keys((array) $items) as $uuid) {
            if (!isset($cur[$uid][$uuid])) {
                unset($snap[$uid][$uuid]);
            }
        }
        if (empty($snap[$uid])) {
            unset($snap[$uid]);
        }
    }
    update_option(GHKALE_AP_SNAPSHOT, $snap, false);
    return $new;
}

add_action('ghkale_app_passwords_cron', 'ghkale_ap_reconcile');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_app_passwords_cron')) {
        wp_schedule_event(time() + 25 * MINUTE_IN_SECONDS, 'hourly', 'ghkale_app_passwords_cron');
    }
});
add_action('admin_init', 'ghkale_ap_snapshot');

/** Sağlık maddesi H-25: yönetici hesaplarındaki uygulama parolaları. */
function ghkale_ap_health_check() {
    $base = array('id' => 'H-25', 'label' => 'Uygulama parolaları');
    if (ghkale_hardening_is_enabled('disable_app_passwords')) {
        return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null, 'desc' => 'Uygulama parolası özelliği kapalı.');
    }
    $admins = array();
    foreach (ghkale_ap_current() as $uid => $items) {
        $u = get_userdata($uid);
        if ($u && user_can($u, 'manage_options') && $items) {
            $admins[] = $u->user_login . ' (' . implode(', ', array_map(function ($n) { return $n !== '' ? '"' . $n . '"' : 'adsız'; }, array_values($items))) . ')';
        }
    }
    $recent = array_filter((array) get_option(GHKALE_AP_LOG, array()), function ($e) {
        return (time() - (int) ($e['at'] ?? 0)) < 7 * DAY_IN_SECONDS && !empty($e['admin']);
    });
    if ($recent) {
        $outside = array_filter($recent, function ($e) { return $e['how'] === 'outside'; });
        return $base + array('pass' => false, 'severity' => $outside ? 'high' : 'medium',
            'desc' => 'Son 7 günde yönetici hesabına uygulama parolası eklendi' . ($outside ? ' (doğrudan veritabanından)' : '') . '. Şu an yönetici hesaplarında: ' . implode('; ', $admins) . '. Siz ya da kullandığınız bir bağlantı eklediyse sorun yok; uyarı 7 gün sonra kalkar.',
            'fix' => 'Tanımadığınız parolayı Kullanıcılar → profil → Uygulama Parolaları\'ndan iptal edin. Hiç kullanmıyorsanız Koruma → Sertleştirme\'den "Uygulama Parolalarını Kapat"ı açın.');
    }
    return $base + array('pass' => true, 'severity' => 'medium', 'fix' => null,
        'desc' => $admins ? 'Yönetici hesaplarında uygulama parolası var: ' . implode('; ', $admins) . '. Hepsini tanıyorsanız sorun yok.' : 'Yönetici hesaplarında uygulama parolası yok.');
}
