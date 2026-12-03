<?php
/**
 * Yönetici hesabı gözcüsü.
 *
 * Hacklink ağlarının bilinen yolu: sitede bıraktıkları bir dosyayı uzaktan
 * çalıştırıp kendilerine yönetici hesabı açmak. Site sahibi bunu çoğu zaman
 * haftalar sonra fark eder. Burada iki katman var:
 *
 * 1) Anında: set_user_role / add_user_role / user_register / grant_super_admin
 *    kancaları. WordPress fonksiyonlarıyla açılan ya da yükseltilen her
 *    yönetici hesabı o istekte e-postayla bildirilir.
 * 2) Saatlik: yönetici listesi kayıtlı listeyle karşılaştırılır. Doğrudan
 *    veritabanına yazılan hesaplar (kancalar hiç çalışmaz) böyle yakalanır;
 *    bu yol saldırı belirtisi sayılır ve e-postada öyle söylenir.
 *
 * İlk çalışmada mevcut yöneticiler sessizce kaydedilir (kurulumda uyarı yok).
 * Aynı hesap için ikinci uyarı gönderilmez; yöneticilikten çıkan hesap
 * listeden düşer, yeniden yönetici yapılırsa yeniden bildirilir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_AW_SNAPSHOT', 'ghkale_admin_watch_snapshot');
define('GHKALE_AW_LOG', 'ghkale_admin_watch_log');

/** Şu anki yönetici kullanıcı ID'leri (çoklu sitede süper yöneticiler dahil). */
function ghkale_aw_current_admin_ids() {
    $ids = array_map('intval', get_users(array('role' => 'administrator', 'fields' => 'ID', 'blog_id' => get_current_blog_id())));
    if (is_multisite()) {
        foreach ((array) get_super_admins() as $login) {
            $u = get_user_by('login', $login);
            if ($u) {
                $ids[] = (int) $u->ID;
            }
        }
    }
    $ids = array_values(array_unique($ids));
    sort($ids);
    return $ids;
}

/** Kayıtlı liste; yoksa (ilk çalışma) mevcut yöneticilerle sessizce oluşturulur. */
function ghkale_aw_snapshot() {
    $snap = get_option(GHKALE_AW_SNAPSHOT, null);
    if (!is_array($snap)) {
        $snap = ghkale_aw_current_admin_ids();
        update_option(GHKALE_AW_SNAPSHOT, $snap, false);
    }
    return array_map('intval', $snap);
}

function ghkale_aw_log() {
    $log = get_option(GHKALE_AW_LOG, array());
    return is_array($log) ? $log : array();
}

/** İsteğin nereden geldiği: WP-CLI, zamanlanmış görev ya da web isteği. */
function ghkale_aw_request_context() {
    if (defined('WP_CLI') && WP_CLI) {
        return 'WP-CLI (sunucu komut satırı)';
    }
    if (wp_doing_cron()) {
        return 'zamanlanmış görev (WP-Cron)';
    }
    $uri = isset($_SERVER['REQUEST_URI']) ? substr(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), 0, 200) : '';
    return $uri !== '' ? $uri : 'bilinmiyor';
}

/**
 * Yeni yöneticiyi kaydeder ve bildirir. $how: created | promoted | super | outside
 * (outside = WordPress kancaları çalışmadan, saatlik kontrolde bulundu).
 */
function ghkale_aw_alert($user_id, $how) {
    $user_id = (int) $user_id;
    $snap = get_option(GHKALE_AW_SNAPSHOT, null);
    if (!is_array($snap)) {
        // Liste henüz yoksa (kurulumdan hemen sonra) bu hesap hariç mevcut yöneticilerle başlat.
        $snap = array_values(array_diff(ghkale_aw_current_admin_ids(), array($user_id)));
    }
    $snap = array_map('intval', $snap);
    if (in_array($user_id, $snap, true)) {
        return false;
    }
    $snap[] = $user_id;
    sort($snap);
    update_option(GHKALE_AW_SNAPSHOT, $snap, false);

    $u = get_userdata($user_id);
    $actor = wp_get_current_user();
    $entry = array(
        'user_id' => $user_id,
        'login' => $u ? $u->user_login : '#' . $user_id,
        'email' => $u ? $u->user_email : '',
        'how' => $how,
        'by' => ($actor && $actor->exists() && (int) $actor->ID !== $user_id) ? $actor->user_login : '',
        'ip' => $how === 'outside' ? '' : (function_exists('ghkale_shield_client_ip') ? ghkale_shield_client_ip() : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '')),
        'where' => $how === 'outside' ? '' : ghkale_aw_request_context(),
        'at' => time(),
    );
    $log = ghkale_aw_log();
    array_unshift($log, $entry);
    update_option(GHKALE_AW_LOG, array_slice($log, 0, 20), false);

    ghkale_aw_send_mail($entry);
    if (function_exists('ghkale_bridge_log')) {
        ghkale_bridge_log('out', 'admin-added', array('login' => $entry['login'], 'how' => $how));
    }
    return true;
}

function ghkale_aw_how_label($how) {
    $labels = array(
        'created' => 'Yeni bir yönetici hesabı açıldı.',
        'promoted' => 'Var olan bir hesap yönetici yapıldı.',
        'super' => 'Bir hesaba ağ (süper) yöneticisi yetkisi verildi.',
        'outside' => 'Yönetici hesabı WordPress\'in normal yolları dışında, doğrudan veritabanına eklendi. Bu, saldırganların sık kullandığı bir yöntemdir.',
    );
    return $labels[$how] ?? $how;
}

function ghkale_aw_send_mail($e) {
    $site = home_url();
    $lines = array();
    $lines[] = ghkale_aw_how_label($e['how']);
    $lines[] = '';
    $lines[] = 'Site: ' . $site;
    $lines[] = 'Hesap: ' . $e['login'] . ($e['email'] !== '' ? ' (' . $e['email'] . ')' : '');
    $lines[] = 'Zaman: ' . wp_date('d.m.Y H:i', $e['at']);
    if ($e['how'] !== 'outside') {
        $lines[] = 'İşlemi yapan: ' . ($e['by'] !== '' ? $e['by'] : 'oturum açmış bir kullanıcı yok (kod, eklenti ya da dışarıdan gelen istek)');
        $lines[] = 'İstek: ' . $e['where'];
        if ($e['ip'] !== '') {
            $lines[] = 'IP adresi: ' . $e['ip'];
        }
    }
    $lines[] = '';
    $lines[] = 'Bu hesabı siz ya da ekibiniz eklediyseniz bu e-postayı yok sayabilirsiniz.';
    $lines[] = '';
    $lines[] = 'Eklemediyseniz:';
    $lines[] = '1. Hesabı hemen silin: ' . admin_url('users.php');
    $lines[] = '2. Bütün yönetici parolalarını değiştirin ve iki adımlı doğrulamayı açın (SiteHızı Kale → Koruma → Kimlik Doğrulama).';
    $lines[] = '3. SiteHızı Kale → Tarama ile tam tarama başlatın: hesabı açan dosya ya da kod sitede duruyor olabilir.';

    $subject = '[ÖNEMLİ] SiteHızı Kale: Sitenize yeni yönetici eklendi (' . $e['login'] . ')';
    return ghkale_notify($subject, $lines);
}

/* --- 1) Anında: WordPress kancaları --- */

/**
 * Yeni mi açıldı, var olan mı yükseltildi? WP_User::set_role() önce
 * add_user_role'ü, sonra set_user_role'ü tetikler; ilk çalışan kanca hangisi
 * olursa olsun ayrım hesabın kayıt zamanından yapılır (5 dakikadan yeni = açıldı).
 */
function ghkale_aw_how_for($user_id) {
    $u = get_userdata($user_id);
    $registered = $u ? strtotime($u->user_registered . ' UTC') : 0;
    return ($registered && time() - $registered < 5 * MINUTE_IN_SECONDS) ? 'created' : 'promoted';
}

add_action('set_user_role', function ($user_id, $role, $old_roles) {
    $old_roles = (array) $old_roles;
    if ($role === 'administrator' && !in_array('administrator', $old_roles, true)) {
        ghkale_aw_alert($user_id, ghkale_aw_how_for($user_id));
    } elseif ($role !== 'administrator' && in_array('administrator', $old_roles, true)) {
        ghkale_aw_forget($user_id);
    }
}, 10, 3);

add_action('add_user_role', function ($user_id, $role) {
    if ($role === 'administrator') {
        ghkale_aw_alert($user_id, ghkale_aw_how_for($user_id));
    }
}, 10, 2);

add_action('remove_user_role', function ($user_id, $role) {
    if ($role === 'administrator') {
        ghkale_aw_forget($user_id);
    }
}, 10, 2);

// Yedek: rolü kaydetmeden önce bazı eklentiler user_register'ı kullanıyor.
add_action('user_register', function ($user_id) {
    if (user_can($user_id, 'administrator')) {
        ghkale_aw_alert($user_id, 'created');
    }
}, 99);

add_action('grant_super_admin', function ($user_id) {
    ghkale_aw_alert($user_id, 'super');
});

add_action('deleted_user', function ($user_id) {
    ghkale_aw_forget($user_id);
});

/** Yöneticilikten çıkan ya da silinen hesap listeden düşer (yeniden yönetici olursa yeniden bildirilir). */
function ghkale_aw_forget($user_id) {
    $snap = get_option(GHKALE_AW_SNAPSHOT, null);
    if (is_array($snap)) {
        $snap = array_values(array_diff(array_map('intval', $snap), array((int) $user_id)));
        update_option(GHKALE_AW_SNAPSHOT, $snap, false);
    }
}

/* --- 2) Saatlik: kancaları atlayan (doğrudan veritabanı) eklemeler --- */

function ghkale_aw_reconcile() {
    $had_snapshot = is_array(get_option(GHKALE_AW_SNAPSHOT, null));
    $snap = ghkale_aw_snapshot();
    if (!$had_snapshot) {
        return array();
    }
    $current = ghkale_aw_current_admin_ids();
    $new = array_values(array_diff($current, $snap));
    foreach ($new as $id) {
        ghkale_aw_alert($id, 'outside');
    }
    $gone = array_diff($snap, $current);
    if ($gone) {
        $snap = array_values(array_intersect(ghkale_aw_snapshot(), $current));
        update_option(GHKALE_AW_SNAPSHOT, $snap, false);
    }
    return $new;
}

add_action('ghkale_admin_watch_cron', 'ghkale_aw_reconcile');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_admin_watch_cron')) {
        wp_schedule_event(time() + 10 * MINUTE_IN_SECONDS, 'hourly', 'ghkale_admin_watch_cron');
    }
});
// İlk kurulumda mevcut yöneticiler sessizce kaydedilir (yalnız yönetim ekranında; ön yüze sorgu eklemez).
add_action('admin_init', 'ghkale_aw_snapshot');

/** Sağlık maddesi H-22: son 7 günde eklenen yöneticiler. */
function ghkale_aw_health_check() {
    $recent = array_values(array_filter(ghkale_aw_log(), function ($e) {
        return (time() - (int) ($e['at'] ?? 0)) < 7 * DAY_IN_SECONDS;
    }));
    $admins = array_map(function ($id) {
        $u = get_userdata($id);
        return $u ? $u->user_login : '#' . $id;
    }, ghkale_aw_current_admin_ids());
    if (!$recent) {
        return array(
            'id' => 'H-22', 'label' => 'Yönetici hesapları', 'pass' => true, 'severity' => 'medium',
            'desc' => count($admins) . ' yönetici: ' . implode(', ', array_slice($admins, 0, 10)) . (count($admins) > 10 ? ' …' : '') . '. Son 7 günde yeni yönetici eklenmedi.',
            'fix' => null,
        );
    }
    $parts = array_map(function ($e) {
        return $e['login'] . ' (' . wp_date('d.m.Y H:i', $e['at']) . ($e['how'] === 'outside' ? ', doğrudan veritabanından' : '') . ')';
    }, $recent);
    $outside = array_filter($recent, function ($e) { return $e['how'] === 'outside'; });
    return array(
        'id' => 'H-22', 'label' => 'Yönetici hesapları', 'pass' => false, 'severity' => $outside ? 'high' : 'medium',
        'desc' => 'Son 7 günde yönetici eklendi: ' . implode(', ', $parts) . '. Siz ya da ekibiniz eklediyseniz sorun yok; bu uyarı 7 gün sonra kendiliğinden kalkar.',
        'fix' => 'Tanımadığınız bir hesapsa Kullanıcılar sayfasından silin, bütün yönetici parolalarını değiştirin ve tam tarama başlatın.',
    );
}
