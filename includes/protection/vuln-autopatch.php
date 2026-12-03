<?php
/**
 * Bilinen açık kontrolü. WordPress sitelerinin en sık hacklenme yolu, yaması
 * çıkmış ama güncellenmemiş eklentilerdir. Anahtar açıksa Kale günde iki kez
 * kurulu eklenti/temaları açık veritabanında (cve.php, analiz.sitehizi.com
 * önbelleği üzerinden) sorgular ve açığı olanları Sağlık ekranında güncelleme
 * bağlantısıyla gösterir. Panel sürümü ayrıca açığı olanları WordPress'in
 * kendi otomatik güncellemesine işaretler (yalnız o sürümde derlenen bölüm).
 *
 * Durumlar: 'auto' (yalnız panel sürümü: otomatik güncellenecek), 'manual'
 * (güncelleme çıkmış, elle güncellenmeli), 'no_patch' (en son sürümde bile açık
 * var ya da yaması yok: kapatılmalı), 'no_update' (yaması var ama WordPress
 * henüz güncelleme görmüyor -- ücretli eklenti lisansı vb.).
 *
 * Anahtar varsayılan KAPALI; açılana kadar eklenti listesi hiçbir yere gönderilmez.
 */

if (!defined('ABSPATH')) {
    exit;
}

ghkale_hardening_register('auto_patch', 'Bilinen Açık Kontrolü', 'Kale günde iki kez eklenti ve temalarınızı bilinen güvenlik açıkları listesinde kontrol eder ve açığı olanları, güncelleme bağlantısıyla birlikte Sağlık ekranında gösterir. Güncellemeyi siz yaparsınız. Hacklenen sitelerin çoğu, yaması çıkmış ama güncellenmemiş bir eklentiden girilir. Kontrol için kurulu eklenti ve temaların yalnız adı ve sürümü analiz.sitehizi.com\'daki açık veritabanı sorgusuna gönderilir; site adresiniz ya da içeriğiniz gönderilmez. Varsayılan kapalı.');


/** Anahtar elle açılınca: kontrolü hemen çalıştır. */
function ghkale_hardening_try_enable_auto_patch() {
    ghkale_hardening_enable('auto_patch');
    ghkale_vuln_refresh();
    return array('ok' => true);
}

add_action('ghkale_vuln_cron', 'ghkale_vuln_refresh');
add_action('init', function () {
    if (!wp_next_scheduled('ghkale_vuln_cron')) {
        wp_schedule_event(time() + 10 * MINUTE_IN_SECONDS, 'twicedaily', 'ghkale_vuln_cron');
    }
});
// Bir güncellemeden sonra durumu hemen yenile (yeni sürümde açık kapandı mı).
add_action('upgrader_process_complete', function () {
    wp_schedule_single_event(time() + 60, 'ghkale_vuln_cron');
});

/** Kurulu eklenti/temaları sorgular, durumu saklar ve döner. */
function ghkale_vuln_refresh() {
    if (!ghkale_cve_allowed()) {
        return null;
    }
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $plugin_updates = get_site_transient('update_plugins');
    $theme_updates = get_site_transient('update_themes');
    $items = array();
    $failed = 0;

    foreach (get_plugins() as $file => $d) {
        $slug = dirname($file) === '.' ? basename($file, '.php') : dirname($file);
        $r = ghkale_cve_lookup($slug, 'plugin', $d['Version']);
        if ($r === null) {
            $failed++;
            continue;
        }
        if (!empty($r['found'])) {
            $new = $plugin_updates->response[$file]->new_version ?? '';
            $items[] = ghkale_vuln_item('plugin', $file, $d['Name'] ?: $slug, $d['Version'], $r, $new);
        }
    }
    foreach (wp_get_themes() as $stylesheet => $theme) {
        $r = ghkale_cve_lookup($stylesheet, 'theme', $theme->get('Version'));
        if ($r === null) {
            $failed++;
            continue;
        }
        if (!empty($r['found'])) {
            $new = $theme_updates->response[$stylesheet]['new_version'] ?? '';
            $items[] = ghkale_vuln_item('theme', $stylesheet, $theme->get('Name') ?: $stylesheet, $theme->get('Version'), $r, $new);
        }
    }

    $state = array('checked_at' => time(), 'items' => $items, 'failed' => $failed);
    update_option('ghkale_vuln_state', $state, false);
    return $state;
}

function ghkale_vuln_item($type, $id, $name, $version, $r, $new_version) {
    $no_patch = stripos((string) ($r['remediation'] ?? ''), 'no known patch') !== false;
    if ($no_patch) {
        $status = 'no_patch';
    } elseif ($new_version && version_compare($new_version, $version, '>')) {
        $status = 'manual';
    } else {
        // Güncelleme yok: ya en son sürümde de açık var, ya da WordPress güncellemeyi göremiyor (ücretli eklenti).
        $status = 'no_update';
    }
    return array(
        'type' => $type, 'id' => $id, 'name' => $name, 'version' => $version, 'new_version' => $new_version,
        'status' => $status, 'cve' => $r['cve'] ?? '', 'rating' => $r['cvss_rating'] ?? '', 'title' => $r['title'] ?? '',
        'remediation' => $r['remediation'] ?? '',
    );
}

/** WordPress'in arka plan güncellemesi bu sitede çalışabiliyor mu (DISALLOW_FILE_MODS, AUTOMATIC_UPDATER_DISABLED, yazma izni). */
function ghkale_vuln_updater_works() {
    if (!class_exists('WP_Automatic_Updater')) {
        require_once ABSPATH . 'wp-admin/includes/class-wp-automatic-updater.php';
    }
    return !(new WP_Automatic_Updater())->is_disabled();
}

function ghkale_vuln_state() {
    // Kontrol kapalıyken eski bir sonuç "temiz" diye gösterilmesin (0.9.117).
    if (function_exists('ghkale_cve_allowed') && !ghkale_cve_allowed()) {
        return null;
    }
    $s = get_option('ghkale_vuln_state');
    return is_array($s) && isset($s['items']) ? $s : null;
}


/** Panel/Sağlık için: elle müdahale gereken öğeler (kapatılmalı ya da elle güncellenmeli). */
function ghkale_vuln_needs_action() {
    $s = ghkale_vuln_state();
    return array_values(array_filter($s['items'] ?? array(), function ($i) { return $i['status'] !== 'auto'; }));
}

/** Güncelleme bağlantısı (WordPress'in kendi güncelleme ekranı). */
function ghkale_vuln_update_url($i) {
    if ($i['type'] === 'plugin') {
        return wp_nonce_url(self_admin_url('update.php?action=upgrade-plugin&plugin=' . rawurlencode($i['id'])), 'upgrade-plugin_' . $i['id']);
    }
    return wp_nonce_url(self_admin_url('update.php?action=upgrade-theme&theme=' . rawurlencode($i['id'])), 'upgrade-theme_' . $i['id']);
}

function ghkale_vuln_status_text($i) {
    switch ($i['status']) {
        case 'auto':
            return sprintf('Güncelleme çıkmış (%s). WordPress\'in bir sonraki otomatik güncellemesinde (günde iki kez) kendiliğinden güncellenecek.', $i['new_version']);
        case 'manual':
            return sprintf('Güncelleme çıkmış (%s). "Şimdi güncelle" ile ya da Eklentiler ekranından güncelleyin.', $i['new_version']);
        case 'no_patch':
            return 'Bu açığın yaması henüz yok. Eklenti zorunlu değilse kapatın ya da yerine başka bir eklenti kullanın.';
        default:
            return 'Açığı kapatan güncelleme WordPress\'te görünmüyor. Ücretli bir eklentiyse lisansınızın etkin olduğunu kontrol edin ya da geliştiricisinin sitesinden güncelleyin; olmuyorsa kapatın.';
    }
}

/** Sağlık sayfası kartı: açığı olan eklenti/temalar ve her biri için ne yapılacağı. */
function ghkale_vuln_render_card() {
    if (function_exists('ghkale_cve_allowed') && !ghkale_cve_allowed()) {
        ?>
        <section id="gh-vuln" class="gh-card gh-block">
            <div class="gh-row">
                <div class="gh-row-main">
                    <div class="gh-row-title"><span class="gh-pill low">Kapalı</span>Eklenti ve temalardaki bilinen güvenlik açıkları kontrol edilmiyor</div>
                    <p>Bu kontrol için kurulu eklenti ve temaların yalnız adı ve sürümü açık veritabanına sorulur. Açmak için Koruma → Sertleştirme'de "<?php echo esc_html(ghkale_hardening_all_registered()['auto_patch']['label'] ?? ''); ?>" anahtarını açın.</p>
                </div>
                <a class="button gh-b sec" href="<?php echo esc_url(admin_url('admin.php?page=guvenhizi-protection&tab=sertlestirme')); ?>">Koruma ayarına git</a>
            </div>
        </section>
        <?php
        return;
    }
    $s = ghkale_vuln_state();
    if (!$s) {
        return;
    }
    $items = $s['items'];
    $chev = ghkale_ui_icon('chev', 14);
    $on = ghkale_hardening_is_enabled('auto_patch');
    ?>
    <section id="gh-vuln" class="gh-card gh-block">
        <div class="gh-row">
            <div class="gh-row-main">
                <div class="gh-row-title">
                    <?php if (!$items): ?>
                        <span class="gh-pill ok">Temiz</span>Eklenti ve temalarda bilinen güvenlik açığı yok
                    <?php else: ?>
                        <span class="gh-pill <?php echo ghkale_vuln_needs_action() ? 'high' : 'mid'; ?>"><?php echo count($items); ?></span>Güvenlik açığı olan eklenti/tema
                    <?php endif; ?>
                </div>
                <?php $vuln_note = 'Açığı olan eklentileri "Şimdi güncelle" ile güncelleyin; yaması olmayanları kapatın.'; ?>
                <p><?php echo esc_html($vuln_note); ?></p>
                <p style="color:var(--gh-ink-secondary);font-size:12px">Son kontrol: <?php echo esc_html(wp_date('d.m.Y H:i', $s['checked_at'])); ?> · CVE verisi MITRE Corporation ve Wordfence Intelligence kaynaklıdır.</p>
            </div>
        </div>
        <?php foreach ($items as $i): $pill = $i['status'] === 'auto' ? 'info' : (in_array($i['rating'], array('Critical', 'High'), true) ? 'high' : 'mid'); ?>
        <div class="gh-row">
            <div class="gh-row-main">
                <div class="gh-row-title"><span class="gh-pill <?php echo esc_attr($pill); ?>"><?php echo esc_html($i['status'] === 'auto' ? 'Otomatik' : ($i['status'] === 'no_patch' ? 'Yama yok' : 'Elle')); ?></span><?php echo esc_html($i['name'] . ' ' . $i['version']); ?></div>
                <p><?php echo esc_html(ghkale_vuln_status_text($i)); ?></p>
                <p style="color:var(--gh-ink-secondary);font-size:12px"><?php echo esc_html(trim($i['rating'] . ' · ' . $i['cve'] . ' · ' . $i['title'], ' ·')); ?></p>
            </div>
            <?php if (in_array($i['status'], array('auto', 'manual'), true)): ?>
                <a class="button gh-b <?php echo $i['status'] === 'manual' ? 'pri' : 'sec'; ?>" href="<?php echo esc_url(ghkale_vuln_update_url($i)); ?>">Şimdi güncelle</a>
            <?php else: ?>
                <a class="button gh-b sec" href="<?php echo esc_url(admin_url($i['type'] === 'plugin' ? 'plugins.php' : 'themes.php')); ?>"><?php echo $i['type'] === 'plugin' ? 'Eklentilere git' : 'Temalara git'; ?></a>
            <?php endif; ?>
        </div>
        <?php endforeach; ?>
    </section>
    <?php
}
