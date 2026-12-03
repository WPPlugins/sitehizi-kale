<?php
/**
 * Son değişen dosyalar: zararlı kod eklenen sitelerde birkaç dosya yakın
 * zamanda değişir ("find -mtime -7" ile bakılan şey). Ham liste işe yaramaz
 * -- güncellemeler yüzlerce dosya değiştirir -- bu yüzden tarama sırasında
 * toplanan dosyalar sınıflanır:
 *
 *  - Çekirdek: değişmiş ama wordpress.org orijinaliyle aynı = güncelleme;
 *    farklı ya da WordPress'te hiç olmayan dosya = dikkat.
 *  - Eklenti/tema: aynı klasörde dosyaların çoğu aynı yarım saatte
 *    değiştiyse güncelleme kümesi; kümenin dışında tek başına değişen
 *    dosya = dikkat (güncelleme tüm dosyaları birlikte yazar).
 *  - uploads içinde PHP = yüksek dikkat; mu-plugins / wp-content kökü =
 *    dikkat; wp-config.php, .htaccess, .user.ini ve önbellek drop-in'leri
 *    eklentilerin de yazdığı "ayar dosyaları" olarak ayrı gösterilir.
 *
 * Zaman: max(mtime, ctime). Saldırgan touch ile mtime'ı geriye alabilir,
 * ctime'ı alamaz. Tarama ayrıca dosya gezmez; ghkale_scan_run döngüsü
 * ghkale_recent_collect() çağırır.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_RECENT_DAYS', 7);
define('GHKALE_RECENT_MAX_FILES', 20000);
/** Bu süre içinde birlikte değişen dosyalar tek güncelleme sayılır. */
define('GHKALE_RECENT_CLUSTER_SECONDS', 30 * MINUTE_IN_SECONDS);

function ghkale_recent_is_watched($relative) {
    $base = strtolower(basename($relative));
    if ($base === '.htaccess' || $base === '.user.ini') {
        return true;
    }
    return (bool) preg_match('~\.(php\d?|phtml|phar)$~i', $base);
}

/** Tarama döngüsünden her dosya için çağrılır. */
function ghkale_recent_collect($abs_path, $relative, &$list, $cutoff) {
    if (count($list) >= GHKALE_RECENT_MAX_FILES || !ghkale_recent_is_watched($relative)) {
        return;
    }
    if (strpos(ghkale_canon_rel($relative), 'wp-content/uploads/sitehizi-shield-quarantine/') === 0) {
        return;
    }
    $t = max((int) @filemtime($abs_path), (int) @filectime($abs_path));
    if ($t >= $cutoff) {
        $list[$relative] = $t;
    }
}

/** Dosyanın ait olduğu grup: array(anahtar, tür). */
function ghkale_recent_group_of($relative) {
    $relative = ghkale_canon_rel($relative);
    if (strpos($relative, 'wp-content/') !== 0) {
        return array('core', 'core');
    }
    $parts = explode('/', $relative);
    if (($parts[1] === 'plugins' || $parts[1] === 'themes') && count($parts) > 3) {
        return array($parts[1] . ':' . $parts[2], $parts[1]);
    }
    if ($parts[1] === 'uploads') {
        return array('uploads', 'uploads');
    }
    if ($parts[1] === 'mu-plugins') {
        return array('mu', 'mu');
    }
    return array('wpcontent', 'wpcontent');
}

/** Bir zaman listesinde en kalabalık pencere: array(başlangıç, bitiş, adet). */
function ghkale_recent_largest_cluster($times) {
    sort($times);
    $best = array(0, 0, 0);
    $j = 0;
    $n = count($times);
    for ($i = 0; $i < $n; $i++) {
        while ($times[$i] - $times[$j] > GHKALE_RECENT_CLUSTER_SECONDS) {
            $j++;
        }
        if ($i - $j + 1 > $best[2]) {
            $best = array($times[$j], $times[$i], $i - $j + 1);
        }
    }
    return $best;
}

/** Hosting firmasının ya da kurulu bir eklentinin kendi dosyasıysa açıklaması, değilse ''. */
function ghkale_recent_hosting_file($relative) {
    $relative = ghkale_canon_rel($relative); // yalnız desen eşleştirmesi; disk yolu kurulmaz
    $known = array(
        '~^wp-content/mu-plugins/xcloud-[^/]+\.php$~' => 'xCloud',
        '~^wp-content/mu-plugins/kinsta-mu-plugins(\.php|/)~' => 'Kinsta',
        '~^wp-content/mu-plugins/(wpengine-common/|mu-plugin\.php$|wpe-[^/]+\.php$)~' => 'WP Engine',
        '~^wp-content/mu-plugins/(sso|gd-system-plugin)(\.php|/)~' => 'GoDaddy',
        '~^wp-content/mu-plugins/(endurance-[^/]+|sso)\.php$~' => 'Bluehost',
        '~^wp-content/mu-plugins/sg-[^/]+\.php$~' => 'SiteGround',
        '~^wp-content/mu-plugins/(wp-toolkit|plesk)[^/]*\.php$~' => 'Plesk WP Toolkit',
        '~^wp-content/mu-plugins/(cpanel|wp-toolkit-cpanel)[^/]*\.php$~' => 'cPanel',
    );
    foreach ($known as $re => $who) {
        if (preg_match($re, $relative)) {
            return $who . ' hosting dosyası';
        }
    }
    // Kurulu eklentilerin wp-content köküne yazdığı kendi ayar dosyaları.
    $plugin_files = array(
        '~^wp-content/\.litespeed_conf\.php$~' => array('litespeed-cache', 'LiteSpeed Cache'),
        '~^wp-content/wp-cache-config\.php$~' => array('wp-super-cache', 'WP Super Cache'),
        '~^wp-content/wp-rocket-config/~' => array('wp-rocket', 'WP Rocket'),
        '~^wp-content/w3tc-config/~' => array('w3-total-cache', 'W3 Total Cache'),
        '~^wordfence-waf\.php$~' => array('wordfence', 'Wordfence'),
    );
    foreach ($plugin_files as $re => $owner) {
        if (preg_match($re, $relative) && ghkale_plugin_installed($owner[0])) {
            return $owner[1] . ' ayar dosyası';
        }
    }
    return '';
}

/** Toplanan dosyaları sınıflar ve saklar. */
function ghkale_recent_save($list, $checksums, $scan_id) {
    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $plugin_names = array();
    foreach (get_plugins() as $file => $data) {
        $plugin_names[dirname($file)] = $data['Name'];
    }
    $c = ghkale_content_rel();
    $config_names = array('wp-config.php', '.htaccess', '.user.ini', $c . '/advanced-cache.php', $c . '/object-cache.php', $c . '/db.php');
    $rescue_src = dirname(GHKALE_SHIELD_PLUGIN_FILE) . '/includes/rescue/gh-shield-rescue.php';

    $groups = array();
    $attention = array();
    $config = array();
    foreach ($list as $rel => $t) {
        $base = basename($rel);
        if (in_array($rel, $config_names, true) || $base === '.htaccess' || $base === '.user.ini') {
            $config[] = array('path' => $rel, 't' => $t);
            continue;
        }
        if (ghkale_scan_is_blank_index_stub(ghkale_abs_path($rel))) {
            continue; // WordPress'in boş "dizin listelemesin" dosyası.
        }
        $host_file = ghkale_recent_hosting_file($rel);
        if ($host_file) {
            $config[] = array('path' => $rel, 't' => $t, 'note' => $host_file);
            continue;
        }
        if ($rel === ghkale_mu_rel() . '/gh-shield-rescue.php' && is_readable($rescue_src) && md5_file(ghkale_abs_path($rel)) === md5_file($rescue_src)) {
            continue; // Kale'nin kendi kurtarma kapısı, güncellemeyle yenilendi.
        }
        list($key, $kind) = ghkale_recent_group_of($rel);
        if ($kind === 'core') {
            if (isset($checksums[$rel]) && ghkale_scan_core_file_matches($rel, $checksums)) {
                $groups['core']['times'][] = $t;
                continue;
            }
            $attention[] = array('path' => $rel, 't' => $t, 'level' => 'high', 'why' => isset($checksums[$rel])
                ? 'WordPress çekirdek dosyası ve wordpress.org\'daki orijinalinden farklı.'
                : 'WordPress klasörlerinde, ama WordPress\'in kendi dosyalarından biri değil.');
            continue;
        }
        if ($kind === 'uploads') {
            $attention[] = array('path' => $rel, 't' => $t, 'level' => 'high', 'why' => 'Yükleme klasörü yalnız resim ve belge içindir; orada PHP dosyası olmamalı.');
            continue;
        }
        if ($kind === 'mu' || $kind === 'wpcontent') {
            $attention[] = array('path' => $rel, 't' => $t, 'level' => 'mid', 'why' => $kind === 'mu'
                ? 'Her sayfada otomatik çalışan (mu-plugins) dosya. Siz ya da bir eklenti eklemediyse bakın.'
                : 'wp-content klasörünün kökünde PHP dosyası. Bir eklentiye ait değilse bakın.');
            continue;
        }
        $groups[$key]['files'][$rel] = $t;
    }

    $updates = array();
    if (!empty($groups['core']['times'])) {
        $tt = $groups['core']['times'];
        $updates[] = array('label' => 'WordPress çekirdeği', 'note' => 'hepsi wordpress.org orijinaliyle aynı', 'count' => count($tt), 'from' => min($tt), 'to' => max($tt));
        unset($groups['core']);
    }
    foreach ($groups as $key => $g) {
        list($kind, $slug) = explode(':', $key, 2);
        $name = $kind === 'plugins' ? ($plugin_names[$slug] ?? $slug) : (wp_get_theme($slug)->exists() ? wp_get_theme($slug)->get('Name') : $slug);
        $times = array_values($g['files']);
        list($from, $to, $n) = ghkale_recent_largest_cluster($times);
        $is_update = $n >= 3;
        if ($is_update) {
            $updates[] = array('label' => $name, 'note' => $kind === 'plugins' ? 'eklenti' : 'tema', 'count' => $n, 'from' => $from, 'to' => $to);
        }
        foreach ($g['files'] as $rel => $t) {
            if ($is_update && $t >= $from && $t <= $to) {
                continue;
            }
            $attention[] = array('path' => $rel, 't' => $t, 'level' => 'mid', 'why' => $is_update
                ? sprintf('"%s" güncellemesinden ayrı bir zamanda, tek başına değişmiş.', $name)
                : sprintf('"%s" içinde yalnız bu dosya değişmiş; güncelleme dosyaları toplu yeniler.', $name));
        }
    }

    usort($updates, function ($a, $b) { return $b['to'] - $a['to']; });
    usort($attention, function ($a, $b) {
        return $a['level'] === $b['level'] ? $b['t'] - $a['t'] : ($a['level'] === 'high' ? -1 : 1);
    });
    usort($config, function ($a, $b) { return $b['t'] - $a['t']; });

    update_option('ghkale_recent_changes', array(
        'scan_id' => (int) $scan_id,
        'at' => time(),
        'days' => GHKALE_RECENT_DAYS,
        'total' => count($list),
        'capped' => count($list) >= GHKALE_RECENT_MAX_FILES,
        'updates' => $updates,
        'attention' => array_slice($attention, 0, 200),
        'attention_total' => count($attention),
        'config' => array_slice($config, 0, 50),
    ), false);
}

function ghkale_recent_get() {
    $r = get_option('ghkale_recent_changes');
    return is_array($r) && isset($r['updates']) ? $r : null;
}

/** Tarama sayfası bölümü. */
function ghkale_recent_render_section() {
    $r = ghkale_recent_get();
    if (!$r) {
        ?>
    <section id="gh-recent" class="gh-block" aria-labelledby="gh-h-recent">
        <div class="gh-block-head">
            <h2 id="gh-h-recent" class="gh-h2">Son <?php echo (int) GHKALE_RECENT_DAYS; ?> günde değişen dosyalar</h2>
            <p>Siteye zararlı kod eklendiğinde genelde birkaç dosya yakın zamanda değişir. Bu liste, güncellemeleri ayırıp tek başına değişen dosyaları gösterir.</p>
        </div>
        <div class="gh-card"><div class="gh-row">
            <div class="gh-row-main"><p>Henüz hesaplanmadı. Liste tam tarama sırasında çıkarılır; bir tarama başlatın.</p></div>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('ghkale_run_scan'); ?>
                <input type="hidden" name="action" value="ghkale_run_scan">
                <button type="submit" class="button gh-b sec">Taramayı başlat</button>
            </form>
        </div></div>
    </section>
        <?php
        return;
    }
    $chev = ghkale_ui_icon('chev', 14);
    $att = $r['attention'];
    $upd_files = array_sum(wp_list_pluck($r['updates'], 'count'));
    $fmt = function ($t) { return wp_date('d.m H:i', $t); };
    $range = function ($u) use ($fmt) {
        return wp_date('d.m', $u['from']) === wp_date('d.m', $u['to']) ? $fmt($u['to']) : wp_date('d.m', $u['from']) . '–' . wp_date('d.m', $u['to']);
    };
    ?>
    <section id="gh-recent" class="gh-block" aria-labelledby="gh-h-recent">
        <div class="gh-block-head">
            <h2 id="gh-h-recent" class="gh-h2">Son <?php echo (int) $r['days']; ?> günde değişen dosyalar
                <?php if ($r['attention_total']): ?><span class="gh-pill mid"><?php echo (int) $r['attention_total']; ?></span><?php endif; ?></h2>
            <p>Siteye zararlı kod eklendiğinde genelde birkaç dosya yakın zamanda değişir. Güncellemeler de dosya değiştirdiği için onları ayırdık; bakmanız gerekenler tek başına değişen dosyalar.</p>
        </div>
        <div class="gh-card">
            <?php if (!$att): ?>
            <div class="gh-row"><div class="gh-row-main">
                <div class="gh-row-title"><span class="gh-pill ok">Temiz</span>Güncellemeler dışında değişen dosya yok</div>
                <p><?php echo esc_html(sprintf('%s dosya değişmiş; hepsi aşağıdaki güncellemelerden geliyor.', number_format_i18n($upd_files))); ?></p>
            </div></div>
            <?php else: ?>
                <?php foreach ($att as $a): ?>
                <div class="gh-row"><div class="gh-row-main">
                    <div class="gh-row-title"><span class="gh-pill <?php echo $a['level'] === 'high' ? 'high' : 'mid'; ?>"><?php echo $a['level'] === 'high' ? 'Önemli' : 'Bakın'; ?></span><code><?php echo esc_html($a['path']); ?></code></div>
                    <p><?php echo esc_html($a['why']); ?> <span style="color:var(--gh-ink-secondary)">· <?php echo esc_html($fmt($a['t'])); ?></span></p>
                </div></div>
                <?php endforeach; ?>
                <?php if ($r['attention_total'] > count($att)): ?><p style="padding:.5rem 1.35rem;margin:0"><?php echo (int) ($r['attention_total'] - count($att)); ?> dosya daha var.</p><?php endif; ?>
            <?php endif; ?>

            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Bu dosyaya nasıl bakarım?</summary>
                <div class="gh-spaced" style="padding:0 1.35rem 1rem;font-size:0.86rem;line-height:1.6">
                    <p><b>Tanıyorsanız sorun yok.</b> O gün siz ya da geliştiriciniz bir şey kurduysa, düzenlediyseniz değişiklik normaldir.</p>
                    <p><b>Tanımıyorsanız</b> hosting panelinin dosya yöneticisinden açın. Okunamayan uzun karakter dizileri, <code>eval</code>, <code>base64_decode</code> ya da başka siteye yönlendiren kod görürseniz yukarıdan tam tarama başlatın; Kale bilinen zararlı kalıpları bulgu olarak gösterir.</p>
                    <p><b>Emin olamıyorsanız</b> dosyayı silmeyin; destek@sitehizi.com adresine dosya yolunu yazın.</p>
                </div>
            </details>

            <?php if ($r['config']): ?>
            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Değişen ayar ve hosting dosyaları (<?php echo count($r['config']); ?>)</summary>
                <p style="margin:0;padding:0 1.35rem .5rem;font-size:0.86rem;line-height:1.6">Bu dosyaları eklentiler ve hosting firması da yazar (önbellek, güvenlik, yönlendirme ayarı değişince). Bu tarihlerde bir ayar değiştirdiyseniz normaldir.</p>
                <ul class="gh-flist">
                    <?php foreach ($r['config'] as $c): ?><li><span><?php echo esc_html($c['path']); ?><?php if (!empty($c['note'])): ?> <span style="color:var(--gh-ink-secondary)">· <?php echo esc_html($c['note']); ?></span><?php endif; ?></span><span style="color:var(--gh-ink-secondary)"><?php echo esc_html($fmt($c['t'])); ?></span></li><?php endforeach; ?>
                </ul>
            </details>
            <?php endif; ?>

            <?php $bl = get_option('ghkale_baseline_summary'); if (is_array($bl) && $bl): ?>
            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Ücretli eklenti ve temalar: kayıtla karşılaştırılıyor (<?php echo count($bl); ?>)</summary>
                <p style="margin:0;padding:0 1.35rem .5rem;font-size:0.86rem;line-height:1.6">Bunların wordpress.org'da resmi özeti yok. Kale ilk taramada dosyalarının parmak izini kaydeder; sürüm değişmeden bir dosya değişirse ya da yeni PHP dosyası eklenirse bulgu olarak gösterir. Güncellemede kayıt yenilenir.</p>
                <ul class="gh-flist">
                    <?php foreach ($bl as $b): ?><li><span><?php echo esc_html($b['name'] . ' ' . $b['version']); ?></span><span style="color:var(--gh-ink-secondary)"><?php echo esc_html((int) $b['files'] . ' dosya · ' . wp_date('d.m.Y', $b['at']) . ' tarihli kayıt'); ?></span></li><?php endforeach; ?>
                </ul>
            </details>
            <?php endif; ?>

            <?php if ($r['updates']): ?>
            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_ui_kses_allowed()); ?> Güncellemeler (<?php echo count($r['updates']); ?> grup, <?php echo esc_html(number_format_i18n($upd_files)); ?> dosya)</summary>
                <ul class="gh-flist">
                    <?php foreach ($r['updates'] as $u): ?><li><span><?php echo esc_html($u['label']); ?> <span style="color:var(--gh-ink-secondary)">· <?php echo esc_html($u['note']); ?></span></span><span style="color:var(--gh-ink-secondary)"><?php echo esc_html(number_format_i18n($u['count']) . ' dosya · ' . $range($u)); ?></span></li><?php endforeach; ?>
                </ul>
            </details>
            <?php endif; ?>
        </div>
        <p style="margin:.5rem 0 0;font-size:12px;color:var(--gh-ink-secondary)">Son taramada hesaplandı: <?php echo esc_html(ghkale_ui_ago(wp_date('Y-m-d H:i:s', $r['at']))); ?>.<?php if (!empty($r['capped'])) echo ' Çok fazla dosya değiştiği için liste kısaltıldı.'; ?></p>
    </section>
    <?php
}
