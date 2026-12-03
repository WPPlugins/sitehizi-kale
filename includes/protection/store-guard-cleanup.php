<?php
/**
 * Mağaza Koruması: saldırıdan kalan sahte siparişleri temizleme.
 *
 * Arka plan: 2026-10 saldırısında bir mağazada ~30.000 ödenmemiş bot
 * siparişi birikti; WooCommerce'in sipariş ekranından bunları elle silmek
 * pratikte imkânsız (sayfa başına 20, binlerce sayfa).
 *
 * Güvenlik ilkeleri:
 *  - KALICI SİLME YOK: siparişler WooCommerce çöp kutusuna taşınır
 *    ($order->delete(false)); Siparişler > Çöp'ten tek tek ya da toplu geri
 *    alınabilir, WordPress çöpü varsayılan 30 gün sonra boşaltır.
 *  - Yalnız ödenmemiş durumlar (bekliyor / başarısız / iptal) ve ödeme
 *    tarihi OLMAYAN siparişler; her sipariş taşınmadan hemen önce yeniden
 *    kontrol edilir (ödeme gelmişse atlanır).
 *  - Son 1 saatte açılan siparişlere dokunulmaz: ödeme sayfasında olan
 *    gerçek bir müşterinin siparişi "bekliyor" görünür.
 *  - Önce önizleme (sayı, örnek satırlar, en sık ürün/tutar/e-posta alan
 *    adı) ve isteğe bağlı CSV listesi; sonra onay.
 *  - İş Action Scheduler (WooCommerce ile gelir) üzerinde 200'lük
 *    partilerle arka planda yürür, durdurulabilir.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!function_exists('ghkale_ui_icon_kses_tags')) {
    /** Ortak izin listesi: includes/admin/ui.php ghkale_ui_kses_allowed(). */
    function ghkale_ui_icon_kses_tags() {
        return ghkale_ui_kses_allowed();
    }
}

define('GHKALE_SG_CLEAN_BATCH', 200);
define('GHKALE_SG_CLEAN_GROUP', 'sitehizi-shield');

/** Ekrandan/formdan gelen ölçütleri temizler. Tarihler site saatiyle Y-m-d. */
function ghkale_sg_clean_criteria($src) {
    $statuses = array_values(array_intersect((array) ($src['statuses'] ?? array()), array('pending', 'failed', 'cancelled')));
    $from = isset($src['from']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $src['from']) ? $src['from'] : wp_date('Y-m-d', time() - 7 * DAY_IN_SECONDS);
    $to = isset($src['to']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $src['to']) ? $src['to'] : wp_date('Y-m-d');
    return array(
        'statuses' => $statuses ?: array('pending', 'failed', 'cancelled'),
        'from' => $from,
        'to' => $to,
        'guest' => !empty($src['guest']) ? 1 : 0,
    );
}

/** Ölçütü wc_get_orders argümanına çevirir. Üst sınır: en geç 1 saat önce açılmış. */
function ghkale_sg_clean_query_args($c) {
    $tz = wp_timezone();
    $from = (new DateTimeImmutable($c['from'] . ' 00:00:00', $tz))->getTimestamp();
    $to = (new DateTimeImmutable($c['to'] . ' 23:59:59', $tz))->getTimestamp();
    $to = min($to, time() - HOUR_IN_SECONDS);
    $args = array(
        'type' => 'shop_order',
        'status' => array_map(function ($s) { return 'wc-' . $s; }, $c['statuses']),
        'date_created' => $from . '...' . max($from, $to),
        'return' => 'ids',
    );
    if ($c['guest']) {
        $args['customer_id'] = 0;
    }
    return $args;
}

function ghkale_sg_clean_count($c) {
    $r = wc_get_orders(ghkale_sg_clean_query_args($c) + array('limit' => 1, 'paginate' => true));
    return (int) $r->total;
}

/** Tek siparişin taşınabilir olup olmadığını SON ANDA yeniden kontrol eder. */
function ghkale_sg_clean_eligible($order, $c) {
    if (!$order || $order->get_type() !== 'shop_order') {
        return false;
    }
    if (!in_array($order->get_status(), $c['statuses'], true)) {
        return false;
    }
    if ($order->get_date_paid()) {
        return false;
    }
    if ($c['guest'] && $order->get_customer_id()) {
        return false;
    }
    $created = $order->get_date_created();
    return $created && $created->getTimestamp() <= time() - HOUR_IN_SECONDS;
}

/** Önizleme: sayılar + en yeni 10 örnek + son 300 siparişten en sık ürün/tutar/alan adı. */
function ghkale_sg_clean_preview($c) {
    $total = ghkale_sg_clean_count($c);
    $by_status = array();
    foreach ($c['statuses'] as $st) {
        $one = $c;
        $one['statuses'] = array($st);
        $by_status[$st] = ghkale_sg_clean_count($one);
    }
    $ids = wc_get_orders(ghkale_sg_clean_query_args($c) + array('limit' => 300, 'orderby' => 'date', 'order' => 'DESC'));
    $products = $amounts = $domains = array();
    $samples = array();
    foreach ($ids as $i => $id) {
        $o = wc_get_order($id);
        if (!$o) {
            continue;
        }
        $names = array();
        foreach ($o->get_items() as $item) {
            $names[] = $item->get_name();
        }
        $p = implode(' + ', $names) ?: '(ürünsüz)';
        $products[$p] = ($products[$p] ?? 0) + 1;
        $amt = wc_price($o->get_total(), array('currency' => $o->get_currency()));
        $amounts[$amt] = ($amounts[$amt] ?? 0) + 1;
        $email = strtolower($o->get_billing_email());
        $dom = strpos($email, '@') !== false ? substr($email, strpos($email, '@') + 1) : '(boş)';
        $domains[$dom] = ($domains[$dom] ?? 0) + 1;
        if ($i < 10) {
            $samples[] = array(
                'id' => $id,
                'date' => $o->get_date_created() ? $o->get_date_created()->date_i18n('d.m.Y H:i') : '',
                'status' => wc_get_order_status_name($o->get_status()),
                'email' => $email,
                'name' => trim($o->get_billing_first_name() . ' ' . $o->get_billing_last_name()),
                'total' => $amt,
                'products' => $p,
                'ip' => $o->get_customer_ip_address(),
            );
        }
    }
    arsort($products);
    arsort($amounts);
    arsort($domains);
    return array(
        'total' => $total,
        'by_status' => $by_status,
        'sampled' => count($ids),
        'products' => array_slice($products, 0, 3, true),
        'amounts' => array_slice($amounts, 0, 3, true),
        'domains' => array_slice($domains, 0, 5, true),
        'samples' => $samples,
    );
}

/* ---------------------------------------------------------------------
 * Arka plan işi
 * ------------------------------------------------------------------- */

function ghkale_sg_clean_job() {
    $j = get_option('ghkale_sg_clean_job');
    return is_array($j) ? $j : null;
}

function ghkale_sg_clean_start($c) {
    if (!function_exists('as_enqueue_async_action')) {
        return new WP_Error('no_as', 'WooCommerce arka plan iş kuyruğu (Action Scheduler) bulunamadı.');
    }
    $job = ghkale_sg_clean_job();
    if ($job && $job['state'] === 'running') {
        return new WP_Error('running', 'Bir temizlik zaten sürüyor.');
    }
    $job = array(
        'id' => wp_generate_password(8, false, false),
        'criteria' => $c,
        'state' => 'running',
        'estimate' => ghkale_sg_clean_count($c),
        'trashed' => 0,
        'skipped' => array(),
        'started' => time(),
        'updated' => time(),
        'who' => wp_get_current_user()->user_login,
    );
    update_option('ghkale_sg_clean_job', $job, false);
    as_enqueue_async_action('ghkale_sg_clean_batch', array('job' => $job['id']), GHKALE_SG_CLEAN_GROUP);
    return $job;
}

add_action('ghkale_sg_clean_batch', function ($job_id) {
    $job = ghkale_sg_clean_job();
    if (!$job || $job['id'] !== $job_id || $job['state'] !== 'running') {
        return;
    }
    $c = $job['criteria'];
    $args = ghkale_sg_clean_query_args($c) + array('limit' => GHKALE_SG_CLEAN_BATCH, 'orderby' => 'ID', 'order' => 'ASC');
    if ($job['skipped']) {
        $args['exclude'] = $job['skipped'];
    }
    $ids = wc_get_orders($args);
    $deadline = microtime(true) + 20;
    foreach ($ids as $id) {
        $o = wc_get_order($id);
        if (ghkale_sg_clean_eligible($o, $c)) {
            $o->delete(false); // çöp kutusu, kalıcı değil
            $job['trashed']++;
        } else {
            $job['skipped'][] = (int) $id;
        }
        if (microtime(true) > $deadline) {
            break;
        }
    }
    // Durdur düğmesi bu parti sürerken basıldıysa onu ezme.
    $now = ghkale_sg_clean_job();
    if (!$now || $now['id'] !== $job_id) {
        return;
    }
    if ($now['state'] !== 'running') {
        $job['state'] = $now['state'];
    }
    $job['updated'] = time();
    if (!$ids) {
        $job['state'] = 'done';
    }
    update_option('ghkale_sg_clean_job', $job, false);
    if ($job['state'] === 'running') {
        as_enqueue_async_action('ghkale_sg_clean_batch', array('job' => $job_id), GHKALE_SG_CLEAN_GROUP);
    }
});

/* ---------------------------------------------------------------------
 * Yönetici işlemleri
 * ------------------------------------------------------------------- */

add_action('admin_post_ghkale_sg_clean_start', function () {
    ghkale_sg_admin_guard('ghkale_sg_clean_start');
    $c = ghkale_sg_clean_criteria(wp_unslash($_POST)); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- nonce verified by ghkale_sg_admin_guard(); fields are sanitized individually in ghkale_sg_clean_criteria()
    $expected = isset($_POST['expected']) ? (int) $_POST['expected'] : -1; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by ghkale_sg_admin_guard()
    // Önizleme ile onay arasında sayı çok değiştiyse (ör. tarih yanlış) yeniden önizlet.
    $now = ghkale_sg_clean_count($c);
    if ($expected >= 0 && abs($now - $expected) > max(20, $expected * 0.1)) {
        ghkale_sg_admin_redirect(array('ghkale_sg_clean_changed' => $now) + ghkale_sg_clean_url_args($c));
    }
    $r = ghkale_sg_clean_start($c);
    if (is_wp_error($r)) {
        ghkale_sg_admin_redirect(array('ghkale_sg_clean_error' => rawurlencode($r->get_error_message())));
    }
    ghkale_sg_admin_redirect(array('ghkale_sg_clean_started' => 1));
});

add_action('admin_post_ghkale_sg_clean_stop', function () {
    ghkale_sg_admin_guard('ghkale_sg_clean_stop');
    $job = ghkale_sg_clean_job();
    if ($job && $job['state'] === 'running') {
        $job['state'] = 'stopped';
        $job['updated'] = time();
        update_option('ghkale_sg_clean_job', $job, false);
        if (function_exists('as_unschedule_all_actions')) {
            as_unschedule_all_actions('ghkale_sg_clean_batch', array('job' => $job['id']), GHKALE_SG_CLEAN_GROUP);
        }
    }
    ghkale_sg_admin_redirect();
});

add_action('admin_post_ghkale_sg_clean_dismiss', function () {
    ghkale_sg_admin_guard('ghkale_sg_clean_dismiss');
    $job = ghkale_sg_clean_job();
    if ($job && $job['state'] !== 'running') {
        delete_option('ghkale_sg_clean_job');
    }
    ghkale_sg_admin_redirect();
});

/**
 * Sahte siparişlerin ad/e-posta/telefon alanlarını saldırgan yazar: "=",
 * "+", "-", "@" ile başlayan hücre Excel/LibreOffice'te formül olarak
 * çalışır (CSV formül enjeksiyonu). Başına ' eklenir; sayılar dokunulmaz.
 */
function ghkale_sg_csv_cell($v) {
    $v = (string) $v;
    if ($v !== '' && !is_numeric($v) && strpbrk($v[0], "=+-@\t\r") !== false) {
        return "'" . $v;
    }
    return $v;
}

/** CSV: önizlemedeki ölçütle eşleşen TÜM siparişler (kayıt/delil için, taşımadan önce indirilir). */
add_action('admin_post_ghkale_sg_clean_csv', function () {
    ghkale_sg_admin_guard('ghkale_sg_clean_csv');
    $c = ghkale_sg_clean_criteria(wp_unslash($_POST)); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- nonce verified by ghkale_sg_admin_guard(); fields are sanitized individually in ghkale_sg_clean_criteria()
    nocache_headers();
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="sahte-siparisler-' . wp_date('Ymd-His') . '.csv"');
    $out = fopen('php://output', 'w'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    fwrite($out, "\xEF\xBB\xBF"); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    fputcsv($out, array('Sipariş', 'Tarih', 'Durum', 'Ad Soyad', 'E-posta', 'Telefon', 'IP', 'Tutar', 'Para birimi', 'Ödeme yöntemi', 'Ürünler'), ';');
    $page = 1;
    do {
        $ids = wc_get_orders(ghkale_sg_clean_query_args($c) + array('limit' => 500, 'page' => $page, 'orderby' => 'ID', 'order' => 'ASC'));
        foreach ($ids as $id) {
            $o = wc_get_order($id);
            if (!$o) {
                continue;
            }
            $names = array();
            foreach ($o->get_items() as $item) {
                $names[] = $item->get_name() . ' x' . $item->get_quantity();
            }
            fputcsv($out, array_map('ghkale_sg_csv_cell', array(
                $id,
                $o->get_date_created() ? $o->get_date_created()->date_i18n('Y-m-d H:i:s') : '',
                $o->get_status(),
                trim($o->get_billing_first_name() . ' ' . $o->get_billing_last_name()),
                $o->get_billing_email(),
                $o->get_billing_phone(),
                $o->get_customer_ip_address(),
                $o->get_total(),
                $o->get_currency(),
                $o->get_payment_method(),
                implode(' | ', $names),
            )), ';');
        }
        $page++;
        if (function_exists('wp_cache_flush_runtime')) {
            wp_cache_flush_runtime();
        }
    } while (count($ids) === 500);
    fclose($out); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- akışla okuma/yazma: dosya belleğe alınmadan parça parça işlenir; WP_Filesystem akış desteklemez
    exit;
});

function ghkale_sg_clean_url_args($c) {
    return array(
        'ghkale_clean' => 1,
        'from' => $c['from'],
        'to' => $c['to'],
        'guest' => $c['guest'],
        'statuses' => implode(',', $c['statuses']),
    );
}

function ghkale_sg_clean_hidden_fields($c) {
    echo '<input type="hidden" name="from" value="' . esc_attr($c['from']) . '">';
    echo '<input type="hidden" name="to" value="' . esc_attr($c['to']) . '">';
    echo '<input type="hidden" name="guest" value="' . (int) $c['guest'] . '">';
    foreach ($c['statuses'] as $s) {
        echo '<input type="hidden" name="statuses[]" value="' . esc_attr($s) . '">';
    }
}

function ghkale_sg_clean_render_section() {
    $muted = 'color:var(--gh-ink-secondary)';
    $job = ghkale_sg_clean_job();
    $preview_req = isset($_GET['ghkale_clean']); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
    $src = array(
        'from' => isset($_GET['from']) ? sanitize_text_field(wp_unslash($_GET['from'])) : null, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
        'to' => isset($_GET['to']) ? sanitize_text_field(wp_unslash($_GET['to'])) : null, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
        'guest' => $preview_req ? (!empty($_GET['guest']) ? 1 : 0) : 1, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
        'statuses' => isset($_GET['statuses']) ? (is_array($_GET['statuses']) ? array_map('sanitize_key', $_GET['statuses']) : explode(',', sanitize_text_field(wp_unslash($_GET['statuses'])))) : array(), // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
    );
    $c = ghkale_sg_clean_criteria($src);
    $status_labels = array('pending' => 'Ödeme bekliyor', 'failed' => 'Başarısız', 'cancelled' => 'İptal edildi');
    $open = $preview_req || $job || isset($_GET['ghkale_sg_clean_started']) || isset($_GET['ghkale_sg_clean_error']); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change
    ?>
    <details class="gh-disc" style="margin-top:.6rem"<?php echo $open ? ' open' : ''; ?>>
        <summary><?php echo wp_kses(ghkale_ui_icon('chev', 14), ghkale_ui_icon_kses_tags()); ?> Saldırıdan kalan siparişleri temizle</summary>
        <p style="<?php echo esc_attr($muted); ?>">Saldırı bittikten sonra sipariş listenizde binlerce ödenmemiş sahte sipariş kalabilir. Bu araç onları bulur, önce size gösterir, onaylarsanız WooCommerce'in <strong>çöp kutusuna</strong> taşır. Kalıcı silmez: Siparişler &gt; Çöp'ten geri alabilirsiniz, çöp 30 gün sonra kendiliğinden boşalır. Ödenmiş siparişlere ve son 1 saatte açılan siparişlere hiç dokunmaz.</p>

        <?php if (isset($_GET['ghkale_sg_clean_error'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?>
            <div class="notice notice-error"><p><?php echo esc_html(urldecode(sanitize_text_field(wp_unslash($_GET['ghkale_sg_clean_error'])))); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?></p></div>
        <?php endif; ?>

        <?php if ($job): ?>
            <?php
            $pct = $job['estimate'] > 0 ? min(100, (int) round($job['trashed'] * 100 / $job['estimate'])) : 100;
            $labels = array('running' => 'Sürüyor', 'done' => 'Bitti', 'stopped' => 'Durduruldu');
            ?>
            <div style="border:1px solid var(--gh-border);border-radius:10px;padding:.8rem 1rem;margin:.6rem 0">
                <p style="margin:0 0 .4rem"><strong>Temizlik: <?php echo esc_html($labels[$job['state']] ?? $job['state']); ?></strong> ·
                    <?php echo esc_html(sprintf('%s sipariş çöp kutusuna taşındı (tahmini toplam %s)', number_format_i18n($job['trashed']), number_format_i18n($job['estimate']))); ?>
                    <?php if ($job['skipped']): ?> · <?php echo esc_html(count($job['skipped']) . ' sipariş son kontrolde atlandı (ödeme gelmiş ya da durum değişmiş)'); ?><?php endif; ?>
                </p>
                <div style="background:var(--gh-muted-bg);border-radius:6px;height:8px;overflow:hidden"><div style="background:var(--gh-brand);height:8px;width:<?php echo (int) $pct; ?>%"></div></div>
                <p style="margin:.4rem 0 0;<?php echo esc_attr($muted); ?>">
                    <?php echo esc_html(sprintf('%s – %s, %s, %s. Başlatan: %s, %s.', gmdate('d.m.Y', strtotime($job['criteria']['from'])), gmdate('d.m.Y', strtotime($job['criteria']['to'])), implode(' / ', array_map(function ($s) use ($status_labels) { return $status_labels[$s]; }, $job['criteria']['statuses'])), $job['criteria']['guest'] ? 'yalnız misafir' : 'misafir + üye', $job['who'], wp_date('d.m.Y H:i', $job['started']))); ?>
                    <?php if ($job['state'] === 'running'): ?>Sayfayı yenileyerek ilerlemeyi görebilirsiniz; sayfayı kapatsanız da arka planda sürer.<?php endif; ?>
                </p>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:.5rem">
                    <?php if ($job['state'] === 'running'): ?>
                        <?php wp_nonce_field('ghkale_sg_clean_stop'); ?><input type="hidden" name="action" value="ghkale_sg_clean_stop">
                        <button type="submit" class="button">Durdur</button>
                    <?php else: ?>
                        <?php wp_nonce_field('ghkale_sg_clean_dismiss'); ?><input type="hidden" name="action" value="ghkale_sg_clean_dismiss">
                        <button type="submit" class="button">Kapat</button>
                        <a class="button" href="<?php echo esc_url(admin_url(class_exists('Automattic\WooCommerce\Utilities\OrderUtil') && Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled() ? 'admin.php?page=wc-orders&status=trash' : 'edit.php?post_status=trash&post_type=shop_order')); ?>">Çöp kutusunu aç</a>
                    <?php endif; ?>
                </form>
            </div>
        <?php endif; ?>

        <?php if (!$job || $job['state'] !== 'running'): ?>
        <form method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>" style="margin:.6rem 0">
            <input type="hidden" name="page" value="guvenhizi-protection">
            <input type="hidden" name="tab" value="magaza">
            <input type="hidden" name="ghkale_clean" value="1">
            <p>Tarih: <input type="date" name="from" value="<?php echo esc_attr($c['from']); ?>"> – <input type="date" name="to" value="<?php echo esc_attr($c['to']); ?>"></p>
            <p>Durum:
                <?php foreach ($status_labels as $k => $l): ?>
                    <label style="margin-right:.8rem"><input type="checkbox" name="statuses[]" value="<?php echo esc_attr($k); ?>" <?php checked(in_array($k, $c['statuses'], true)); ?>> <?php echo esc_html($l); ?></label>
                <?php endforeach; ?>
            </p>
            <p><label><input type="checkbox" name="guest" value="1" <?php checked($c['guest'], 1); ?>> Yalnız misafir siparişleri (üye hesabıyla verilenlere dokunma)</label></p>
            <button type="submit" class="button">Bul ve göster</button>
        </form>
        <?php endif; ?>

        <?php if ($preview_req && (!$job || $job['state'] !== 'running')): $pv = ghkale_sg_clean_preview($c); ?>
            <?php if (isset($_GET['ghkale_sg_clean_changed'])): // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?>
                <div class="notice notice-warning"><p>Önizlemeden sonra sayı değişti (şimdi <?php echo (int) $_GET['ghkale_sg_clean_changed']; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display parameter, no state change ?>). Lütfen aşağıdaki listeyi yeniden kontrol edip tekrar onaylayın.</p></div>
            <?php endif; ?>
            <?php if (!$pv['total']): ?>
                <p><strong>Bu ölçütlere uyan sipariş yok.</strong></p>
            <?php else: ?>
                <p><strong><?php echo esc_html(number_format_i18n($pv['total'])); ?> sipariş bulundu</strong>
                    (<?php echo esc_html(implode(', ', array_map(function ($k, $n) use ($status_labels) { return $status_labels[$k] . ' ' . number_format_i18n($n); }, array_keys($pv['by_status']), $pv['by_status']))); ?>).</p>
                <p style="<?php echo esc_attr($muted); ?>">Son <?php echo (int) $pv['sampled']; ?> siparişte en sık görülenler. Saldırıda bunlar genellikle hep aynıdır:</p>
                <ul class="gh-flist">
                    <li><span>Ürün</span><span><?php echo esc_html(implode(' · ', array_map(function ($k, $n) { return $k . ' (' . $n . ')'; }, array_keys($pv['products']), $pv['products']))); ?></span></li>
                    <li><span>Tutar</span><span><?php echo wp_kses_post(implode(' · ', array_map(function ($k, $n) { return $k . ' (' . $n . ')'; }, array_keys($pv['amounts']), $pv['amounts']))); ?></span></li>
                    <li><span>E-posta alan adı</span><span><?php echo esc_html(implode(' · ', array_map(function ($k, $n) { return $k . ' (' . $n . ')'; }, array_keys($pv['domains']), $pv['domains']))); ?></span></li>
                </ul>
                <table class="widefat striped" style="margin-top:.6rem">
                    <thead><tr><th>Sipariş</th><th>Tarih</th><th>Durum</th><th>Ad</th><th>E-posta</th><th>Tutar</th><th>IP</th></tr></thead>
                    <tbody>
                    <?php foreach ($pv['samples'] as $r): ?>
                        <tr><td>#<?php echo (int) $r['id']; ?></td><td><?php echo esc_html($r['date']); ?></td><td><?php echo esc_html($r['status']); ?></td><td><?php echo esc_html($r['name']); ?></td><td><?php echo esc_html($r['email']); ?></td><td><?php echo wp_kses_post($r['total']); ?></td><td><code><?php echo esc_html($r['ip']); ?></code></td></tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                <p style="<?php echo esc_attr($muted); ?>">İlk 10 sipariş gösteriliyor. Aralarında gerçek bir müşteri görürseniz tarihi daraltın ya da "Yalnız misafir"i işaretleyin.</p>
                <div class="gh-actions">
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <?php wp_nonce_field('ghkale_sg_clean_csv'); ?><input type="hidden" name="action" value="ghkale_sg_clean_csv">
                        <?php ghkale_sg_clean_hidden_fields($c); ?>
                        <button type="submit" class="button">Listenin tamamını indir (CSV)</button>
                    </form>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('<?php echo esc_js(number_format_i18n($pv['total'])); ?> sipariş çöp kutusuna taşınacak. 30 gün içinde geri alınabilir. Devam edilsin mi?');">
                        <?php wp_nonce_field('ghkale_sg_clean_start'); ?><input type="hidden" name="action" value="ghkale_sg_clean_start">
                        <?php ghkale_sg_clean_hidden_fields($c); ?>
                        <input type="hidden" name="expected" value="<?php echo (int) $pv['total']; ?>">
                        <button type="submit" class="button button-primary"><?php echo esc_html(number_format_i18n($pv['total'])); ?> siparişi çöp kutusuna taşı</button>
                    </form>
                </div>
            <?php endif; ?>
        <?php endif; ?>
    </details>
    <?php
}
