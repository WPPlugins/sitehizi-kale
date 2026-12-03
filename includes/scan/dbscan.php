<?php
/**
 * Faz 1 DB scanner. Runs as a second phase of the same scan_id created by
 * ghkale_scan_run() (file scanner) — one unified scan record, findings from
 * both phases land in the same guvenhizi_findings table with 'source'
 * distinguishing them ('rule'/'path'/'core-deviation'/'composite' from the
 * file scanner; 'db-option'/'db-post'/'db-user' from here).
 *
 * Security note: option/post values are matched with plain regex against
 * the RAW stored string — never unserialize()'d. A crafted serialized
 * payload run through PHP's unserialize() can trigger PHP Object Injection
 * via a class's __wakeup()/__destruct(); scanning code must never do that
 * to attacker-controllable stored data. Regex against the raw string finds
 * the same substrings (eval(, base64_decode(, spam keywords, etc.) without
 * ever reconstructing an object.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_DBSCAN_MAX_VALUE_BYTES', 2 * MB_IN_BYTES);

function ghkale_dbscan_run($scan_id) {
    global $wpdb;

    $findings_count = 0;
    $findings_count += ghkale_dbscan_options($scan_id);
    $findings_count += ghkale_dbscan_posts($scan_id);
    $findings_count += ghkale_dbscan_admin_users($scan_id);
    $findings_count += ghkale_dbscan_cron($scan_id);

    return $findings_count;
}

/**
 * Scans wp_options for the same PHP-malware content rules the file scanner
 * uses (eval/base64 chains, known shell strings, etc.) — a compromised site
 * occasionally stashes its payload in an option that a rogue mu-plugin or
 * modified theme reads and eval()s at runtime, rather than dropping a
 * standalone file. Autoloaded options are checked first (they run on every
 * page load, the highest-value target); a curated list of commonly-abused
 * option names not marked autoload is also checked.
 */
function ghkale_dbscan_options($scan_id) {
    global $wpdb;
    $rules = array_values(array_filter(ghkale_scan_default_rules(), function ($r) { return $r['type'] === 'content' && empty($r['basename']); }));
    $db_rules = array_values(array_filter(ghkale_dbscan_content_rules(), function ($r) { return in_array($r['id'], ghkale_dbscan_option_rule_ids(), true); }));
    $count = 0;

    $known_targets = array('active_plugins', 'template', 'stylesheet', 'siteurl', 'home', 'admin_email', 'widget_text', 'widget_custom_html');
    $placeholders = implode(',', array_fill(0, count($known_targets), '%s'));

    $rows = $wpdb->get_results(
        $wpdb->prepare(
            "SELECT option_id, option_name, option_value FROM %i WHERE (autoload = 'yes' OR option_name IN ({$placeholders})) AND LENGTH(option_value) > 0", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- $placeholders is a generated list of %s placeholders, values passed in the array
            array_merge(array($wpdb->options), $known_targets)
        ),
        ARRAY_A
    );

    foreach ($rows as $row) {
        if (strlen($row['option_value']) > GHKALE_DBSCAN_MAX_VALUE_BYTES) continue;
        $content = $row['option_value'];

        foreach ($rules as $rule) {
            if (preg_match($rule['pattern'], $content, $m, PREG_OFFSET_CAPTURE)) {
                $snippet = mb_substr(trim($m[0][0]), 0, 200);
                ghkale_dbscan_record($scan_id, 'db-option', $rule, "wp_options#{$row['option_name']}", $snippet);
                $count++;
            }
        }
        foreach ($db_rules as $rule) {
            $snippet = ghkale_dbscan_rule_match($rule, $content);
            if ($snippet !== null) {
                ghkale_dbscan_record($scan_id, 'db-option', $rule, "wp_options#{$row['option_name']}", $snippet);
                $count++;
            }
        }
    }

    return $count;
}

/**
 * Scans post_content for hidden SEO-spam injection and untrusted external
 * script/iframe embeds. Excludes revisions and auto-drafts (noise, not
 * user-visible content) and trashed posts (already off the live site).
 */
function ghkale_dbscan_posts($scan_id) {
    global $wpdb;
    $rules = ghkale_dbscan_content_rules();
    $corroborating_ids = array_column(array_filter($rules, function ($r) { return !empty($r['requires_corroboration']); }), 'id');
    $count = 0;

    $rows = $wpdb->get_results(
        "SELECT ID, post_title, post_content FROM {$wpdb->posts}
         WHERE post_status IN ('publish','draft','private','pending')
         AND post_type NOT IN ('revision')
         AND LENGTH(post_content) > 0",
        ARRAY_A
    );

    foreach ($rows as $row) {
        if (strlen($row['post_content']) > GHKALE_DBSCAN_MAX_VALUE_BYTES) continue;
        $content = $row['post_content'];

        $matched_corroborating = array();
        $standalone_hits = array();

        foreach ($rules as $rule) {
            $snippet = ghkale_dbscan_rule_match($rule, $content);
            if ($snippet === null) continue;
            if (!empty($rule['requires_corroboration'])) {
                $matched_corroborating[] = array('rule' => $rule, 'snippet' => $snippet);
            } else {
                $standalone_hits[] = array('rule' => $rule, 'snippet' => $snippet);
            }
        }

        foreach ($standalone_hits as $hit) {
            ghkale_dbscan_record($scan_id, 'db-post', $hit['rule'], "post#{$row['ID']} ({$row['post_title']})", $hit['snippet']);
            $count++;
        }

        // Corroboration: a rule in this group only becomes a finding if at
        // least one OTHER rule in the same group also matched (e.g. hidden
        // CSS block alone is common in legitimate accordions/tabs; hidden
        // CSS block co-occurring with a pharma/casino keyword is not).
        if (count($matched_corroborating) >= 2) {
            foreach ($matched_corroborating as $hit) {
                ghkale_dbscan_record($scan_id, 'db-post', $hit['rule'], "post#{$row['ID']} ({$row['post_title']})", $hit['snippet']);
                $count++;
            }
        }
    }

    return $count;
}

/**
 * Informational only (severity 'low', not a threat verdict) -- lists
 * administrator accounts for the site owner to eyeball. This scanner has no
 * baseline of "which admins are expected" so it cannot itself judge whether
 * an account is a planted backdoor; it surfaces the full list because a
 * human recognizes their own team in a few seconds where a false-positive
 * heuristic would not.
 */
function ghkale_dbscan_admin_users($scan_id) {
    $admins = get_users(array('role' => 'administrator', 'fields' => array('ID', 'user_login', 'user_email', 'user_registered')));
    $count = 0;

    // Yeni yönetici: önceki taramada olmayan (sonradan eklenen ya da yetkisi
    // yükseltilen) hesap, ya da son 14 günde açılmış yönetici. Hacklenen
    // sitelerde en sık bırakılan arka kapı. Önceki liste yoksa (ilk tarama)
    // yalnız 14 gün kuralı çalışır.
    $known = get_option('ghkale_scan_known_admins', null);
    foreach ($admins as $admin) {
        $is_new = is_array($known) && !in_array((int) $admin->ID, $known, true);
        $is_recent = strtotime($admin->user_registered . ' UTC') > time() - 14 * DAY_IN_SECONDS;
        if ($is_new || $is_recent) {
            ghkale_dbscan_record(
                $scan_id,
                'db-user-new',
                array('id' => 'GH-DB-USER-NEW', 'severity' => $is_new ? 'high' : 'medium', 'label' => $is_new ? 'Son taramadan sonra eklenen yönetici hesabı — siz eklemediyseniz hemen silin' : 'Son 14 günde açılmış yönetici hesabı — sizin ekibinizden mi?'),
                "user#{$admin->ID}",
                "{$admin->user_login} <{$admin->user_email}> — kayıt: {$admin->user_registered}"
            );
            $count++;
        }
    }
    update_option('ghkale_scan_known_admins', array_map(function ($a) { return (int) $a->ID; }, $admins), false);

    foreach ($admins as $admin) {
        ghkale_dbscan_record(
            $scan_id,
            'db-user',
            array('id' => 'GH-DB-USER', 'severity' => 'low', 'label' => 'Yönetici hesabı — kendi ekibinizin olduğunu doğrulayın'),
            "user#{$admin->ID}",
            "{$admin->user_login} <{$admin->user_email}> — kayıt: {$admin->user_registered}"
        );
        $count++;
    }
    return $count;
}

/**
 * Zamanlanmış görevler (wp-cron): temizlenen dosyayı yeniden yazan zararlı
 * görev, hacklenen sitenin tekrar hacklenmesinin en sık nedeni. Görev adı
 * tek başına bir şey söylemez; iki somut sinyale bakılır:
 * 1) görevi çalıştıran kodun DOSYASI uploads/ içinde, wp-content kökünde
 *    ya da eval ile üretilmiş -- meşru eklenti/tema kodu bu yerlerde durmaz;
 * 2) görev argümanlarında kodlanmış yük (eval, base64, uzun base64 dizesi,
 *    dışarıdan .php/.txt çekme adresi).
 */
function ghkale_dbscan_cron($scan_id) {
    global $wp_filter;
    $crons = _get_cron_array();
    if (!is_array($crons)) {
        return 0;
    }
    $count = 0;
    $seen = array();
    foreach ($crons as $events_by_hook) {
        foreach ((array) $events_by_hook as $hook => $events) {
            if (isset($seen[$hook])) {
                continue;
            }
            $seen[$hook] = true;
            $reasons = array();

            foreach ((array) $events as $event) {
                $args = wp_json_encode($event['args'] ?? array());
                if (preg_match('~(eval|base64_decode|gzinflate|str_rot13|<\?php|https?:\\?/\\?/[^"]+\.(php|txt)\b)~i', (string) $args)
                    || preg_match('~[A-Za-z0-9+/]{200,}={0,2}~', (string) $args)) {
                    $reasons[] = 'argümanlarında kodlanmış/şüpheli içerik';
                    break;
                }
            }

            if (isset($wp_filter[$hook]) && is_object($wp_filter[$hook])) {
                foreach ($wp_filter[$hook]->callbacks as $callbacks) {
                    foreach ($callbacks as $cb) {
                        $file = ghkale_dbscan_callback_file($cb['function']);
                        if ($file === null) {
                            continue;
                        }
                        if (strpos($file, "eval()'d code") !== false) {
                            $reasons[] = 'eval ile üretilmiş kodla çalışıyor';
                            continue;
                        }
                        $rel = ghkale_rel_path($file);
                        if (preg_match('#^wp-content/uploads/#i', ghkale_canon_rel($rel)) || preg_match('#^wp-content/[^/]+\.php$#i', ghkale_canon_rel($rel))) {
                            $reasons[] = 'kodu şüpheli konumda: ' . $rel;
                        }
                    }
                }
            }

            if ($reasons) {
                ghkale_dbscan_record(
                    $scan_id,
                    'db-cron',
                    array('id' => 'GH-DB-CRON', 'severity' => 'high', 'label' => 'Şüpheli zamanlanmış görev (wp-cron) — temizlenen dosyaları yeniden yazabilir'),
                    "cron#{$hook}",
                    implode('; ', array_unique($reasons))
                );
                $count++;
            }
        }
    }
    return $count;
}

/** Bir callback'in tanımlandığı dosya; anlaşılamazsa null. */
function ghkale_dbscan_callback_file($fn) {
    try {
        if (is_string($fn) && strpos($fn, '::') !== false) {
            $fn = explode('::', $fn, 2);
        }
        if (is_array($fn) && count($fn) === 2) {
            return (new ReflectionMethod($fn[0], $fn[1]))->getFileName() ?: null;
        }
        if (is_string($fn) || $fn instanceof Closure) {
            return (new ReflectionFunction($fn))->getFileName() ?: null;
        }
        if (is_object($fn) && method_exists($fn, '__invoke')) {
            return (new ReflectionMethod($fn, '__invoke'))->getFileName() ?: null;
        }
    } catch (\Throwable $e) {
        return null;
    }
    return null;
}

function ghkale_dbscan_record($scan_id, $source, $rule, $location, $matched) {
    global $wpdb;
    $matched_json = wp_json_encode(array('label' => $rule['label'], 'snippet' => $matched));
    $wpdb->insert(ghkale_findings_table_name(), array(
        'scan_id' => $scan_id,
        'source' => $source,
        'rule_id' => $rule['id'],
        'severity' => $rule['severity'],
        'file_path' => $location,
        'line_no' => null,
        'matched' => $matched_json,
        'status' => ghkale_scan_ignore_is_ignored($rule['id'], $location, ghkale_scan_fingerprint($source, $location, $matched_json)) ? 'ignored' : 'open',
        'created_at' => current_time('mysql'),
    ));
}
