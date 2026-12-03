<?php
/**
 * Faz 1 file scanner. Decision order per finding (matches the architecture
 * doc): whitelist first (free), then rules, core deviation short-circuits
 * rule scanning on that file (a modified core file is reported on its own,
 * re-running 13 regexes over it adds noise not signal).
 *
 * Read-only. Nothing in this file writes to, moves, or deletes a scanned
 * file — Faz 1 is diagnosis only; remediation is a separate, later module
 * gated behind its own confirm step.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SCAN_MAX_FILE_BYTES', 5 * MB_IN_BYTES);
define('GHKALE_SCAN_SKIP_DIRS', array(
    '.git', 'node_modules', ghkale_content_rel() . '/cache', ghkale_uploads_rel() . '/cache',
    // Own plugin: its rule set legitimately contains the literal shell-name
    // strings it's hunting for (GH-010) — scanning it matches its own rules.
    ghkale_plugins_rel() . '/sitehizi-shield',
    // 0.9.117: klasör adı sabit değil (WordPress.org paketinde sitehizi-kale).
    // Asıl klasör plugin_dir_path() ile bulunur; yoksa Kale kendi kural
    // dosyalarını "kritik şüpheli" diye gösteriyordu.
    ghkale_rel_path(ghkale_self_dir()),
    // Translation files (.mo/.po/.l10n.php/.json) update independently of
    // core on their own schedule via translate.wordpress.org — a checksum
    // snapshot taken at $version's release constantly drifts from them even
    // on an untouched site. Real signal isn't here; content is pure string
    // data anyway, not executable logic worth rule-scanning either.
    ghkale_content_rel() . '/languages',
));

/**
 * Runs a full read-only scan and returns the scan_id. $scope is currently
 * always 'full' (whole site tree) — kept as a parameter so a later
 * incremental/queued mode can reuse this same entry point.
 */
function ghkale_scan_run($scope = 'full') {
    global $wpdb;

    $scans_table = ghkale_scans_table_name();
    $wpdb->insert($scans_table, array(
        'scope' => $scope,
        'status' => 'running',
        'started_at' => current_time('mysql'),
    ));
    $scan_id = (int) $wpdb->insert_id;

    $checksums = ghkale_scan_get_core_checksums();
    // ghkale_scan_active_rules() (Faz 4: imzalı kural kanalı) gömülü seti
    // kanaldan doğrulanmış güncellemelerle birleştirir; kanal
    // yapılandırılmamışsa saf gömülü seti döner -- davranış değişmedi.
    $rules = ghkale_scan_active_rules();
    $content_rules = array_values(array_filter($rules, function ($r) { return $r['type'] === 'content'; }));
    $path_rules = array_values(array_filter($rules, function ($r) { return $r['type'] === 'path'; }));
    $composite_rules = array_values(array_filter($rules, function ($r) { return $r['type'] === 'composite'; }));

    $files_scanned = 0;
    $files_skipped_whitelist = 0;
    $recent = array();
    $plugin_state = array();
    $baseline_state = array();
    $recent_cutoff = time() - GHKALE_RECENT_DAYS * DAY_IN_SECONDS;
    $findings_count = 0;

    try {
        foreach (ghkale_scan_iterate_files() as $abs_path) {
            $relative = ghkale_scan_relative_path($abs_path);
            $files_scanned++;
            ghkale_recent_collect($abs_path, $relative, $recent, $recent_cutoff);
            ghkale_baseline_collect($abs_path, $relative, $baseline_state);

            // Kale'nin kendi dosyası: paketteki parmak iziyle karşılaştırılır.
            $self = function_exists('ghkale_self_check') ? ghkale_self_check($abs_path, $relative) : 'not_self';
            if ($self === 'verified') {
                $files_skipped_whitelist++;
                continue;
            }
            if ($self === 'modified' || $self === 'unexpected') {
                ghkale_scan_record_finding($scan_id, 'path', array(
                    'id' => 'GH-SELF',
                    'severity' => 'high',
                    'label' => $self === 'modified'
                        ? 'SiteHızı Kale dosyası paketle gelen hâlinden farklı (eklentinin kendi dosyası değiştirilmiş)'
                        : 'SiteHızı Kale klasöründe pakette olmayan bir dosya var',
                ), $abs_path, null, $relative);
                $findings_count++;
                if ($self === 'modified') {
                    continue; // değiştirilmiş kural dosyası binlerce sahte eşleşme üretir
                }
            }

            // Eklenti dosyası wordpress.org özetini tutuyorsa temiz: kural taraması gerekmez.
            if (ghkale_plugin_checksums_check($abs_path, $relative, $plugin_state) === 'verified') {
                $files_skipped_whitelist++;
                continue;
            }

            foreach ($path_rules as $rule) {
                if (preg_match($rule['pattern'], ghkale_canon_rel($relative)) && !ghkale_scan_is_blank_index_stub($abs_path)) {
                    ghkale_scan_record_finding($scan_id, 'path', $rule, $abs_path, null, $relative);
                    $findings_count++;
                }
            }

            // get_core_checksums() also covers bundled default themes
            // (twentytwenty*), bundled plugins (akismet, hello.php) and
            // language files under wp-content/ -- those update independently
            // via their own normal theme/plugin/translation update paths and
            // drift from the release-snapshot checksum PERMANENTLY the
            // moment they're updated once, not from tampering. Confirmed
            // live via [[project_guvenhizi_scan_engine_spec]]'s core-watch.php
            // testing: 418 such files on this one site alone. wp-content/
            // paths are excluded from the core-deviation check here, but
            // still get full content/path/composite rule scanning below —
            // this only stops them being wrongly treated as "core".
            $is_core_path = isset($checksums[$relative]) && strpos(ghkale_canon_rel($relative), 'wp-content/') !== 0;
            if ($is_core_path) {
                if (ghkale_scan_core_file_matches($relative, $checksums)) {
                    $files_skipped_whitelist++;
                    continue; // whitelisted: matches official checksum, no rule scan needed
                }
                // Reported at 'medium', not 'critical': a real first run turned
                // up clean-content core files (version.php, a theme's
                // style.min.css) that legitimately don't match the
                // wordpress.org checksum API — most likely SVN-vs-ZIP
                // packaging or a provisioning-tool difference, not tampering.
                // Content rules still run below on this same file (no
                // `continue` here) so genuinely injected code earns its own
                // 'critical' finding through GH-001..GH-011 — corroboration
                // instead of trusting the checksum mismatch alone.
                ghkale_scan_record_finding($scan_id, 'core-deviation', array(
                    'id' => 'GH-CORE',
                    'severity' => 'medium',
                    'label' => 'Çekirdek dosyası wordpress.org checksum ile eşleşmiyor (paketleme farkı olabilir, içerik ayrıca kural taramasından geçer)',
                ), $abs_path, null, $relative);
                $findings_count++;
            }

            // Resim kılığındaki PHP (içerik kurallarına girmez, kendi denetimi var).
            if (ghkale_image_scan_is_image($abs_path)) {
                $img = ghkale_image_scan_check($abs_path);
                if ($img) {
                    ghkale_scan_record_finding($scan_id, 'image', $img[0], $abs_path, null, $img[1]);
                    $findings_count++;
                }
                continue;
            }

            if (!ghkale_scan_is_content_scannable($abs_path)) {
                continue;
            }

            $content = ghkale_scan_read_file($abs_path);
            if ($content === null) {
                continue;
            }

            $ext = strtolower(pathinfo($abs_path, PATHINFO_EXTENSION));
            foreach ($content_rules as $rule) {
                if (!empty($rule['basename']) && strtolower(basename($abs_path)) !== $rule['basename']) {
                    continue;
                }
                // PHP kuralları JS'e, JS kuralları PHP'ye uygulanmaz.
                if (!empty($rule['exts']) ? !in_array($ext, $rule['exts'], true) : $ext === 'js') {
                    continue;
                }
                if (preg_match($rule['pattern'], $content, $m, PREG_OFFSET_CAPTURE)) {
                    $line_no = substr_count(substr($content, 0, $m[0][1]), "\n") + 1;
                    $snippet = mb_substr(trim($m[0][0]), 0, 200);
                    ghkale_scan_record_finding($scan_id, 'rule', $rule, $abs_path, $line_no, $snippet);
                    $findings_count++;
                }
            }

            // Composite (N-of-M) rules only — not the single-pattern rules
            // above — skip vendor/third-party-dependency trees. Real test
            // found two genuine catalog/dictionary files there (a "safe"
            // wrapper library's list of every native PHP function name, an
            // SEO plugin's "power words" copywriting dictionary containing
            // "backdoor"/"exploit" as vocabulary) that legitimately mention
            // many trigger words together — exactly the failure mode N-of-M
            // scoring is prone to on any big enumerated list/dictionary
            // file. Individual high-precision rules (GH-001 etc.) still run
            // on vendor/ code normally; only the broad clustering heuristic
            // is exempted here.
            if ($ext !== 'js' && !preg_match('#(^|/)vendor(-|/)#i', $relative)) {
                foreach ($composite_rules as $rule) {
                    $hit = ghkale_scan_composite_match($rule, $content);
                    if ($hit !== null) {
                        ghkale_scan_record_finding($scan_id, 'composite', $rule, $abs_path, null, $hit);
                        $findings_count++;
                    }
                }
            }
        }

        // Second phase, same scan_id: wp_options/wp_posts/admin-user audit.
        // Runs inside this same try block so a DB-scan failure is caught by
        // the same handler below and marks the whole scan 'error' rather
        // than silently reporting a partial (file-only) result as if it
        // were the complete picture.
        ghkale_recent_save($recent, $checksums, $scan_id);
        ghkale_plugin_checksums_record($scan_id, $plugin_state);
        ghkale_baseline_finish($scan_id, $baseline_state);
        $findings_count += ghkale_dbscan_run($scan_id);
        // Kalıcı yoksay listesindekiler 'ignored' yazıldı -- bildirimde ve sayaçta yer almasınlar.
        $findings_count = ghkale_scan_open_count($scan_id);

        $wpdb->update($scans_table, array(
            'status' => 'completed',
            'files_scanned' => $files_scanned,
            'files_skipped_whitelist' => $files_skipped_whitelist,
            'findings_count' => $findings_count,
            'finished_at' => current_time('mysql'),
        ), array('id' => $scan_id));
    } catch (\Throwable $e) {
        $wpdb->update($scans_table, array(
            'status' => 'error',
            'files_scanned' => $files_scanned,
            'findings_count' => $findings_count,
            'error' => $e->getMessage(),
            'finished_at' => current_time('mysql'),
        ), array('id' => $scan_id));
    }

    if ($findings_count > 0) {
        ghkale_bridge_report('malware-finding', array(
            'scan_id' => $scan_id,
            'count' => $findings_count,
        ));
    }

    return $scan_id;
}

function ghkale_scan_open_count($scan_id) {
    global $wpdb;
    return (int) $wpdb->get_var($wpdb->prepare(
        "SELECT COUNT(*) FROM %i WHERE scan_id = %d AND status = 'open'", ghkale_findings_table_name(),
        $scan_id
    ));
}

function ghkale_scan_relative_path($abs_path) {
    return ghkale_rel_path($abs_path);
}

function ghkale_scan_is_content_scannable($abs_path) {
    // .htaccess has no file extension but is a real backdoor/WAF-bypass
    // target (GH-034) — checked by basename before the extension gate below.
    if (strtolower(basename($abs_path)) === '.htaccess') {
        return filesize($abs_path) <= GHKALE_SCAN_MAX_FILE_BYTES;
    }
    // *.l10n.php (WP's compiled-translation format, not just the shared
    // wp-content/languages/ tree already excluded elsewhere — any PLUGIN's
    // own bundled languages/ folder has these too) is pure translated-string
    // data, never executable logic. Real test: an Italian translation of a
    // security-hardening plugin's own UI strings legitimately discusses
    // "hacker"/"unsafe" as normal vocabulary and tripped GH-041.
    if (preg_match('/\.l10n\.php$/i', $abs_path)) {
        return false;
    }
    $ext = strtolower(pathinfo($abs_path, PATHINFO_EXTENSION));
    // .js yalnız 'exts' => js olan kurallarla taranır (bkz. ghkale_scan_run).
    if (!in_array($ext, array('php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'js'), true)) {
        return false;
    }
    return filesize($abs_path) <= GHKALE_SCAN_MAX_FILE_BYTES;
}

/**
 * WordPress core (and countless plugins, following its convention) drops a
 * near-empty "index.php" in every directory that shouldn't be listed —
 * `<?php // Silence is golden` and small variants of it. This is the single
 * most common file GH-012 (php-in-uploads) would otherwise flag, and it is
 * never a threat: it does nothing. Matched on size + a loose text check
 * rather than one exact string, since the convention has several wordings.
 */
function ghkale_scan_is_blank_index_stub($abs_path) {
    if (strtolower(basename($abs_path)) !== 'index.php' || filesize($abs_path) > 300) {
        return false;
    }
    $content = ghkale_scan_read_file($abs_path);
    if ($content === null) {
        return false;
    }
    $stripped = trim(preg_replace('/\s+/', ' ', $content));
    // Two known-benign shapes: the bare WP-core comment, and the same
    // comment followed by an explicit "deny and exit" (SureMail and several
    // other plugins do this instead of a no-op — still does nothing but
    // refuse the request, not a threat either way).
    return (bool) preg_match(
        '/^<\?php\s*(\/\/|\/\*)?\s*silence is golden\.?\s*\*?\/?\s*'
        . '(http_response_code\(\s*40[0-9]\s*\)\s*;\s*(exit|die)\s*(\(\s*\))?\s*;?\s*)?$/i',
        $stripped
    );
}

/**
 * "N of M" scoring, adapted from php-malware-finder's DangerousPhp rule: no
 * single one of these ~40 function names (system, posix_getuid, phpinfo,
 * proc_open...) is suspicious alone — plenty of legitimate code calls one or
 * two of them — but a single file calling `threshold`-or-more of them
 * together is a strong reconnaissance/backdoor signal no ordinary plugin
 * code produces. `exclude_if`, if present, is checked FIRST: a file that
 * only reached the threshold via escapeshellcmd/escapeshellarg-adjacent
 * legitimate shell-escaping code is let go (mirrors their "not $whitelist"
 * guard). Returns a comma-joined list of the matched names for the finding
 * snippet, or null if the rule didn't fire.
 */
function ghkale_scan_composite_match($rule, $content) {
    if (!empty($rule['exclude_if']) && preg_match($rule['exclude_if'], $content)) {
        return null;
    }
    // 'patterns' is always name => regex (never a plain indexed list) so the
    // matched-function-name list below is meaningful, not a dump of regex source.
    $matched_names = array();
    foreach ($rule['patterns'] as $name => $pattern) {
        if (preg_match($pattern, $content)) {
            $matched_names[] = $name;
        }
    }
    if (count($matched_names) < $rule['threshold']) {
        return null;
    }
    return implode(', ', $matched_names);
}

function ghkale_scan_read_file($abs_path) {
    $content = @file_get_contents($abs_path);
    return $content === false ? null : $content;
}

function ghkale_scan_record_finding($scan_id, $source, $rule, $abs_path, $line_no, $matched) {
    global $wpdb;
    $relative = ghkale_scan_relative_path($abs_path);
    $matched_json = wp_json_encode(array('label' => $rule['label'], 'snippet' => $matched));
    $ignored = ghkale_scan_ignore_is_ignored($rule['id'], $relative, ghkale_scan_fingerprint($source, $relative, $matched_json));
    $wpdb->insert(ghkale_findings_table_name(), array(
        'scan_id' => $scan_id,
        'source' => $source,
        'rule_id' => $rule['id'],
        'severity' => $rule['severity'],
        'file_path' => $relative,
        'line_no' => $line_no,
        'matched' => $matched_json,
        'status' => $ignored ? 'ignored' : 'open',
        'created_at' => current_time('mysql'),
    ));
}

/**
 * Yields absolute paths of every regular file of the site (WordPress root plus
 * content/plugin/upload folders moved outside it -- ghkale_scan_roots()), skipping the
 * directories in GHKALE_SCAN_SKIP_DIRS (cache dirs generate huge false-positive
 * volume from third-party minified bundles and add nothing — they aren't
 * PHP-executable, so they can't be a webshell regardless of content).
 */
function ghkale_scan_iterate_files() {
    foreach (ghkale_scan_roots() as $root) {
        yield from ghkale_scan_iterate_root($root);
    }
}

function ghkale_scan_iterate_root($root) {
    $iterator = new \RecursiveIteratorIterator(
        new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
        \RecursiveIteratorIterator::LEAVES_ONLY
    );

    foreach ($iterator as $file) {
        $path = $file->getPathname();
        $relative = ghkale_scan_relative_path($path);

        $skip = false;
        foreach (GHKALE_SCAN_SKIP_DIRS as $skip_dir) {
            // Kale'nin kendi klasörü: parmak izi listesi varsa atlanmaz,
            // dosya dosya listeyle karşılaştırılır (self-integrity.php).
            if (function_exists('ghkale_self_manifest') && ghkale_self_manifest() !== null
                && ($skip_dir === ghkale_self_dir_relative() || $skip_dir === ghkale_plugins_rel() . '/sitehizi-shield')
                && strpos($relative, ghkale_self_dir_relative() . '/') === 0) {
                continue;
            }
            if (strpos($relative, $skip_dir . '/') === 0 || $relative === $skip_dir) {
                $skip = true;
                break;
            }
        }
        if ($skip) {
            continue;
        }

        if ($file->isFile()) {
            yield $path;
        }
    }
}
