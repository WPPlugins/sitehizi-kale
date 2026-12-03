<?php
/**
 * `wp guvenhizi scan` — the only way to trigger Faz 1 scanning right now.
 * Deliberately CLI-only for this first slice: no admin UI, no REST route,
 * no cron trigger yet, so the blast radius of a scanner bug is "a command
 * someone runs on purpose and reads the output of," not "something that
 * silently runs on every site with the plugin active."
 */

if (!defined('ABSPATH')) {
    exit;
}
if (!defined('WP_CLI') || !WP_CLI) {
    return;
}

class GHKALE_Scan_CLI_Command {
    /**
     * Runs a full read-only scan and prints a summary + findings table.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json, or count.
     * ---
     * default: table
     * options:
     *   - table
     *   - json
     *   - count
     * ---
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi scan
     *     wp guvenhizi scan --format=json
     */
    public function scan($args, $assoc_args) {
        $format = $assoc_args['format'] ?? 'table';
        $start = microtime(true);

        \WP_CLI::log('Tarama başladı...');
        $scan_id = ghkale_scan_run('full');
        $elapsed = round(microtime(true) - $start, 1);

        global $wpdb;
        $scan = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM %i WHERE id = %d", ghkale_scans_table_name(),
            $scan_id
        ), ARRAY_A);

        if (!$scan) {
            \WP_CLI::error('Tarama kaydı okunamadı.');
            return;
        }

        \WP_CLI::log(sprintf(
            'Tamamlandı (%ss). %d dosya tarandı, %d dosya beyaz listeden atlandı, %d bulgu.',
            $elapsed,
            $scan['files_scanned'],
            $scan['files_skipped_whitelist'],
            $scan['findings_count']
        ));

        if ($scan['status'] === 'error') {
            \WP_CLI::warning('Tarama hata ile bitti: ' . $scan['error']);
        }

        if ((int) $scan['findings_count'] === 0) {
            \WP_CLI::success('Bulgu yok.');
            return;
        }

        $findings = $wpdb->get_results($wpdb->prepare(
            "SELECT rule_id, severity, source, file_path, line_no, matched
             FROM %i
             WHERE scan_id = %d ORDER BY FIELD(severity,'critical','high','medium','low'), file_path", ghkale_findings_table_name(),
            $scan_id
        ), ARRAY_A);

        $rows = array();
        foreach ($findings as $f) {
            $decoded = json_decode($f['matched'], true);
            $rows[] = array(
                'severity' => $f['severity'],
                'rule' => $f['rule_id'],
                'file' => $f['file_path'] . ($f['line_no'] ? ':' . $f['line_no'] : ''),
                'label' => $decoded['label'] ?? '',
                'snippet' => mb_substr($decoded['snippet'] ?? '', 0, 80),
            );
        }

        \WP_CLI\Utils\format_items($format, $rows, array('severity', 'rule', 'file', 'label', 'snippet'));
    }

    /**
     * Runs the 19-item health diagnostic and prints a pass/fail table.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json, or count.
     * ---
     * default: table
     * options:
     *   - table
     *   - json
     *   - count
     * ---
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi health
     */
    public function health($args, $assoc_args) {
        $format = $assoc_args['format'] ?? 'table';
        $result = ghkale_health_run();

        \WP_CLI::log("Sağlık skoru: {$result['score']}/100");

        $rows = array();
        foreach ($result['checks'] as $c) {
            $rows[] = array(
                'id' => $c['id'],
                'sonuç' => $c['pass'] ? '✅' : '❌',
                'önem' => $c['severity'],
                'kontrol' => $c['label'],
                'açıklama' => mb_substr($c['desc'], 0, 100),
            );
        }
        \WP_CLI\Utils\format_items($format, $rows, array('id', 'sonuç', 'önem', 'kontrol', 'açıklama'));
    }

    /**
     * Runs the 6-point smoke test (site up, DB reachable, login page,
     * wp-cron, REST API). Fast, not persisted -- meant to be re-run
     * before/after a risky operation to confirm the site is still alive.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json, or count.
     * ---
     * default: table
     * options:
     *   - table
     *   - json
     *   - count
     * ---
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi smoketest
     */
    public function smoketest($args, $assoc_args) {
        $format = $assoc_args['format'] ?? 'table';
        $result = ghkale_smoketest_run();

        if ($result['healthy']) {
            \WP_CLI::success('Site sağlıklı — 6/6 kontrol geçti.');
        } else {
            \WP_CLI::warning('Bazı kontroller başarısız oldu.');
        }

        $rows = array();
        foreach ($result['checks'] as $c) {
            $rows[] = array('id' => $c['id'], 'sonuç' => $c['pass'] ? '✅' : '❌', 'kontrol' => $c['label'], 'açıklama' => $c['desc']);
        }
        \WP_CLI\Utils\format_items($format, $rows, array('id', 'sonuç', 'kontrol', 'açıklama'));
    }


    /**
     * Resets directory/file permissions to 0755/0644 under the given scope.
     *
     * ## OPTIONS
     *
     * [<scope>]
     * : Path relative to the WordPress root to limit the walk to. Defaults to the whole site.
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi fix_permissions
     *     wp guvenhizi fix_permissions wp-content/uploads/some-test-dir
     */
    public function fix_permissions($args, $assoc_args) {
        $scope = $args[0] ?? '';
        $result = ghkale_reset_permissions($scope);
        if (!$result['ok']) {
            \WP_CLI::error($result['error']);
            return;
        }
        \WP_CLI::success(sprintf(
            '%d dizin düzeltildi (%d zaten doğruydu), %d dosya düzeltildi (%d zaten doğruydu).',
            $result['dirs_fixed'], $result['dirs_already_ok'], $result['files_fixed'], $result['files_already_ok']
        ));
        if ($result['errors']) {
            \WP_CLI::warning(count($result['errors']) . ' öğede izin değiştirilemedi (sahiplik uyuşmazlığı olabilir): ' . implode(', ', array_slice($result['errors'], 0, 5)) . (count($result['errors']) > 5 ? '...' : ''));
        }
    }
}

\WP_CLI::add_command('guvenhizi', 'GHKALE_Scan_CLI_Command');
