<?php
/**
 * Faz 1 (Teşhis MVP) storage: one table for scan findings, one for scan runs.
 * Rows are never deleted by the scanner itself — a finding's status changes
 * (open -> ignored), it isn't removed, so history/audit stays intact even
 * before the remediation module (Faz 2) exists.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_FINDINGS_TABLE', 'guvenhizi_findings');
define('GHKALE_SCANS_TABLE', 'guvenhizi_scans');
define('GHKALE_HEALTH_TABLE', 'guvenhizi_health');

function ghkale_findings_table_name() {
    global $wpdb;
    return $wpdb->prefix . GHKALE_FINDINGS_TABLE;
}

function ghkale_scans_table_name() {
    global $wpdb;
    return $wpdb->prefix . GHKALE_SCANS_TABLE;
}

function ghkale_health_table_name() {
    global $wpdb;
    return $wpdb->prefix . GHKALE_HEALTH_TABLE;
}


function ghkale_scan_install_tables() {
    global $wpdb;
    $charset_collate = $wpdb->get_charset_collate();
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';

    $scans = ghkale_scans_table_name();
    dbDelta("CREATE TABLE {$scans} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        scope VARCHAR(20) NOT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'running',
        files_scanned INT UNSIGNED NOT NULL DEFAULT 0,
        files_skipped_whitelist INT UNSIGNED NOT NULL DEFAULT 0,
        findings_count INT UNSIGNED NOT NULL DEFAULT 0,
        started_at DATETIME NOT NULL,
        finished_at DATETIME NULL,
        error TEXT NULL,
        PRIMARY KEY (id)
    ) {$charset_collate};");

    $findings = ghkale_findings_table_name();
    dbDelta("CREATE TABLE {$findings} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        scan_id BIGINT UNSIGNED NOT NULL,
        source VARCHAR(20) NOT NULL,
        rule_id VARCHAR(64) NULL,
        severity VARCHAR(20) NOT NULL,
        file_path TEXT NOT NULL,
        line_no INT UNSIGNED NULL,
        matched TEXT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'open',
        created_at DATETIME NOT NULL,
        resolved_at DATETIME NULL,
        PRIMARY KEY (id),
        KEY scan_id (scan_id),
        KEY status (status)
    ) {$charset_collate};");

    $health = ghkale_health_table_name();
    dbDelta("CREATE TABLE {$health} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        score TINYINT UNSIGNED NOT NULL,
        detail_json LONGTEXT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id)
    ) {$charset_collate};");

}
