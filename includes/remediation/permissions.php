<?php
/**
 * Faz 2, tool 6 of 8: İzin sıfırlama (permission reset). Directories -> 0755,
 * files -> 0644 -- the standard WordPress-recommended baseline. Purely
 * additive/corrective, never destructive: chmod doesn't touch content, so
 * this tool has no quarantine/backup step (there's nothing to lose).
 *
 * Deliberately does NOT attempt chown, per the architecture note ("chown
 * only if PHP runs as the same user"): on the shared/managed hosting this
 * product targets, PHP already runs as the site's own dedicated user with
 * correct ownership (that's how PHP can write to the files at all) --
 * chown would either be a no-op or, if attempted incorrectly, risk locking
 * the site out of its own files. Skipping it entirely removes that failure
 * mode rather than trying to detect it perfectly.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_PERM_DIR_MODE', 0755);
define('GHKALE_PERM_FILE_MODE', 0644);
define('GHKALE_PERM_SKIP_DIRS', array('.git', '.svn', 'node_modules'));

/**
 * $relative_scope: '' = whole site (every folder in ghkale_scan_roots());
 * otherwise a path relative to the WordPress root to limit the walk to (used for targeted fixes and,
 * during development, for testing on a narrow directory before trusting a
 * full-site run).
 */
function ghkale_reset_permissions($relative_scope = '') {
    $roots = $relative_scope === '' ? ghkale_scan_roots() : array(ghkale_abs_path($relative_scope));
    foreach ($roots as $root) {
        if (!is_dir($root)) {
            return array('ok' => false, 'error' => 'Belirtilen konum bir dizin değil: ' . $relative_scope);
        }
    }

    $dirs_fixed = 0;
    $files_fixed = 0;
    $dirs_already_ok = 0;
    $files_already_ok = 0;
    $errors = array();

    foreach ($roots as $root) {
    $iterator = new \RecursiveIteratorIterator(
        new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
        \RecursiveIteratorIterator::SELF_FIRST
    );

    foreach ($iterator as $item) {
        $relative = ghkale_rel_path($item->getPathname());
        $skip = false;
        foreach (GHKALE_PERM_SKIP_DIRS as $skip_dir) {
            if (strpos($relative, $skip_dir . '/') === 0 || $relative === $skip_dir) {
                $skip = true;
                break;
            }
        }
        if ($skip) {
            continue;
        }

        if ($item->isDir()) {
            $current = fileperms($item->getPathname()) & 0777;
            if ($current === GHKALE_PERM_DIR_MODE) {
                $dirs_already_ok++;
                continue;
            }
            if (ghkale_fs_chmod($item->getPathname(), GHKALE_PERM_DIR_MODE)) {
                $dirs_fixed++;
            } else {
                $errors[] = $relative;
            }
        } elseif ($item->isFile()) {
            $current = fileperms($item->getPathname()) & 0777;
            if ($current === GHKALE_PERM_FILE_MODE) {
                $files_already_ok++;
                continue;
            }
            if (ghkale_fs_chmod($item->getPathname(), GHKALE_PERM_FILE_MODE)) {
                $files_fixed++;
            } else {
                $errors[] = $relative;
            }
        }
    }
    }

    return array(
        'ok' => true,
        'dirs_fixed' => $dirs_fixed,
        'files_fixed' => $files_fixed,
        'dirs_already_ok' => $dirs_already_ok,
        'files_already_ok' => $files_already_ok,
        'errors' => $errors, // paths ghkale_fs_chmod() itself refused (owner mismatch etc.) — reported, not fatal
    );
}
