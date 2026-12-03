<?php
/**
 * Faz 2, tool 7 of 8: Admin hesabı sıfırlama. Resets an EXISTING
 * administrator's password -- never creates a new account (a rogue admin
 * account is a compromise indicator, not a recovery tool).
 *
 * Delegates to WordPress core's own wp_set_password() rather than hand-
 * rolling the $wpdb->update() the architecture note describes: modern core
 * already does exactly that (hash via wp_hash_password(), update user_pass,
 * clear the user cache).
 *
 * IMPORTANT (found via live staging test, not assumption): wp_set_password()
 * on its own does NOT destroy the user's existing sessions -- that only
 * happens in higher-level callers (e.g. the lost-password reset flow) that
 * call session destruction separately. Since the whole point of this tool is
 * killing a compromised admin's live session, not just rotating the
 * password, we destroy all session tokens explicitly below.
 *
 * The plaintext new password is returned to the caller exactly once and is
 * NEVER written to any table (findings/health/quarantine/logs) -- unlike
 * the bridge secret (an ongoing operational credential that legitimately
 * persists), a reset password is a one-time disclosure. Callers must not
 * put it in a URL query string (server/access logs, browser history,
 * Referer headers) -- see admin-page.php's use of a short-lived transient
 * instead of a redirect query arg.
 */

if (!defined('ABSPATH')) {
    exit;
}

function ghkale_reset_admin_password($user_id, $new_password = null) {
    $user = get_userdata($user_id);
    if (!$user) {
        return array('ok' => false, 'error' => 'Kullanıcı bulunamadı.');
    }
    if (!in_array('administrator', (array) $user->roles, true)) {
        return array('ok' => false, 'error' => 'Bu kullanıcı yönetici rolünde değil — bu araç sadece yönetici hesapları için.');
    }

    if ($new_password === null) {
        $new_password = wp_generate_password(24, true, true);
    }

    // wp_set_password() hashes, updates user_pass, and invalidates the
    // password-reset key if one was pending -- but it does NOT touch
    // sessions (verified empirically), so we destroy them ourselves.
    wp_set_password($new_password, $user_id);

    if (class_exists('WP_Session_Tokens')) {
        WP_Session_Tokens::get_instance($user_id)->destroy_all();
    }

    return array(
        'ok' => true,
        'user_id' => $user_id,
        'user_login' => $user->user_login,
        'new_password' => $new_password,
    );
}
