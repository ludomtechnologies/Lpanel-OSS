<?php
/**
 * Plugin Name: Lpanel administrator login
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('login_init', static function () {
    if (($_GET['lpanel_login'] ?? '') !== '1') {
        return;
    }

    header('Cache-Control: no-store');
    header('Referrer-Policy: same-origin');
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    if (!is_ssl()) {
        wp_die('HTTPS is required.', '', ['response' => 403]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        // The fragment stays out of request URLs and access logs.
        $nonce = base64_encode(random_bytes(18));
        header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        header('Content-Type: text/html; charset=UTF-8');
        echo '<!doctype html><html lang="en"><meta charset="UTF-8"><title>WordPress administrator login</title>';
        echo '<p id="status">Signing in to WordPress…</p><form method="post"><input type="hidden" name="lpanel_token"></form>';
        echo '<noscript>Enable JavaScript to open this login link.</noscript><script nonce="' . esc_attr($nonce) . '">';
        echo <<<'JS'
const token = location.hash.slice(1);
history.replaceState(null, '', location.pathname + location.search);
if (/^[0-9a-f]{32}$/.test(token)) {
    const form = document.forms[0];
    form.elements.lpanel_token.value = token;
    form.submit();
} else {
    document.getElementById('status').textContent = 'This login link is invalid or already used.';
}
JS;
        echo '</script></html>';
        exit;
    }

    $deny = static function () {
        wp_die('This login link is invalid, expired, or already used.', '', ['response' => 403]);
    };
    $token = $_POST['lpanel_token'] ?? '';
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !is_string($token) || !preg_match('/\A[0-9a-f]{32}\z/', $token)) {
        $deny();
    }

    global $wpdb;
    $name = 'lpanel_admin_login';
    $value = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name));
    $grant = is_string($value) ? json_decode($value, true) : null;
    if (!is_array($grant)
        || !is_int($grant['expires'] ?? null) || $grant['expires'] <= time()
        || !is_int($grant['user'] ?? null) || !is_string($grant['path'] ?? null)
        || $grant['path'] . 'wp-login.php' !== ($_SERVER['SCRIPT_NAME'] ?? '')
        || ($grant['origin'] ?? '') !== ($_SERVER['HTTP_ORIGIN'] ?? '')
        || !is_string($grant['digest'] ?? null)
        || !hash_equals($grant['digest'], hash('sha256', $token))) {
        $deny();
    }

    $admin = get_user_by('id', $grant['user']);
    if (!$admin || !in_array('administrator', $admin->roles, true) || !user_can($admin, 'manage_options')) {
        $deny();
    }
    // Compare and delete the exact grant. Concurrent requests can both see
    // the row, but only the request deleting it can establish a session.
    if ($wpdb->delete($wpdb->options, ['option_name' => $name, 'option_value' => $value], ['%s', '%s']) !== 1) {
        $deny();
    }
    if ($grant['expires'] <= time()) {
        $deny();
    }

    add_filter('secure_logged_in_cookie', '__return_true');
    wp_set_auth_cookie($admin->ID, false, true);
    do_action('wp_login', $admin->user_login, $admin);
    wp_safe_redirect($grant['path'] . 'wp-admin/', 303);
    exit;
}, 0);
