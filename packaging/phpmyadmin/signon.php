<?php
declare(strict_types=1);

$token = $_GET['t'] ?? null;
if ($_SERVER['REQUEST_METHOD'] !== 'GET' || !is_string($token)
    || !preg_match('/\A([A-Za-z0-9_-]{43})\.([a-f0-9]{64})\z/', $token, $parts)
    || !hash_equals(hash_hmac('sha256', $parts[1], $lpanelBinding), $parts[2])) {
    lpanelPmaError(401, 'Open phpMyAdmin from the Databases page.');
}

$socket = @stream_socket_client('unix:///run/lpanel-pma/exchange.sock', $errno, $error, 2);
if ($socket === false) {
    lpanelPmaError(503, 'The phpMyAdmin sign-on service is unavailable.');
}
stream_set_timeout($socket, 10);
$body = json_encode(['token' => $token], JSON_THROW_ON_ERROR);
$request = "POST /api/internal/phpmyadmin/exchange HTTP/1.0\r\nHost: localhost\r\n"
    . "Content-Type: application/json\r\nContent-Length: " . strlen($body) . "\r\n\r\n" . $body;
$response = @fwrite($socket, $request) === strlen($request)
    ? @stream_get_contents($socket, 4097)
    : false;
fclose($socket);
if ($response === false || strlen($response) > 4096 || !str_contains($response, "\r\n\r\n")) {
    lpanelPmaError(503, 'The phpMyAdmin sign-on service is unavailable.');
}
[$headers, $result] = explode("\r\n\r\n", $response, 2);
$status = (int) (explode(' ', $headers, 3)[1] ?? 0);
if ($status === 401 || $status === 403 || $status === 404 || $status === 409) {
    lpanelPmaError($status, 'This phpMyAdmin login could not be opened. Start again from the Databases page.');
}
if ($status !== 200) {
    lpanelPmaError(503, 'The phpMyAdmin sign-on service is unavailable.');
}
$login = json_decode($result, true);
if (!is_array($login) || !is_string($login['username'] ?? null)
    || !is_string($login['password'] ?? null) || !is_string($login['database'] ?? null)
    || !is_int($login['expires_at'] ?? null) || $login['expires_at'] <= time()) {
    lpanelPmaError(503, 'The phpMyAdmin sign-on service is unavailable.');
}
$adminGrant = $login['admin_grant'] ?? null;
if ($lpanelAdminLaunch && (!is_string($adminGrant)
        || !preg_match('/\A[1-9][0-9]{0,18}\.[0-9]{1,12}\.[a-f0-9]{64}\z/', $adminGrant))) {
    lpanelPmaError(503, 'The phpMyAdmin sign-on service is unavailable.');
}

function lpanelPmaWriteSession(string $name, array $data): string
{
    session_name($name);
    session_id('');
    if (!@session_start(['use_cookies' => false, 'use_only_cookies' => true, 'cache_limiter' => ''])) {
        lpanelPmaError(503, 'The phpMyAdmin session could not be started.');
    }
    $id = session_id();
    $_SESSION = $data;
    $writeFailed = false;
    set_error_handler(static function () use (&$writeFailed): bool {
        $writeFailed = true;
        return true;
    }, E_WARNING);
    try {
        $saved = session_write_close();
    } finally {
        restore_error_handler();
    }
    if (!$saved || $writeFailed || !lpanelPmaValidSessionId($id)) {
        lpanelPmaError(503, 'The phpMyAdmin session could not be saved.');
    }
    return $id;
}

// Give phpMyAdmin a fresh CSRF session and record its ID with the credentials.
// PHP receives no browser-supplied session IDs during either creation.
$uiId = lpanelPmaWriteSession(LPANEL_PMA_UI_COOKIE, []);
$signonId = lpanelPmaWriteSession(LPANEL_PMA_COOKIE, [
    'PMA_single_signon_user' => $login['username'],
    'PMA_single_signon_password' => $login['password'],
    'lpanel_binding' => $lpanelBinding,
    'lpanel_ui_session' => $uiId,
    'lpanel_expires_at' => $login['expires_at'],
]);
setcookie(LPANEL_PMA_COOKIE, $signonId, LPANEL_PMA_COOKIE_OPTIONS);
setcookie(LPANEL_PMA_UI_COOKIE, $uiId, array_replace(LPANEL_PMA_COOKIE_OPTIONS, [
    'path' => '/phpmyadmin/',
]));
$destination = '/phpmyadmin/index.php?route=/database/structure&db=' . rawurlencode($login['database']);
if ($lpanelAdminLaunch) {
    setcookie(LPANEL_PMA_ADMIN_COOKIE, $adminGrant, array_replace(LPANEL_PMA_COOKIE_OPTIONS, [
        'expires' => $login['expires_at'],
    ]));
    // Start a same-origin navigation from the sign-on document. An HTTP
    // redirect would carry the admin page's Fetch Metadata to the next request.
    header("Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    header('Content-Type: text/html; charset=UTF-8');
    $escaped = htmlspecialchars($destination, ENT_QUOTES, 'UTF-8');
    echo '<!doctype html><title>phpMyAdmin</title><meta http-equiv="refresh" content="0;url=',
        $escaped, '"><a href="', $escaped, '">Continue to phpMyAdmin</a>';
} else {
    setcookie(LPANEL_PMA_ADMIN_COOKIE, '', array_replace(LPANEL_PMA_COOKIE_OPTIONS, ['expires' => 1]));
    header('Location: ' . $destination, true, 303);
}
