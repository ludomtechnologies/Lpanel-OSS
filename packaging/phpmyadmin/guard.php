<?php
declare(strict_types=1);

const LPANEL_PMA_COOKIE = 'lpanel_pma_signon';
// The HTTPS session cookie used by phpMyAdmin's Session::setUp().
const LPANEL_PMA_UI_COOKIE = '__Secure-phpMyAdmin_https';
const LPANEL_PMA_ADMIN_COOKIE = '__Secure-lpanel-pma-admin';
const LPANEL_PMA_COOKIE_OPTIONS = [
    'path' => '/phpmyadmin',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
];

function lpanelPmaValidSessionId(mixed $id): bool
{
    return is_string($id) && preg_match('/\A[A-Za-z0-9,-]{22,256}\z/', $id) === 1;
}

function lpanelPmaError(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=UTF-8');
    echo '<!doctype html><title>phpMyAdmin</title><p>', htmlspecialchars($message),
        '</p><p><a href="/databases">Return to Databases</a></p>';
    exit;
}

header('Cache-Control: no-store');
$lpanelBinding = $_SERVER['LPANEL_PMA_SESSION'] ?? '';
if (!preg_match('/\A[a-f0-9]{64}\z/', $lpanelBinding)) {
    lpanelPmaError(403, 'Sign in to the panel to use phpMyAdmin.');
}

$lpanelHost = $_SERVER['LPANEL_PMA_HOST'] ?? '';
$lpanelMethod = $_SERVER['REQUEST_METHOD'] ?? '';
$lpanelOrigin = $_SERVER['HTTP_ORIGIN'] ?? null;
$lpanelFetchSite = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? null;
$lpanelSignon = basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'signon.php';
$lpanelAdminLaunch = $lpanelSignon && $lpanelMethod === 'GET'
    && ($_SERVER['LPANEL_PMA_ADMIN_LAUNCH'] ?? '') === '1';
if (!preg_match('/\A[a-z0-9.-]+\z/', $lpanelHost)
    || ($lpanelOrigin !== null && $lpanelOrigin !== 'https://' . $lpanelHost)
    || (!$lpanelAdminLaunch && $lpanelFetchSite !== null
        && !in_array($lpanelFetchSite, ['same-origin', 'none'], true))
    || (!in_array($lpanelMethod, ['GET', 'HEAD'], true) && $lpanelOrigin === null)) {
    lpanelPmaError(403, 'Open phpMyAdmin from the panel on this origin.');
}

if (!$lpanelSignon) {
    $id = $_COOKIE[LPANEL_PMA_COOKIE] ?? '';
    $uiId = $_COOKIE[LPANEL_PMA_UI_COOKIE] ?? '';
    if (!lpanelPmaValidSessionId($id) || !lpanelPmaValidSessionId($uiId)) {
        lpanelPmaError(401, 'Open phpMyAdmin from the Databases page.');
    }
    // Read the sign-on file without issuing or replacing any browser cookie.
    $originalName = session_name();
    session_name(LPANEL_PMA_COOKIE);
    session_id($id);
    $loaded = @session_start(['read_and_close' => true, 'use_cookies' => false, 'cache_limiter' => '']);
    $matches = $loaded && session_id() === $id
        && hash_equals($_SESSION['lpanel_binding'] ?? '', $lpanelBinding)
        && hash_equals($_SESSION['lpanel_ui_session'] ?? '', $uiId)
        && ($_SESSION['lpanel_expires_at'] ?? 0) > time();
    unset($_SESSION);
    session_id('');
    session_name($originalName);
    // session_start() options persist for this request. phpMyAdmin needs
    // cookies enabled before it sets up its own session cookie parameters.
    ini_restore('session.use_cookies');
    if (!$matches) {
        lpanelPmaError(401, 'This phpMyAdmin login has expired. Open a new one from the Databases page.');
    }
}
