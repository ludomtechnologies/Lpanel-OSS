<?php
declare(strict_types=1);

// Run with PHP CLI on the disposable PHP VM: php tests/e2e/phpmyadmin_guard.php
const SIGNON_COOKIE = 'lpanel_pma_signon';
const UI_COOKIE = '__Secure-phpMyAdmin_https';
const HOST = 'panel.example.test';
const PANEL_BINDING = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const OTHER_BINDING = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

if (in_array($argv[1] ?? '', ['request', 'signon'], true)) {
    session_save_path($argv[2]);
    ini_set('session.use_strict_mode', '1');
    $_SERVER = [
        'SCRIPT_FILENAME' => 'index.php',
        'LPANEL_PMA_SESSION' => PANEL_BINDING,
        'LPANEL_PMA_HOST' => HOST,
        'REQUEST_METHOD' => 'POST',
    ];
    $request = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
    $_SERVER = array_replace($_SERVER, $request['server']);
    $_COOKIE = $request['cookies'];
    register_shutdown_function(static function (): void {
        echo "\nstatus=", http_response_code() ?: 200;
        exit(error_get_last() === null ? 0 : 1);
    });
    require __DIR__ . '/../../packaging/phpmyadmin/guard.php';
    if ($argv[1] === 'signon') {
        $_GET['t'] = $request['token'];
        require $argv[2] . '/signon.php';
        exit;
    }
    // Mirror phpMyAdmin's cookie and session setup after the guard's read.
    if (!session_set_cookie_params(0, '/phpmyadmin/', '', true, true)) {
        throw new RuntimeException('The guard left PHP session cookies disabled');
    }
    session_name(UI_COOKIE);
    session_id($_COOKIE[UI_COOKIE]);
    if (!session_start(['read_and_close' => true, 'cache_limiter' => ''])
        || ($_SESSION[' PMA_token '] ?? null) !== 'a test token') {
        throw new RuntimeException('Could not open the paired UI session');
    }
    echo 'admitted';
    exit;
}

function checkExchange(string $directory, $listener, string $binding, int $status): void
{
    $nonce = str_repeat('c', 43);
    $token = $nonce . '.' . hash_hmac('sha256', $nonce, PANEL_BINDING);
    $process = proc_open(
        [PHP_BINARY, __FILE__, 'signon', $directory],
        [['pipe', 'r'], ['pipe', 'w'], STDERR],
        $pipes
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start the sign-on request');
    }
    fwrite($pipes[0], json_encode([
        'server' => [
            'LPANEL_PMA_SESSION' => $binding,
            'REQUEST_METHOD' => 'GET',
            'SCRIPT_FILENAME' => 'signon.php',
        ],
        'cookies' => [
            '__Host-lpanel-session' => str_repeat('s', 43),
            '__Host-lpanel-csrf' => str_repeat('x', 43),
        ],
        'token' => $token,
    ], JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    if ($status === 303) {
        $conn = stream_socket_accept($listener, 2);
        if ($conn === false) {
            throw new RuntimeException('The sign-on did not connect to the Unix socket');
        }
        stream_set_timeout($conn, 2);
        $line = fgets($conn);
        $host = fgets($conn);
        $contentType = fgets($conn);
        $contentLength = fgets($conn);
        $body = json_encode(['token' => $token], JSON_THROW_ON_ERROR);
        if ($line !== "POST /api/internal/phpmyadmin/exchange HTTP/1.0\r\n"
            || $host !== "Host: localhost\r\n"
            || $contentType !== "Content-Type: application/json\r\n"
            || $contentLength !== "Content-Length: " . strlen($body) . "\r\n"
            || fgets($conn) !== "\r\n" || stream_get_contents($conn, strlen($body)) !== $body) {
            throw new RuntimeException('Unexpected exchange request');
        }
        $reply = json_encode([
            'username' => 'a temporary login',
            'password' => 'a fake password',
            'database' => 'tenant_store',
            'expires_at' => time() + 90,
        ], JSON_THROW_ON_ERROR);
        fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($reply) . "\r\n\r\n" . $reply);
        fclose($conn);
    }
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($process) !== 0 || !str_ends_with($output, "\nstatus=$status")) {
        throw new RuntimeException("Sign-on returned an unexpected response: $output");
    }
    if ($status === 401 && @stream_socket_accept($listener, 0) !== false) {
        throw new RuntimeException('The sign-on exchanged another browser’s token');
    }
}

function makeSession(string $name, array $data): string
{
    session_name($name);
    session_id('');
    if (!session_start(['use_cookies' => false, 'cache_limiter' => ''])) {
        throw new RuntimeException('Could not start test session');
    }
    $id = session_id();
    $_SESSION = $data;
    if (!session_write_close()) {
        throw new RuntimeException('Could not write test session');
    }
    return $id;
}

function checkRequest(string $directory, string $case, int $status, array $cookies, array $server): void
{
    $process = proc_open(
        [PHP_BINARY, __FILE__, 'request', $directory],
        [['pipe', 'r'], ['pipe', 'w'], STDERR],
        $pipes
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start test request');
    }
    fwrite($pipes[0], json_encode(['server' => $server, 'cookies' => $cookies], JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $response = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($process) !== 0 || !str_ends_with($response, "\nstatus=$status")
        || str_starts_with($response, 'admitted') !== ($status === 200)) {
        throw new RuntimeException("$case returned an unexpected response: $response");
    }
}

$directory = sys_get_temp_dir() . '/lpanel-pma-guard-' . bin2hex(random_bytes(16));
if (!mkdir($directory, 0700)) {
    throw new RuntimeException('Could not create test session directory');
}
session_save_path($directory);
try {
    $ui = makeSession(UI_COOKIE, [' PMA_token ' => 'a test token']);
    $otherUi = makeSession(UI_COOKIE, [' PMA_token ' => 'another test token']);
    $signon = makeSession(SIGNON_COOKIE, [
        'lpanel_binding' => PANEL_BINDING,
        'lpanel_ui_session' => $ui,
        'lpanel_expires_at' => time() + 90,
    ]);
    $cookies = [SIGNON_COOKIE => $signon, UI_COOKIE => $ui];
    $origin = ['HTTP_ORIGIN' => 'https://' . HOST];
    checkRequest($directory, 'paired sessions', 200, $cookies, $origin);
    checkRequest($directory, 'normal navigation', 200, $cookies, ['REQUEST_METHOD' => 'GET']);
    checkRequest($directory, 'different phpMyAdmin session', 401,
        array_replace($cookies, [UI_COOKIE => $otherUi]), $origin);
    checkRequest($directory, 'missing phpMyAdmin session', 401, [SIGNON_COOKIE => $signon], $origin);
    checkRequest($directory, 'different panel session', 401, $cookies,
        $origin + ['LPANEL_PMA_SESSION' => OTHER_BINDING]);
    checkRequest($directory, 'same-site POST', 403, $cookies,
        ['HTTP_ORIGIN' => 'https://tenant.example.test', 'HTTP_SEC_FETCH_SITE' => 'same-site']);
    checkRequest($directory, 'same-site navigation', 403, $cookies,
        ['REQUEST_METHOD' => 'GET', 'HTTP_SEC_FETCH_SITE' => 'same-site']);
    checkRequest($directory, 'origin missing', 403, $cookies, ['HTTP_SEC_FETCH_SITE' => 'same-origin']);
    checkRequest($directory, 'opaque origin', 403, $cookies, ['HTTP_ORIGIN' => 'null']);
    $socket = "$directory/exchange.sock";
    // Give the genuine handler an isolated socket address for this VM test.
    $signonSource = file_get_contents(__DIR__ . '/../../packaging/phpmyadmin/signon.php');
    file_put_contents("$directory/signon.php", str_replace('/run/lpanel-pma/exchange.sock', $socket, $signonSource));
    $listener = stream_socket_server('unix://' . $socket);
    if ($listener === false) {
        throw new RuntimeException('Could not create a stub exchange listener');
    }
    checkExchange($directory, $listener, OTHER_BINDING, 401);
    checkExchange($directory, $listener, PANEL_BINDING, 303);
    fclose($listener);
} finally {
    foreach (glob($directory . '/*') as $file) {
        unlink($file);
    }
    rmdir($directory);
}
echo "phpMyAdmin session binding checks passed\n";
