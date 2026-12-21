<?php
// Run as an unprivileged user on a PHP 8.1+ VM: php -n tests/e2e/image_and_object_cache.php.
// The fake Redis keeps its data through simulated connection failures.
function check($condition, $message) {
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function is_multisite() {
    return false;
}

class Redis {
    public static $online = true;
    public static $values = [];
    public static $reads = 0;

    public function connect(...$args) { return self::$online; }
    public function auth($args) { return self::$online; }
    public function clearLastError() {}
    public function getLastError() { return null; }
    public function ping() { return self::$online; }
    public function get($key) { self::$reads++; return self::$values[$key] ?? false; }
    public function set($key, $value, $options) { self::$values[$key] = $value; return true; }
    public function del($key) {
        if (!self::$online) {
            throw new RuntimeException('Redis disconnected');
        }
        unset(self::$values[$key]);
        return 1;
    }
}

class WP_Object_Cache {
    private $local = [];
    public function __construct() {}
    protected function is_valid_key($key) { return is_string($key) && $key !== ''; }
    public function set($key, $value, $group = '', $expire = 0) {
        $this->local[$group][$key] = $value;
        return true;
    }
    public function add($key, $value, $group = '', $expire = 0) {
        return !isset($this->local[$group][$key]) && $this->set($key, $value, $group, $expire);
    }
    public function get($key, $group = '', $force = false, &$found = null) {
        $found = isset($this->local[$group][$key]);
        return $this->local[$group][$key] ?? false;
    }
    public function delete($key, $group = '') {
        unset($this->local[$group][$key]);
        return true;
    }
    public function flush() { $this->local = []; return true; }
}

$root = sys_get_temp_dir() . '/lpanel-cache-test-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
register_shutdown_function(static function () use ($root) {
    foreach (new FilesystemIterator($root) as $file) {
        unlink($file->getPathname());
    }
    rmdir($root);
});
define('ABSPATH', $root . '/');
define('WPINC', '.');
define('WP_CONTENT_DIR', $root);
touch($root . '/class-wp-object-cache.php');
$sources = dirname(__DIR__, 2) . '/agent/crates/agent/src';
$stat = stat(ABSPATH);
$prefix = 'lpanel-wp:' . str_repeat('a', 32) . ':';
$epochFile = WP_CONTENT_DIR . '/.lpanel-cache-' . str_repeat('a', 32) . '.generation';
$settings = [
    'socket' => '/unused', 'password' => 'fixture', 'prefix' => $prefix,
    'device' => $stat['dev'], 'inode' => $stat['ino'],
];
$lpanel_cache_config = base64_encode(json_encode($settings));
eval(file_get_contents($sources . '/appinstall/wordpress/object_cache.php'));
wp_cache_init();
check(wp_cache_set('post', 'was public', 'fixture'), 'could not prime Redis');
check(wp_cache_set('post', 'core post', 'posts'), 'could not prime the request-local cache');
check(count(Redis::$values) === 1, 'core posts were persisted');

Redis::$online = false;
wp_cache_delete('post', 'fixture');
check(count(Redis::$values) === 1, 'fixture did not retain the old Redis entry');
Redis::$online = true;
$reader = new Lpanel_Redis_Object_Cache(new Redis(), $prefix, lpanel_cache_epoch($epochFile), $epochFile);
check($reader->get('post', 'fixture') === false, 'reconnect served an entry from the retired generation');
$reader->set('post', 'new revision', 'fixture');

$offline = new Lpanel_Redis_Object_Cache(null, $prefix, null, $epochFile);
$offline->delete('post', 'fixture');
$reader = new Lpanel_Redis_Object_Cache(new Redis(), $prefix, lpanel_cache_epoch($epochFile), $epochFile);
check($reader->get('post', 'fixture') === false, 'an offline request lost a later invalidation');

// The old epoch stays on disk when generation-file writes are denied.
$reader->set('post', 'stale revision', 'fixture');
$staleEpoch = file_get_contents($epochFile);
$reads = Redis::$reads;
$errorLog = $root . '/php-errors.log';
ini_set('error_log', $errorLog);
chmod($epochFile, 0400);
check(@fopen($epochFile, 'c+b') === false, 'run the permission test as an unprivileged user');

$GLOBALS['lpanel_redis_object_cache'] = lpanel_cache_connect($settings, $epochFile);
wp_cache_init();
check(wp_cache_get('post', 'fixture') === false, 'bootstrap attempted to use the old generation');
check(wp_cache_set('page', 'rendered from WordPress', 'fixture'), 'the local cache could not store a page');
ob_start();
echo wp_cache_get('page', 'fixture');
check(ob_get_clean() === 'rendered from WordPress', 'the page could not be served in local mode');
function wp_suspend_cache_addition() { return false; }
$localObject = new class {
    public function __serialize() { throw new RuntimeException('cannot persist fixture object'); }
};
check(wp_cache_add('request-object', $localObject, 'fixture'), 'local add required a serializable value');
check(Redis::$reads === $reads, 'local mode issued a persistent read');
check(file_get_contents($epochFile) === $staleEpoch, 'the fixture did not retain the old generation');

Redis::$online = false;
$GLOBALS['lpanel_redis_object_cache'] = lpanel_cache_connect($settings, $epochFile);
wp_cache_init();
wp_cache_delete('post', 'fixture');
check(!wp_cache_flush(), 'a failed generation invalidation was reported as a successful flush');
check(substr_count(file_get_contents($errorLog), 'Redis object cache generation unavailable') === 1,
    'generation faults should be logged once per request');
Redis::$online = true;
chmod($epochFile, 0600);
check(wp_cache_get('post', 'fixture', true) === false && Redis::$reads === $reads,
    'a request that began in local mode resumed persistent reads');
$GLOBALS['lpanel_redis_object_cache'] = lpanel_cache_connect($settings, $epochFile);
wp_cache_init();
check(file_get_contents($epochFile) !== $staleEpoch, 'recovery reused the old generation');
check(wp_cache_get('post', 'fixture') === false, 'recovery served a stale entry');
check(wp_cache_set('post', 'fresh revision', 'fixture'), 'persistent writes did not recover');
check(wp_cache_get('post', 'fixture', true) === 'fresh revision', 'persistent reads did not recover');

$source = $root . '/redacted.jpg';
$variant = $root . '/.redacted.jpg.lpanel-webp-v2';
$webp = 'RIFF....WEBPfixture';
file_put_contents($source, 'public');
file_put_contents($variant, hash('sha256', 'public') . $webp);
$_SERVER['LPANEL_IMAGE_SOURCE'] = $source;
$_SERVER['LPANEL_IMAGE_VARIANT'] = $variant;
$_SERVER['LPANEL_IMAGE_ROOT'] = $root;
$_SERVER['REQUEST_METHOD'] = 'GET';
$serve = static function () use ($sources) {
    ob_start();
    include $sources . '/site/images/variant.php';
    return [http_response_code(), ob_get_clean()];
};
check($serve() === [200, $webp], 'the current variant was not served');
$mtime = filemtime($source);
file_put_contents($source, 'hidden');
touch($source, $mtime);
check($serve() === [404, ''], 'a same-size replacement served the previous variant');
file_put_contents($variant, $webp);
check($serve() === [404, ''], 'an unbound legacy variant was served');
