if (!defined('ABSPATH') || !defined('WPINC')
    || !is_file(ABSPATH . WPINC . '/class-wp-object-cache.php')) {
    return;
}

$config = json_decode(base64_decode($lpanel_cache_config), true);
unset($lpanel_cache_config);
$root = stat(ABSPATH);
if (!$root || $root['dev'] !== $config['device'] || $root['ino'] !== $config['inode']) {
    return;
}

function lpanel_cache_close_epoch($file) {
    if ($file) {
        try {
            @fclose($file);
        } catch (Throwable $error) {
            // WordPress error handlers can turn a stream warning into an exception.
        }
    }
}

function lpanel_cache_open_epoch($path, $other = false) {
    $mask = umask(0077);
    $file = null;
    try {
        $file = @fopen($path, 'c+b');
        if (!$file) {
            return false;
        }
        $meta = @fstat($file);
        $peer = $other ? @fstat($other) : false;
        if (!$meta || ($peer && $peer['dev'] === $meta['dev'] && $peer['ino'] === $meta['ino'])
            || !@flock($file, LOCK_EX)) {
            return false;
        }
        $meta = @fstat($file);
        clearstatcache(true, $path);
        $entry = @lstat($path);
        if (!$meta || !$entry || ($entry['mode'] & 0170077) !== 0100000
            || $entry['nlink'] !== 1 || $entry['dev'] !== $meta['dev']
            || $entry['ino'] !== $meta['ino'] || $meta['size'] > 32) {
            return false;
        }
        $locked = $file;
        $file = null;
        return $locked;
    } catch (Throwable $error) {
        return false;
    } finally {
        umask($mask);
        lpanel_cache_close_epoch($file);
    }
}

function lpanel_cache_store_epoch($file, $epoch) {
    try {
        return $file && @ftruncate($file, 0)
            && ($epoch === '' || (@rewind($file) && @fwrite($file, $epoch) === 32))
            && @fflush($file) && (!function_exists('fsync') || @fsync($file));
    } catch (Throwable $error) {
        return false;
    }
}

// Both records must agree before Redis can be used. If an epoch file is
// inaccessible, retiring its peer fences off the old Redis keys even after
// permissions or quota recover and even if Redis is currently offline.
function lpanel_cache_epoch($path, $invalidate = false) {
    $fence = lpanel_cache_open_epoch($path . '.fence');
    $file = lpanel_cache_open_epoch($path, $fence);
    try {
        try {
            if (!$invalidate && $fence && $file) {
                $epoch = @fread($file, 32);
                $confirmed = @fread($fence, 32);
                if (is_string($epoch) && preg_match('/^[a-f0-9]{32}$/D', $epoch)
                    && $confirmed === $epoch) {
                    return $epoch;
                }
                if ($epoch !== false && $confirmed !== false) {
                    $epoch = bin2hex(random_bytes(16));
                    if (lpanel_cache_store_epoch($file, $epoch) && lpanel_cache_store_epoch($fence, $epoch)) {
                        return $epoch;
                    }
                }
            }
        } catch (Throwable $error) {
            // Retire any generation that might have survived the failed operation.
        }
        $retired = lpanel_cache_store_epoch($file, '');
        $fenced = lpanel_cache_store_epoch($fence, '');
        return $invalidate && $retired && $fenced;
    } finally {
        lpanel_cache_close_epoch($file);
        lpanel_cache_close_epoch($fence);
    }
}

function lpanel_cache_log_epoch_failure() {
    static $logged = false;
    if (!$logged) {
        $logged = true;
        try {
            @error_log('LUDOM PANEL: Redis object cache generation unavailable. Using request-local caching.');
        } catch (Throwable $error) {
            // Logging failure must not interrupt the local cache fallback.
        }
    }
}

function lpanel_cache_connect($config, $epochPath) {
    try {
        $redis = class_exists('Redis', false) ? new Redis() : null;
        if (!$redis || !@$redis->connect($config['socket'], 0, 0.2, null, 0, 0.2)
            || !@$redis->auth(['cache', $config['password']])) {
            $redis = null;
        }
    } catch (Throwable $error) {
        $redis = null;
    }
    $epoch = lpanel_cache_epoch($epochPath, !$redis);
    if ($epoch === false) {
        lpanel_cache_log_epoch_failure();
        $redis = null;
    }
    return [$redis, $config['prefix'], $redis ? $epoch : null, $epochPath];
}

$epochPath = WP_CONTENT_DIR . '/.lpanel-cache-' . substr($config['prefix'], 10, 32) . '.generation';
$GLOBALS['lpanel_redis_object_cache'] = lpanel_cache_connect($config, $epochPath);
unset($config, $epochPath);

require_once ABSPATH . WPINC . '/class-wp-object-cache.php';

class Lpanel_Redis_Object_Cache extends WP_Object_Cache {
    private $redis;
    private $namespace;
    private $generation;
    private $epochPath;
    private $globalGroups = [];
    // Keep core authentication, capabilities, and content visibility local
    // to the request.
    private $localGroups = [
        'users' => true, 'userlogins' => true, 'useremail' => true,
        'userslugs' => true, 'user_meta' => true, 'usermeta' => true,
        'user-queries' => true, 'options' => true, 'site-options' => true,
        'posts' => true, 'post_meta' => true, 'post-queries' => true,
        'global-posts' => true, 'term-queries' => true, 'comment-queries' => true,
    ];
    private $site;

    public function __construct($redis, $namespace, $generation, $epochPath) {
        parent::__construct();
        $this->redis = $redis;
        $this->namespace = $namespace;
        $this->generation = $generation;
        $this->epochPath = $epochPath;
        $this->site = is_multisite() ? get_current_blog_id() : 0;
    }

    private function invalidateEpoch() {
        if (lpanel_cache_epoch($this->epochPath, true)) {
            return true;
        }
        lpanel_cache_log_epoch_failure();
        return false;
    }

    private function isCurrentEpoch() {
        $epoch = lpanel_cache_epoch($this->epochPath);
        if ($epoch === false) {
            lpanel_cache_log_epoch_failure();
            return false;
        }
        return $epoch === $this->generation;
    }

    private function command($callback, $mutation = false) {
        if ($this->redis && $this->isCurrentEpoch()) {
            try {
                $this->redis->clearLastError();
                $result = @$callback($this->redis);
                if (!$this->redis->getLastError() && $this->isCurrentEpoch()) {
                    return $result;
                }
                $mutation = $mutation || (bool) $this->redis->getLastError();
            } catch (Throwable $error) {
                // A failed operation may have lost a persistent invalidation.
                $mutation = true;
            }
        }
        if ($this->redis) {
            $this->redis = null;
            parent::flush();
        }
        if ($mutation) {
            // This also covers mutations later in a request that began offline
            // or that was still running when another request rotated the epoch.
            $this->invalidateEpoch();
        }
        return null;
    }

    public function lpanel_is_live($namespace) {
        if (!$this->redis || $this->namespace !== $namespace) {
            return false;
        }
        $probe = bin2hex(random_bytes(16));
        $key = $namespace . $this->generation . ':probe:' . $probe;
        return $this->command(static function ($redis) use ($key, $probe) {
            return $redis->set($key, $probe, ['ex' => 10])
                && $redis->get($key) === $probe && $redis->del($key) === 1;
        }) === true;
    }

    private function redisKey($key, $group) {
        $group = $group === '' ? 'default' : (string) $group;
        if (isset($this->localGroups[$group]) || !$this->is_valid_key($key)) {
            return null;
        }
        $site = isset($this->globalGroups[$group]) ? 'global' : (string) $this->site;
        return $this->namespace . $this->generation . ':' . hash('sha256', serialize([$site, $group, (string) $key]));
    }

    public function add_global_groups($groups) {
        parent::add_global_groups($groups);
        $this->globalGroups += array_fill_keys((array) $groups, true);
    }

    public function add_non_persistent_groups($groups) {
        $this->localGroups += array_fill_keys((array) $groups, true);
    }

    public function switch_to_blog($blog_id) {
        parent::switch_to_blog($blog_id);
        $this->site = is_multisite() ? (int) $blog_id : 0;
    }

    private function store($key, $data, $group, $expire, $condition = null) {
        $name = $this->redisKey($key, $group);
        if ($name !== null && !$this->redis) {
            $this->invalidateEpoch();
            $name = null;
        }
        if ($name !== null) {
            try {
                $encoded = serialize($data);
            } catch (Throwable $error) {
                $encoded = null;
            }
            if ($encoded === null || strlen($encoded) > 1048576) {
                if ($condition !== null) {
                    return false;
                }
                $this->delete($key, $group);
            } else {
                $options = ['ex' => $expire > 0 ? min($expire, 86400) : 86400];
                if ($condition !== null) {
                    $options[] = $condition;
                }
                $stored = $this->command(function ($redis) use ($name, $encoded, $options, $condition) {
                    $result = $redis->set($name, $encoded, $options);
                    if (!$result && $condition === null) {
                        throw new RuntimeException('Redis did not acknowledge the cache write.');
                    }
                    return $result;
                }, true);
                if ($stored !== null) {
                    return $stored && parent::set($key, $data, $group, $expire);
                }
            }
        }
        if ($condition === 'nx') {
            return parent::add($key, $data, $group, $expire);
        }
        if ($condition === 'xx') {
            return parent::replace($key, $data, $group, $expire);
        }
        return parent::set($key, $data, $group, $expire);
    }

    public function set($key, $data, $group = '', $expire = 0) {
        return $this->store($key, $data, $group, $expire);
    }

    public function add($key, $data, $group = '', $expire = 0) {
        if (wp_suspend_cache_addition()) {
            return false;
        }
        return $this->store($key, $data, $group, $expire, 'nx');
    }

    public function replace($key, $data, $group = '', $expire = 0) {
        return $this->store($key, $data, $group, $expire, 'xx');
    }

    public function get($key, $group = '', $force = false, &$found = null) {
        $value = parent::get($key, $group, $force, $found);
        $name = $this->redisKey($key, $group);
        if ($name === null || !$this->redis) {
            return $value;
        }
        if ($found && !$force
            && $this->command(static fn ($redis) => true) === true) {
            return $value;
        }
        $encoded = $this->command(fn ($redis) => $redis->get($name));
        if (is_string($encoded) && strlen($encoded) <= 1048576) {
            try {
                $value = @unserialize($encoded);
                if ($value !== false || $encoded === 'b:0;') {
                    parent::set($key, $value, $group);
                    $found = true;
                    return $value;
                }
            } catch (Throwable $error) {
                // Fall through to a cache miss.
            }
        }
        parent::delete($key, $group);
        $found = false;
        return false;
    }

    public function delete($key, $group = '', $deprecated = false) {
        $local = parent::delete($key, $group);
        $name = $this->redisKey($key, $group);
        if ($name === null) {
            return $local;
        }
        $deleted = $this->command(function ($redis) use ($name) {
            $count = $redis->del($name);
            if ($count === false) {
                throw new RuntimeException('Redis did not acknowledge cache invalidation.');
            }
            return $count;
        }, true);
        return $deleted > 0 || $local;
    }

    public function incr($key, $offset = 1, $group = '') {
        $name = $this->redisKey($key, $group);
        if ($name === null) {
            return parent::incr($key, $offset, $group);
        }
        $offset = (int) $offset;
        for ($attempt = 0; $attempt < 3; $attempt++) {
            $result = $this->command(function ($redis) use ($name, $offset) {
                if (!$redis->watch($name)) {
                    return [false, false];
                }
                $raw = $redis->get($name);
                if ($raw === false) {
                    $redis->unwatch();
                    return [false, false];
                }
                $value = @unserialize($raw, ['allowed_classes' => false]);
                $value = max(0, (int) ((is_numeric($value) ? $value : 0) + $offset));
                $reply = $redis->multi()->set($name, serialize($value), ['keepttl'])->exec();
                return [$reply !== false && ($reply[0] ?? false), $value];
            }, true);
            if ($result === null) {
                return parent::incr($key, $offset, $group);
            }
            if ($result[1] === false) {
                return false;
            }
            if ($result[0]) {
                parent::set($key, $result[1], $group);
                return $result[1];
            }
        }
        return false;
    }

    public function decr($key, $offset = 1, $group = '') {
        return $this->incr($key, -(int) $offset, $group);
    }

    public function flush() {
        parent::flush();
        // This request may finish using its local cache. The next request
        // allocates a new epoch, which no request from before the flush can use.
        $this->redis = null;
        return $this->invalidateEpoch();
    }

    public function flush_runtime() {
        return parent::flush();
    }
}

// Conditional declarations let WordPress load its built-in cache when the
// drop-in does not match this installation.
if (isset($GLOBALS['lpanel_redis_object_cache'])) {
    function wp_cache_init() {
        $GLOBALS['wp_object_cache'] = new Lpanel_Redis_Object_Cache(...$GLOBALS['lpanel_redis_object_cache']);
    }
    function wp_cache_add($key, $data, $group = '', $expire = 0) {
        return $GLOBALS['wp_object_cache']->add($key, $data, $group, (int) $expire);
    }
    function wp_cache_set($key, $data, $group = '', $expire = 0) {
        return $GLOBALS['wp_object_cache']->set($key, $data, $group, (int) $expire);
    }
    function wp_cache_replace($key, $data, $group = '', $expire = 0) {
        return $GLOBALS['wp_object_cache']->replace($key, $data, $group, (int) $expire);
    }
    function wp_cache_get($key, $group = '', $force = false, &$found = null) {
        return $GLOBALS['wp_object_cache']->get($key, $group, $force, $found);
    }
    function wp_cache_delete($key, $group = '') {
        return $GLOBALS['wp_object_cache']->delete($key, $group);
    }
    function wp_cache_incr($key, $offset = 1, $group = '') {
        return $GLOBALS['wp_object_cache']->incr($key, $offset, $group);
    }
    function wp_cache_decr($key, $offset = 1, $group = '') {
        return $GLOBALS['wp_object_cache']->decr($key, $offset, $group);
    }
    function wp_cache_flush() {
        return $GLOBALS['wp_object_cache']->flush();
    }
    function wp_cache_flush_runtime() {
        return $GLOBALS['wp_object_cache']->flush_runtime();
    }
    function wp_cache_supports($feature) {
        return in_array($feature, ['add_multiple', 'set_multiple', 'get_multiple', 'delete_multiple', 'flush_runtime'], true);
    }
    function wp_cache_close() {
        return true;
    }
    function wp_cache_switch_to_blog($blog_id) {
        $GLOBALS['wp_object_cache']->switch_to_blog($blog_id);
    }
    function wp_cache_add_global_groups($groups) {
        $GLOBALS['wp_object_cache']->add_global_groups($groups);
    }
    function wp_cache_add_non_persistent_groups($groups) {
        $GLOBALS['wp_object_cache']->add_non_persistent_groups($groups);
    }
}
