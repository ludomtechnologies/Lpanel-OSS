<?php

// The worker supplies the expected connection from its checked copy manifest.
function lpanel_copy_database($format, $root, $database, $host, $bootstrap)
{
    if ($format === 'wp-config.php') {
        global $wpdb;
        if (!defined('DB_NAME') || !defined('DB_USER') || !defined('DB_HOST')
            || DB_NAME !== $database || DB_USER !== $database || DB_HOST !== $host
            || !isset($wpdb) || !did_action('wp_loaded')
            || $wpdb->get_var('SELECT DATABASE()') !== $database) {
            throw new RuntimeException('WordPress database check failed');
        }
        return;
    }

    if ($format === '.env') {
        require_once $root . '/vendor/autoload.php';
        $app = require $root . '/bootstrap/app.php';
        (new Illuminate\Foundation\Bootstrap\LoadEnvironmentVariables)->bootstrap($app);
        (new Illuminate\Foundation\Bootstrap\LoadConfiguration)->bootstrap($app);
        $config = $app['config'];
        $driver = $config->get('database.default');
        $connection = $config->get('database.connections.' . $driver);
        if (!is_array($connection) || !empty($connection['url'])
            || !empty($connection['unix_socket']) || isset($connection['read'])
            || isset($connection['write'])) {
            throw new RuntimeException('Unsupported Laravel connection');
        }
        if ($database === '') {
            $expected = realpath($root . '/database/database.sqlite');
            if ($driver !== 'sqlite' || $expected === false
                || realpath($connection['database'] ?? '') !== $expected) {
                throw new RuntimeException('Laravel SQLite path changed');
            }
        } elseif (!in_array($driver, ['mariadb', 'mysql', 'pgsql'], true)
            || ($connection['database'] ?? null) !== $database
            || ($connection['username'] ?? null) !== $database
            || ($connection['host'] ?? null) !== $host
            || (string) ($connection['port'] ?? '') !== ($driver === 'pgsql' ? '55432' : '3306')) {
            throw new RuntimeException('Laravel connection changed');
        }
        if ($bootstrap) {
            $app->make(Illuminate\Contracts\Http\Kernel::class)->bootstrap();
            $db = $app->make('db')->connection();
            if ($database === '') {
                $files = $db->select('PRAGMA database_list');
                if (realpath($files[0]->file ?? '') !== $expected) {
                    throw new RuntimeException('Laravel SQLite connection changed');
                }
            } else {
                $query = $driver === 'pgsql' ? 'SELECT current_database() AS name' : 'SELECT DATABASE() AS name';
                if (($db->selectOne($query)->name ?? null) !== $database
                    || $db->getConfig('username') !== $database
                    || $db->getConfig('host') !== $host) {
                    throw new RuntimeException('Laravel database check failed');
                }
            }
        }
        return;
    }

    require $root . '/configuration.php';
    $config = new JConfig;
    if ($config->db !== $database || $config->user !== $database || $config->host !== $host) {
        throw new RuntimeException('Joomla connection changed');
    }
    if ($bootstrap) {
        define('_JEXEC', 1);
        define('JPATH_BASE', $root);
        require $root . '/includes/defines.php';
        require $root . '/includes/framework.php';
        $db = Joomla\CMS\Factory::getContainer()->get(Joomla\Database\DatabaseInterface::class);
        $db->setQuery($config->dbtype === 'pgsql' ? 'SELECT current_database()' : 'SELECT DATABASE()');
        if ($db->loadResult() !== $database) {
            throw new RuntimeException('Joomla database check failed');
        }
    }
}
