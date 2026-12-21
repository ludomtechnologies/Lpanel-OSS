<?php
// The public nginx origin executes this entry point only.
umask(0077);
define('INSTALL_PATH', '/var/lib/roundcube/');
define('RCMAIL_CONFIG_DIR', '/etc/lpanel-webmail');
define('RCUBE_PLUGINS_DIR', '/etc/lpanel-webmail/plugins/');
$nonce = $_SERVER['LPANEL_WEBMAIL_NONCE'] ?? '';
if (!preg_match('/^[a-f0-9]{32}$/D', $nonce)) {
    http_response_code(503);
    exit;
}
define('LPANEL_WEBMAIL_NONCE', $nonce);
chdir(INSTALL_PATH);
require_once INSTALL_PATH . 'program/include/iniset.php';

// Serialize initialization and upgrades across PHP-FPM workers.
$schemaDir = '/usr/share/roundcube/SQL';
$schema = glob($schemaDir . '/sqlite/*.sql') ?: [];
sort($schema, SORT_STRING);
$latest = basename(end($schema) ?: '');
$state = '/var/lib/lpanel-webmail/data/';
$stamp = $state . 'schema-version';
$database = $state . 'webmail.sqlite';
if ($latest === '' || !is_file($database) || @file_get_contents($stamp) !== $latest) {
    $lock = fopen($state . 'schema.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX)) {
        http_response_code(503);
        exit;
    }
    try {
        clearstatcache();
        if ($latest === '') {
            throw new RuntimeException('Missing Roundcube database schema');
        }
        if (!is_file($database)) {
            $schemaSql = file_get_contents($schemaDir . '/sqlite.initial.sql');
            if (!$schemaSql) {
                throw new RuntimeException('Cannot read the initial Roundcube schema');
            }
            // Publish a complete database even if the worker is interrupted.
            $temporary = $database . '.new';
            if (is_file($temporary) && !unlink($temporary)) {
                throw new RuntimeException('Cannot clear the pending Roundcube database');
            }
            $db = new PDO('sqlite:' . $temporary);
            $db->exec($schemaSql);
            $db = null;
            if (!rename($temporary, $database)) {
                throw new RuntimeException('Cannot publish the Roundcube database');
            }
        }
        if (@file_get_contents($stamp) !== $latest) {
            $db = rcmail_utils::db();
            if (!$db->startTransaction()) {
                throw new RuntimeException('Cannot start the Roundcube database upgrade');
            }
            try {
                if (!rcmail_utils::db_update($schemaDir, 'roundcube', null, ['quiet' => true])
                    || !$db->endTransaction()) {
                    throw new RuntimeException('Cannot upgrade the Roundcube database');
                }
            } catch (Throwable $error) {
                $db->rollbackTransaction();
                throw $error;
            }
            if (file_put_contents($stamp . '.new', $latest) !== strlen($latest)
                || !rename($stamp . '.new', $stamp)) {
                throw new RuntimeException('Cannot record the Roundcube database upgrade');
            }
        }
    } catch (Throwable $error) {
        error_log('Lpanel webmail database setup failed: ' . $error->getMessage());
        http_response_code(503);
        exit;
    } finally {
        fclose($lock);
    }
}
require __DIR__ . '/output.php';
lpanel_webmail::start();
require '/usr/share/roundcube/index.php';
