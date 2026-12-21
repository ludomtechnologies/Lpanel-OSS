<?php
$verifiedConnection = false;
WP_CLI::add_hook('after_wp_config_load', static function () use (&$verifiedConnection) {
    $database = getenv('LPANEL_COPY_DATABASE');
    $host = getenv('LPANEL_COPY_HOST');
    if (!defined('DB_NAME') || !defined('DB_USER') || !defined('DB_HOST')
        || DB_NAME !== $database || DB_USER !== $database || DB_HOST !== $host
        || defined('WP_CONTENT_DIR') || defined('WPMU_PLUGIN_DIR')
        || realpath(ABSPATH) !== getcwd()) {
        WP_CLI::error('The effective WordPress connection differs from the copy.');
    }
    define('WPMU_PLUGIN_DIR', '/dev/null');
    $verifiedConnection = true;
});
WP_CLI::add_hook('after_wp_load', static function () use (&$verifiedConnection) {
    global $wpdb;
    if (!$verifiedConnection || !isset($wpdb)
        || $wpdb->get_var('SELECT DATABASE()') !== getenv('LPANEL_COPY_DATABASE')) {
        WP_CLI::error('The WordPress connection does not use the copied database.');
    }
});
