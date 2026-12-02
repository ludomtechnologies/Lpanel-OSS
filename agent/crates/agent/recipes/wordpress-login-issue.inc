// The agent runs this helper as the site user and passes the digest over stdin.
$input = json_decode(stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
$_SERVER['HTTP_HOST'] = parse_url($input['origin'], PHP_URL_HOST);
$_SERVER['REQUEST_URI'] = $input['path'] . 'wp-login.php';
$_SERVER['HTTPS'] = 'on';
require getcwd() . '/wp-load.php';

$site = wp_parse_url(get_option('siteurl'));
if (!is_array($site)
    || strcasecmp($site['host'] ?? '', $_SERVER['HTTP_HOST']) !== 0
    || rtrim($site['path'] ?? '', '/') . '/' !== $input['path']
    || isset($site['port']) || isset($site['user'])
    || WPMU_PLUGIN_DIR !== ABSPATH . 'wp-content/mu-plugins') {
    exit(1);
}
$name = 'lpanel_admin_login';
$read_grant = static function () use ($wpdb, $name) {
    return $wpdb->get_var($wpdb->prepare(
        "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
        $name
    ));
};
if (isset($input['revoke'])) {
    $value = $read_grant();
    $grant = is_string($value) ? json_decode($value, true) : null;
    if (is_array($grant) && ($grant['digest'] ?? null) === $input['digest']) {
        $wpdb->delete($wpdb->options, ['option_name' => $name, 'option_value' => $value], ['%s', '%s']);
    }
    exit(0);
}

$administrators = get_users(['role' => 'administrator', 'orderby' => 'ID', 'order' => 'ASC', 'number' => 1]);
$admin = $administrators[0] ?? null;
if (!$admin || !user_can($admin, 'manage_options')) {
    exit(1);
}

$directory = WPMU_PLUGIN_DIR;
if (is_link($directory) || (!is_dir($directory) && !mkdir($directory, 0755))) {
    exit(1);
}
$plugin = $directory . '/lpanel-admin-login.php';
if (is_link($plugin) || (file_exists($plugin) &&
    (!is_file($plugin) || hash_file('sha256', $plugin) !== $input['checksum']))) {
    exit(1);
}

$grant = wp_json_encode([
    'digest' => $input['digest'],
    'origin' => $input['origin'],
    'path' => $input['path'],
    'expires' => time() + 60,
    'user' => $admin->ID,
]);
if (!is_string($grant) || !$wpdb->replace($wpdb->options, [
    'option_name' => $name,
    'option_value' => $grant,
    'autoload' => 'no',
], ['%s', '%s', '%s'])) {
    exit(1);
}
if ($read_grant() !== $grant) {
    $wpdb->delete($wpdb->options, ['option_name' => $name, 'option_value' => $grant], ['%s', '%s']);
    exit(1);
}
// The agent publishes the plugin only after this process has exited successfully.
echo "LPANEL_LOGIN_ISSUED\n";
