<?php
/**
 * Plugin Name: LUDOM PANEL Page Cache
 * Description: Purge this site's nginx page cache from Tools → LUDOM PANEL Page Cache.
 */
if (!defined('ABSPATH')) {
    exit;
}

add_action('admin_menu', static function () {
    add_management_page('LUDOM PANEL Page Cache', 'LUDOM PANEL Page Cache', 'manage_options',
        'lpanel-page-cache', static function () {
            if (!current_user_can('manage_options')) {
                return;
            }
            ?>
            <div class="wrap">
                <h1>LUDOM PANEL Page Cache</h1>
                <?php if (isset($_GET['purge_status'])) : ?>
                    <p role="status"><?php
                        echo $_GET['purge_status'] === 'ok'
                            ? 'Page cache purged.'
                            : 'Could not purge the page cache. Check that it is enabled and try again.';
                    ?></p>
                <?php endif; ?>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('lpanel_page_cache_purge'); ?>
                    <input type="hidden" name="action" value="lpanel_page_cache_purge">
                    <label for="lpanel-page-cache-url">Exact URL or path</label>
                    <input id="lpanel-page-cache-url" name="url" type="text" maxlength="2048"
                        placeholder="/example/">
                    <p>Leave the field blank to purge every cached page.</p>
                    <?php submit_button('Purge page cache'); ?>
                </form>
            </div>
            <?php
        });
});

add_action('admin_post_lpanel_page_cache_purge', static function () {
    if (!current_user_can('manage_options')) {
        wp_die('Permission denied.', '', ['response' => 403]);
    }
    check_admin_referer('lpanel_page_cache_purge');
    $url = isset($_POST['url']) && is_string($_POST['url']) ? trim(wp_unslash($_POST['url'])) : null;
    $status = 'failed';
    if ($url !== null && strlen($url) <= 2048 && function_exists('curl_init')) {
        $curl = curl_init('http://localhost/purge');
        if ($curl !== false) {
            curl_setopt_array($curl, [
                CURLOPT_UNIX_SOCKET_PATH => '/run/lpanel-page-cache.sock',
                CURLOPT_PROXY => '',
                CURLOPT_HTTPHEADER => [
                    'Content-Type: application/json',
                    'Authorization: Bearer __LPANEL_PURGE_TOKEN__',
                ],
                CURLOPT_POSTFIELDS => wp_json_encode([
                    'site_id' => (int) '__LPANEL_SITE_ID__',
                    'url' => $url === '' ? null : $url,
                ]),
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT => 2,
                CURLOPT_TIMEOUT => 35,
            ]);
            if (curl_exec($curl) !== false && curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 204) {
                $status = 'ok';
            }
        }
    }
    wp_safe_redirect(add_query_arg(
        ['page' => 'lpanel-page-cache', 'purge_status' => $status],
        admin_url('tools.php')
    ));
    exit;
});
