<?php
// Run on a test VM with the distribution's Roundcube package installed.
define('INSTALL_PATH', '/var/lib/roundcube/');
define('LPANEL_WEBMAIL_NONCE', '0123456789abcdef0123456789abcdef');
require INSTALL_PATH . 'program/include/iniset.php';
$webmail = __DIR__ . '/../../agent/crates/agent/src/webmail';
require $webmail . '/output.php';
require $webmail . '/lpanel_brand.php';

class roundcube_iframe_fixture extends lpanel_output_html
{
    public $headers = [];

    public function header($header, $replace = true)
    {
        $this->headers[] = $header;
    }

    public function fixture_plugins()
    {
        return $this->app->plugins;
    }

    public function __construct($task = null, $framed = false)
    {
        $this->app = new class {
            public $comm_path = './';
            public $plugins;
            public $config;

            public function __construct()
            {
                $this->plugins = new class {
                    public $dir = '';
                    public $url = 'plugins/';

                    public function exec_hook($name, $args)
                    {
                        return ['abort' => false] + $args;
                    }
                };
                $this->config = new class {
                    public function get($key, $default = null)
                    {
                        return $default;
                    }
                };
            }

            public function get_request_token()
            {
                return 'fixture';
            }
        };
        $this->include_script('program/js/app.js', 'head', false);
        $this->add_script('window.fullPageOnly = true;', 'head');
    }
}

$output = new roundcube_iframe_fixture();
$output->reset();
$output->command('add2attachment_list', 'rcmfile1');

// send() flushes the inner buffer. Capture what reaches the browser.
ob_start();
ob_start();
$output->send('iframe', false);
ob_end_clean();
$page = ob_get_clean();

$expected = '<script nonce="' . LPANEL_WEBMAIL_NONCE . '">';
if (!str_contains($page, $expected) || !str_contains($page, 'parent.rcmail.iframe_loaded(')
    || !str_contains($page, 'parent.rcmail.add2attachment_list("rcmfile1")')
    || str_contains($page, 'fullPageOnly') || str_contains($page, 'program/js/app.js')) {
    throw new RuntimeException('Roundcube did not authorize the iframe-only callback after reset.');
}

$output = new roundcube_iframe_fixture();
$output->include_script('https://assets.example.test/test.js', 'head', false);
$message_script = '<script>window.messageContent = true;</script>';
ob_start();
$output->write('<html><head></head><body>' . $message_script . '</body></html>');
$page = ob_get_clean();
if (!str_contains($page, '<script nonce="' . LPANEL_WEBMAIL_NONCE . '" src="program/js/app.js')
    || !str_contains($page, $message_script) || str_contains($page, 'assets.example.test')) {
    throw new RuntimeException('Roundcube did not limit script authorization to generated scripts.');
}

class roundcube_json_fixture extends lpanel_output_json
{
    public function __construct()
    {
    }

    public function executable_commands()
    {
        return $this->get_js_commands();
    }
}

class roundcube_plugin_fixture extends rcmail
{
    public static function set_output($output)
    {
        self::$instance = (new ReflectionClass(self::class))->newInstanceWithoutConstructor();
        self::$instance->output = $output;
    }
}

roundcube_plugin_fixture::set_output($output);
$plugin = new lpanel_brand($output->fixture_plugins());
$plugin->prepare_page(['write' => true, 'template' => 'login', 'content' => '']);
if (in_array('X-Lpanel-Webmail-Controls: 1', $output->headers, true)) {
    throw new RuntimeException('The anonymous sign-in page granted inline event handlers.');
}
$_SESSION['user_id'] = 1;
$output->set_env('blockedobjects', true);
$template = ['write' => true, 'template' => 'compose', 'content' => '<button onclick="rcmail.upload_input(\'uploadform\')">Attach</button>'];
if ($plugin->prepare_page($template) !== $template || $output->get_env('blockedobjects')
    || !in_array('X-Lpanel-Webmail-Controls: 1', $output->headers, true)) {
    throw new RuntimeException('Roundcube did not enable compose controls and suppress the remote image option.');
}

$json = new roundcube_json_fixture();
$attachment = ['complete' => true, 'html' => 'Document (2026).pdf'];
$json->command('add2attachment_list', 'rcmfile1', $attachment);
$result = $json->structured_response(['response' => ['exec' => '']])['response'];
if (array_key_exists('exec', $result) || $json->executable_commands() !== ''
    || $result['callbacks'][0] !== ['lpanel.commands', [
        'commands' => [['add2attachment_list', 'rcmfile1', $attachment]], 'redirect' => null,
    ]]) {
    throw new RuntimeException('Roundcube did not emit a structured attachment callback.');
}

echo "Roundcube authorizes generated scripts, upload callbacks and compose controls.\n";
