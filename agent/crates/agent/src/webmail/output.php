<?php
// Select the output classes before Roundcube starts the session and initializes plugins.
class lpanel_webmail extends rcmail
{
    public static function start()
    {
        self::$instance = new self('');
        self::$instance->startup();
    }

    public function load_gui($framed = false)
    {
        if (!$this->output instanceof lpanel_output_html) {
            $this->output = new lpanel_output_html($this->task, $framed);
        }
        return parent::load_gui($framed);
    }

    public function json_init()
    {
        if (!$this->output instanceof lpanel_output_json) {
            $this->output = new lpanel_output_json();
        }
        return parent::json_init();
    }
}

class lpanel_output_html extends rcmail_output_html
{
    public function __construct($task = null, $framed = false)
    {
        parent::__construct($task, $framed);
        // Roundcube treats leading slashes as skin-relative asset paths.
        $this->include_css('_lpanel/brand.css');
        $this->include_script('_lpanel/controls.js', 'head_bottom', false);
    }

    private function script_tag(array $attrs, ?string $source = null): string
    {
        return html::tag('script', ['nonce' => LPANEL_WEBMAIL_NONCE, 'nl' => true] + $attrs,
            $source === null ? '' : "\n" . $source . "\n", ['nonce', 'src']);
    }

    private function script_links(string $position): string
    {
        $tags = '';
        foreach ($this->script_files[$position] ?? [] as $file) {
            if ($file === '_lpanel/controls.js' || preg_match(
                '~^(?:program/js/|plugins/jqueryui/)(?:[a-z0-9_-]+/)*[a-z0-9_.-]+\.js(?:\?s=[0-9]+)?$~iD',
                $file
            )) {
                $tags .= $this->script_tag(['src' => $file]);
            }
        }
        return $tags;
    }

    protected function parse_conditions($input)
    {
        // Roundcube calls this on the installed skin templates before
        // expanding template objects and inserting message content.
        static $layout;
        $layout ??= file_get_contents('/usr/share/roundcube/skins/elastic/templates/includes/layout.html');
        if ($layout && preg_match('~<script>(.*?)</script>~s', $layout, $script)) {
            $input = str_replace($script[0], $this->script_tag([], $script[1]), $input);
        }
        foreach (['/deps/bootstrap.bundle.min.js', '/ui.js'] as $file) {
            $input = str_replace('<script src="' . $file . '"></script>',
                $this->script_tag(['src' => $file]), $input);
        }
        return parent::parse_conditions($input);
    }

    protected function _write($output = '')
    {
        // At this point write() has performed any iframe/reset cleanup and
        // queued the final commands. Add nonces at generation, before the
        // parent renderer inserts message and other HTML into the page.
        $head = ($this->scripts['head_top'] ?? '') . ($this->scripts['head'] ?? '');
        $foot = $this->scripts['foot'] ?? '';
        if (!empty($this->scripts['docready'])) {
            $foot .= "\n\$(function() {\n" . $this->scripts['docready'] . "\n});";
        }
        $header = $this->script_links('head') . ($head === '' ? '' : $this->script_tag([], $head))
            . $this->header . $this->script_links('head_bottom');
        $footer = $this->script_links('foot') . $this->footer
            . ($foot === '' ? '' : $this->script_tag([], $foot));
        $previous = [$this->header, $this->footer, $this->scripts, $this->script_files];
        [$this->header, $this->footer, $this->scripts, $this->script_files] = [$header, $footer, [], []];
        try {
            parent::_write($output);
        } finally {
            [$this->header, $this->footer, $this->scripts, $this->script_files] = $previous;
        }
    }
}

class lpanel_output_json extends rcmail_output_json
{
    private $redirect = null;

    public function redirect($p = [], $delay = 1)
    {
        $this->redirect = [$this->app->url($p), $delay];
        $this->send();
    }

    protected function get_js_commands()
    {
        return '';
    }

    public function structured_response($args)
    {
        unset($args['response']['exec']);
        if ($this->commands || $this->redirect !== null) {
            // Roundcube dispatches callbacks after applying response env and
            // labels. Run these commands before application plugin callbacks.
            $callback = ['lpanel.commands', ['commands' => $this->commands, 'redirect' => $this->redirect]];
            $callbacks = $args['response']['callbacks'] ?? [];
            array_unshift($callbacks, $callback);
            $args['response']['callbacks'] = $callbacks;
        }
        return $args;
    }
}
