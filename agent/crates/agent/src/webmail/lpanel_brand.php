<?php
class lpanel_brand extends rcube_plugin
{
    private const RECEIVE_ONLY = 'Webmail can receive mail. Sending is unavailable until authenticated SMTP submission is enabled.';

    public function init()
    {
        if (rcmail::get_instance()->config->get('lpanel_receive_only')) {
            $this->add_hook('message_before_send', static function ($args) {
                return array_replace($args, ['abort' => true, 'error' => self::RECEIVE_ONLY]);
            });
        }
        $output = rcmail::get_instance()->output;
        if ($output instanceof lpanel_output_json) {
            $this->add_hook('render_response', [$output, 'structured_response']);
        }
        $this->add_hook('render_page', [$this, 'prepare_page']);
        $this->add_hook('send_page', [$this, 'prepare_attachment']);
        $this->add_hook('template_container', [$this, 'notice']);
    }

    public function prepare_page($args)
    {
        // Core GUI templates use inline event attributes, including
        // attachment actions whose arguments vary with the message.
        $output = rcmail::get_instance()->output;
        if (!empty($args['write']) && !empty($_SESSION['user_id'])) {
            $output->header('X-Lpanel-Webmail-Controls: 1');
        }
        // Elastic uses this flag to show the remote-images prompt.
        $output->set_env('blockedobjects', false);
        return $args;
    }

    public function prepare_attachment($args)
    {
        if (rcmail::get_instance()->output instanceof rcmail_html_page) {
            // HTML attachment previews have their own remote-resource warning.
            $style = '<style>.rcmail-inline-buttons button[onclick*="_safe=1"]{display:none!important}</style>';
            $args['content'] = preg_replace('~</head>~i', $style . '</head>', $args['content'], 1);
        }
        return $args;
    }

    public function notice($args)
    {
        if ($args['name'] === 'loginfooter' && rcmail::get_instance()->config->get('lpanel_receive_only')) {
            $args['content'] .= html::p([], self::RECEIVE_ONLY);
        }
        return $args;
    }
}
