<?php

// Bootstrap the Joomla console with a process-local core:update command.
// Joomla's CLI has no local-package option. Override its download and
// extraction hooks while keeping its schema checks and update finalization.
use Joomla\Archive\Archive;
use Joomla\CMS\Console\UpdateCoreCommand;
use Joomla\CMS\Factory;
use Joomla\Database\DatabaseInterface;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

define('_JEXEC', 1);
define('JOOMLA_MINIMUM_PHP', '8.1.0');
if (version_compare(PHP_VERSION, JOOMLA_MINIMUM_PHP, '<')) {
    exit(1);
}
define('JPATH_BASE', getcwd());
require_once JPATH_BASE . '/includes/defines.php';
require_once JPATH_BASE . '/includes/framework.php';

$container = Factory::getContainer();
foreach (['session', 'JSession', Joomla\CMS\Session\Session::class,
          Joomla\Session\Session::class, Joomla\Session\SessionInterface::class] as $key) {
    $container->alias($key, 'session.cli');
}
$app = $container->get(Joomla\Console\Application::class);
Factory::$application = $app;
$app->set('tmp_path', __DIR__ . '/home');

$command = new class($container->get(DatabaseInterface::class)) extends UpdateCoreCommand {
    private bool $extracted = false;

    public function doExecute(InputInterface $input, OutputInterface $output): int
    {
        if (!is_file(__DIR__ . '/joomla-target')) {
            $info = $this->getUpdateModel()->getUpdateInformation();
            if (!isset($info['hasUpdate'])) {
                return 1;
            }
            echo "\nLPANEL_JOOMLA_TARGET=" . ($info['hasUpdate'] ? $info['latest'] : 'none') . "\n";
            return 0;
        }

        $result = parent::doExecute($input, $output);
        if ($result !== 0 || !$this->extracted) {
            return $result ?: 1;
        }
        echo "\nLPANEL_JOOMLA_UPDATE_COMPLETE\n";
        return 0;
    }

    public function downloadFile($url)
    {
        if ($this->updateInfo['latest'] !== file_get_contents(__DIR__ . '/joomla-target')) {
            throw new RuntimeException('Joomla update target changed during preparation');
        }

        // Joomla assembles a path for the downloaded file and later attempts
        // to remove it. The verified file stays outside Joomla's writable tmp.
        return 'lpanel-verified-package';
    }

    public function extractFile($file)
    {
        $tmp = $this->getApplication()->get('tmp_path');
        $directory = $tmp . '/extract-' . bin2hex(random_bytes(12));
        $archive = new Archive(['tmp_path' => $tmp]);
        if (!$archive->extract(__DIR__ . '/package.zip', $directory)) {
            throw new RuntimeException('Could not extract verified Joomla update');
        }
        $this->extracted = true;

        return ['extractdir' => $directory];
    }
};
$command->setName('core:update');
$app->addCommand($command);
$app->execute();
exit(1);
