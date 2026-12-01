<?php

declare(strict_types=1);

use Composer\Composer;
use Composer\Config;
use Composer\Command\CreateProjectCommand;
use Composer\Console\Application;
use Composer\Downloader\DownloadManager;
use Composer\Downloader\GitDownloader;
use Composer\EventDispatcher\EventDispatcher;
use Composer\Exception\IrrecoverableDownloadException;
use Composer\Factory;
use Composer\IO\IOInterface;
use Composer\Package\PackageInterface;
use Composer\Util\HttpDownloader;
use Composer\Util\ProcessExecutor;
use React\Promise\PromiseInterface;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Input\InputInterface;

$ini = dirname((string) getenv('PHP_INI_SCAN_DIR')) . '/php.ini';
if (PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION !== $argv[2] || php_ini_loaded_file() !== $ini) {
    file_put_contents('php://stderr', "PHP CLI does not match the site's PHP-FPM runtime.\n");
    exit(1);
}

$composer = realpath('/opt/lpanel/tools/bin/composer');
if ($composer === false || !is_executable('/usr/bin/git')) {
    file_put_contents('php://stderr', "Laravel installation requires Composer from tools.ensure and Git.\n");
    exit(1);
}
require 'phar://' . $composer . '/src/bootstrap.php';

final class PinnedGitDownloader extends GitDownloader
{
    public function download(PackageInterface $package, string $path, ?PackageInterface $prevPackage = null): PromiseInterface
    {
        // Fetch directly into the destination after Composer has prepared it.
        return React\Promise\resolve(null);
    }

    public function install(PackageInterface $package, string $path): PromiseInterface
    {
        $commit = $package->getSourceReference() ?? '';
        $url = $package->getSourceUrl() ?? '';
        if (!preg_match('/\A[0-9a-f]{40}\z/', $commit)
            || !preg_match('~\Ahttps://[a-zA-Z0-9.-]+/[a-zA-Z0-9._/-]+\z~', $url)) {
            throw new IrrecoverableDownloadException('Expected an HTTPS source and published Git commit hash for ' . $package->getName());
        }

        $this->filesystem->ensureDirectoryExists($path);
        $this->git($path, ['init', '--quiet', '--template=']);
        $this->git($path, [
            '-c', 'fetch.fsckObjects=true',
            '-c', 'protocol.allow=never',
            '-c', 'protocol.https.allow=always',
            'fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules',
            '--', $url, $commit,
        ]);
        if ($this->git($path, ['rev-parse', '--verify', 'FETCH_HEAD^{commit}']) !== $commit) {
            throw new IrrecoverableDownloadException('Git commit checksum mismatch for ' . $package->getName());
        }
        $this->git($path, ['checkout', '--quiet', '--detach', 'FETCH_HEAD', '--']);
        return React\Promise\resolve(null);
    }

    /** @param list<string> $args */
    private function git(string $directory, array $args): string
    {
        if ($this->process->execute(['/usr/bin/git', ...$args], $output, $directory) !== 0) {
            throw new IrrecoverableDownloadException(trim($this->process->getErrorOutput()));
        }
        return trim($output);
    }
}

final class VerifiedSourceFactory extends Factory
{
    public function createDownloadManager(IOInterface $io, Config $config, HttpDownloader $httpDownloader, ProcessExecutor $process, ?EventDispatcher $eventDispatcher = null): DownloadManager
    {
        // Composer can fall back from source to dist, where checksums are optional.
        // Register only the downloader that verifies Git objects before checkout.
        $manager = new DownloadManager($io);
        $manager->setDownloader('git', new PinnedGitDownloader($io, $config, $process));
        return $manager;
    }
}

final class VerifiedCreateProject extends CreateProjectCommand
{
    protected function createComposerInstance(InputInterface $input, IOInterface $io, $config = null, ?bool $disablePlugins = null, ?bool $disableScripts = null): Composer
    {
        return VerifiedSourceFactory::create($io, $config, true, true);
    }
}

putenv('GIT_CONFIG_NOSYSTEM=1');
putenv('GIT_CONFIG_GLOBAL=/dev/null');
putenv('GIT_TERMINAL_PROMPT=0');

$application = new Application();
$application->add(new VerifiedCreateProject());
$application->setAutoExit(false);
$status = $application->run(new ArrayInput([
    'command' => 'create-project',
    'package' => 'laravel/laravel',
    'directory' => '.',
    'version' => $argv[1],
    '--prefer-source' => true,
    '--no-interaction' => true,
    '--no-dev' => true,
    '--no-scripts' => true,
    '--no-plugins' => true,
    '--no-progress' => true,
    '--remove-vcs' => true,
]));
if ($status !== 0) {
    exit($status);
}
$projectVersion = getenv('COMPOSER_ROOT_VERSION');

$platformCheck = new Application();
$platformCheck->setAutoExit(false);
$status = $platformCheck->run(new ArrayInput([
    'command' => 'check-platform-reqs',
    '--no-dev' => true,
    '--no-plugins' => true,
    '--no-interaction' => true,
]));
if ($status !== 0) {
    exit($status);
}

if (!glob('database/migrations/*_create_jobs_table.php')) {
    // Older Laravel projects need a jobs migration before the worker can be enabled.
    $process = new ProcessExecutor();
    $status = $process->execute([PHP_BINARY, '-c', $ini, 'artisan', 'queue:table', '--no-interaction'], $output);
    if ($status !== 0) {
        exit($status);
    }
}

echo 'LPANEL_LARAVEL_VERSION=' . $projectVersion . "\n";
