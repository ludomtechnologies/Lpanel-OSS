<?php

declare(strict_types=1);

use Composer\Composer;
use Composer\Config;
use Composer\Command\CreateProjectCommand;
use Composer\Console\Application;
use Composer\DependencyResolver\Request;
use Composer\Downloader\DownloadManager;
use Composer\Downloader\GitDownloader;
use Composer\EventDispatcher\EventDispatcher;
use Composer\Exception\IrrecoverableDownloadException;
use Composer\Factory;
use Composer\Installer;
use Composer\IO\IOInterface;
use Composer\IO\NullIO;
use Composer\Package\PackageInterface;
use Composer\Semver\VersionParser;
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

function checkPlatform(): void
{
    $application = new Application();
    $application->setAutoExit(false);
    $status = $application->run(new ArrayInput([
        'command' => 'check-platform-reqs',
        '--no-dev' => true,
        '--no-plugins' => true,
        '--no-interaction' => true,
    ]));
    if ($status !== 0) {
        exit($status);
    }
}

if ($argv[1] === '--update') {
    $current = $argv[3];
    $major = (int) explode('.', $current)[0];
    $home = getenv('HOME');
    // Composer's @php scripts inherit the same INI as this process.
    putenv('PHPRC=' . $ini);
    foreach ([
        'COMPOSER_HOME' => '/composer',
        'COMPOSER_CACHE_DIR' => '/cache',
        'COMPOSER_CACHE_FILES_DIR' => '/cache/files',
        'COMPOSER_CACHE_REPO_DIR' => '/cache/repo',
        'COMPOSER_CACHE_VCS_DIR' => '/cache/vcs',
    ] as $variable => $path) {
        putenv($variable . '=' . $home . $path);
    }
    $io = new NullIO();
    $project = VerifiedSourceFactory::create($io, null, true, true);
    $project->getEventDispatcher()->setRunScripts(false);
    $vendor = getcwd() . '/vendor';
    $before = hash_file('sha256', 'composer.lock');
    $config = $project->getConfig();
    if ($config->get('vendor-dir') !== $vendor || $config->get('bin-dir') !== $vendor . '/bin'
        || !$config->get('lock') || !$before || !is_dir($vendor)) {
        exit(1);
    }
    $constraint = (new VersionParser())->parseConstraints('>=' . $current . ' <' . ($major + 1) . '.0.0');
    $status = Installer::create($io, $project)
        ->setUpdate(true)
        ->setInstall(false)
        ->setRunScripts(false)
        ->setDevMode(false)
        ->setPreferStable(true)
        ->setUpdateAllowList(['laravel/framework'])
        ->setUpdateAllowTransitiveDependencies(Request::UPDATE_LISTED_WITH_TRANSITIVE_DEPS_NO_ROOT_REQUIRE)
        ->setTemporaryConstraints(['laravel/framework' => $constraint])
        ->run();
    if ($status !== 0) {
        exit($status);
    }
    $after = hash_file('sha256', 'composer.lock');
    if (!$after) {
        exit(1);
    }
    if ($before === $after) {
        checkPlatform();
        echo "LPANEL_LARAVEL_UNCHANGED\n";
        exit(0);
    }
    // Use a fresh installed repository so every dependency uses the
    // verified source downloader. Run install scripts in the staged tree.
    if (!rename($vendor, '../home/previous-vendor')) {
        exit(1);
    }
    $project = VerifiedSourceFactory::create($io, null, true, false);
    $status = Installer::create($io, $project)
        ->setPreferSource(true)
        ->setRunScripts(true)
        ->setDevMode(false)
        ->setOptimizeAutoloader($config->get('optimize-autoloader'))
        ->setClassMapAuthoritative($config->get('classmap-authoritative'))
        ->run();
    if ($status !== 0) {
        exit($status);
    }
    checkPlatform();
    $installed = $project->getRepositoryManager()->getLocalRepository()->findPackage('laravel/framework', $constraint);
    $version = $installed ? ltrim($installed->getPrettyVersion(), 'v') : '';
    if (!preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $version) || version_compare($version, $current, '<')) {
        exit(1);
    }
    echo 'LPANEL_LARAVEL_UPDATED=' . $version . "\n";
    exit(0);
}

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

checkPlatform();

if (!glob('database/migrations/*_create_jobs_table.php')) {
    // Older Laravel projects need a jobs migration before the worker can be enabled.
    $process = new ProcessExecutor();
    $status = $process->execute([PHP_BINARY, '-c', $ini, 'artisan', 'queue:table', '--no-interaction'], $output);
    if ($status !== 0) {
        exit($status);
    }
}

echo 'LPANEL_LARAVEL_VERSION=' . $projectVersion . "\n";
