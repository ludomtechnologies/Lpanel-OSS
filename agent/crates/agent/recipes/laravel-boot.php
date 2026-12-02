<?php

declare(strict_types=1);

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Bootstrap\LoadEnvironmentVariables;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;

$root = getcwd();
$cache = $root . '/bootstrap/cache';
if ($root === false || realpath($cache) !== $cache) {
    exit(1);
}

if ($argv[1] === '--stage') {
    $live = $argv[2];
    // Expose sources to Composer autoload generation and Laravel boot without
    // copying the project. Keep writable runtime paths inside the workspace.
    foreach ([
        '' => ['.env', 'app', 'config', 'database', 'lang', 'resources', 'routes'],
        'bootstrap/' => ['providers.php'],
    ] as $prefix => $names) {
        foreach ($names as $name) {
            $relative = $prefix . $name;
            $source = $live . '/' . $relative;
            if (file_exists($source) && !symlink($source, $root . '/' . $relative)) {
                exit(1);
            }
        }
    }
    foreach (['public', 'storage/app', 'storage/logs', 'storage/framework/cache/data',
        'storage/framework/sessions', 'storage/framework/views'] as $directory) {
        if (!mkdir($root . '/' . $directory, 0700, true)) {
            exit(1);
        }
    }
    exit(0);
}

$_ENV['APP_RUNNING_IN_CONSOLE'] = $_SERVER['APP_RUNNING_IN_CONSOLE'] = 'false';
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['HTTP_HOST'] = $argv[2];
$_SERVER['HTTPS'] = 'on';
require $root . '/vendor/autoload.php';
$app = require $root . '/bootstrap/app.php';
(new LoadEnvironmentVariables())->bootstrap($app);

// The update only journals files under the managed project's cache directory.
// Refuse custom manifest paths before boot can write to them.
$manifests = [
    'APP_PACKAGES_CACHE' => $cache . '/packages.php',
    'APP_SERVICES_CACHE' => $cache . '/services.php',
];
$manifestPaths = fn () => [$app->getCachedPackagesPath(), $app->getCachedServicesPath()];
if ($manifestPaths() !== array_values($manifests)) {
    exit(1);
}

$hashes = [];
if ($argv[1] === '--prepare') {
    foreach ($manifests as $path) {
        if ((file_exists($path) || is_link($path)) && !unlink($path)) {
            exit(1);
        }
    }
} elseif ($argv[1] === '--verify') {
    // Laravel can recompile a service manifest during boot. Let it do so
    // only on a copy, so a failed probe preserves the journaled live inode.
    $probe = getenv('HOME') . '/boot-' . bin2hex(random_bytes(16));
    if (!mkdir($probe, 0700)) {
        exit(1);
    }
    foreach ($manifests as $variable => $path) {
        $copy = $probe . '/' . basename($path);
        if (!is_file($path) || is_link($path) || !copy($path, $copy) || !($hash = hash_file('sha256', $copy))) {
            exit(1);
        }
        $hashes[$copy] = $hash;
        $manifests[$variable] = $copy;
    }
    $redirectManifests = static function () use ($manifests): void {
        foreach ($manifests as $variable => $path) {
            $_ENV[$variable] = $_SERVER[$variable] = $path;
        }
    };
    $redirectManifests();
    $app->afterBootstrapping(LoadEnvironmentVariables::class, $redirectManifests);
    if ($manifestPaths() !== array_values($manifests)) {
        exit(1);
    }
} else {
    exit(1);
}

// Bootstrap the HTTP kernel without dispatching a request to an app route.
$kernel = $app->make(Kernel::class);
$app->instance('request', Request::create('https://' . $argv[2] . '/'));
Facade::clearResolvedInstance('request');
$kernel->bootstrap();
if (!$app->isBooted() || $manifestPaths() !== array_values($manifests)) {
    exit(1);
}
foreach ($manifests as $path) {
    if (!is_file($path) || is_link($path) || (isset($hashes[$path]) && hash_file('sha256', $path) !== $hashes[$path])) {
        exit(1);
    }
}
echo "LPANEL_LARAVEL_BOOTED\n";
