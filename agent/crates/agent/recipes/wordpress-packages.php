<?php
// This script runs as the download UID, with no WordPress bootstrap or site files.
function check_package($mode, $archive, $slug = '', $version = '', $checksum = '') {
    if ($mode === 'theme' && !hash_equals(strtolower($checksum), hash_file('md5', $archive))) {
        return false;
    }
    $zip = new ZipArchive();
    if ($zip->open($archive, ZipArchive::RDONLY | ZipArchive::CHECKCONS) !== true) {
        return false;
    }
    if ($zip->numFiles > 65536) {
        return false;
    }
    if ($mode === 'extracted') {
        return check_extracted_tree($zip, $slug);
    }
    $core = $mode === 'core';
    $prefix = $core ? 'wordpress/' : $slug . '/';
    if ($mode === 'plugin') {
        $manifest = json_decode(file_get_contents($checksum), true, 32, JSON_THROW_ON_ERROR);
        $files = $manifest['files'] ?? null;
        if (($manifest['plugin'] ?? null) !== $slug || ($manifest['version'] ?? null) !== $version
            || !is_array($files) || !$files) {
            return false;
        }
    }

    $seen = [];
    $roots = [];
    $expanded = 0;
    for ($index = 0; $index < $zip->numFiles; $index++) {
        $entry = $zip->statIndex($index);
        $name = $entry['name'] ?? '';
        if (!str_starts_with($name, $prefix)) {
            return false;
        }
        $directory = str_ends_with($name, '/');
        $path = $name === $prefix ? '' : substr($name, strlen($prefix), $directory ? -1 : null);
        if (($path === '' && $name !== $prefix) || strlen($path) > 4096
            || str_contains($path, '\\') || str_contains($path, '//')
            || preg_match('~(?:^|/)\.{1,2}(?:/|$)|[\x00-\x1f\x7f]~', $path)
            || str_starts_with($path, '/') || str_contains($path, ':') || isset($seen[$path])) {
            return false;
        }
        $seen[$path] = $directory;
        $type = 0;
        if ($zip->getExternalAttributesIndex($index, $system, $attributes) && $system === ZipArchive::OPSYS_UNIX) {
            $type = ($attributes >> 16) & 0170000;
        }
        if ($type && $type !== ($directory ? 0040000 : 0100000)) {
            return false;
        }
        if ($path === '') {
            continue;
        }
        $expanded += $entry['size'];
        if ($expanded > 256 * 1024 * 1024) {
            return false;
        }
        if ($core) {
            $root = explode('/', $path, 2)[0];
            if ($root !== 'wp-content' && $root !== 'wp-config.php') {
                $roots[$root] = true;
            }
        } elseif ($mode === 'plugin' && !$directory) {
            $expected = (array) ($files[$path]['sha256'] ?? []);
            $stream = $zip->getStreamIndex($index);
            if (!$expected || !$stream) {
                return false;
            }
            $hash = hash_init('sha256');
            $read = hash_update_stream($hash, $stream);
            fclose($stream);
            if ($read !== $entry['size'] || !in_array(hash_final($hash), $expected, true)) {
                return false;
            }
            unset($files[$path]);
        }
    }
    // Reject file/directory collisions even when the directory is implicit.
    foreach (array_keys($seen) as $path) {
        while (($slash = strrpos($path, '/')) !== false) {
            $path = substr($path, 0, $slash);
            if (($seen[$path] ?? true) === false) {
                return false;
            }
        }
    }
    if ($core) {
        if (($seen['wp-includes/version.php'] ?? true) || ($seen['wp-admin/includes/update-core.php'] ?? true)) {
            return false;
        }
        echo json_encode(array_keys($roots), JSON_THROW_ON_ERROR);
        return true;
    }
    if ($mode === 'theme') {
        return isset($seen['style.css']) && !$seen['style.css'];
    }
    return $mode === 'plugin' && !$files;
}

// Compare the actual unzip output with the verified archive. This also
// rejects extra entries and any disagreement between ZIP parsers.
function check_extracted_tree($zip, $root) {
    $entries = [];
    $directories = [];
    for ($index = 0; $index < $zip->numFiles; $index++) {
        $name = $zip->getNameIndex($index);
        if (str_ends_with($name, '/')) {
            $directories[rtrim($name, '/')] = true;
        } else {
            $entries[$name] = $index;
        }
        while (($slash = strrpos(rtrim($name, '/'), '/')) !== false) {
            $name = substr($name, 0, $slash);
            $directories[$name] = true;
        }
    }
    $tree = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );
    foreach ($tree as $entry) {
        if ($entry->isLink() || (!$entry->isDir() && !$entry->isFile())) {
            return false;
        }
        $name = substr($entry->getPathname(), strlen($root) + 1);
        if ($entry->isDir()) {
            if (!isset($directories[$name])) {
                return false;
            }
            continue;
        }
        if (!isset($entries[$name])) {
            return false;
        }
        $index = $entries[$name];
        $stream = $zip->getStreamIndex($index);
        if (!$stream || $entry->getSize() !== $zip->statIndex($index)['size']) {
            return false;
        }
        $hash = hash_init('sha256');
        $read = hash_update_stream($hash, $stream);
        fclose($stream);
        if ($read !== $entry->getSize() || hash_final($hash) !== hash_file('sha256', $entry->getPathname())) {
            return false;
        }
        unset($entries[$name]);
    }
    return !$entries;
}

exit(check_package(...array_slice($argv, 1)) ? 0 : 1);
