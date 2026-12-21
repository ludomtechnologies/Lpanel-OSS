<?php
// Invoked only by the managed nginx location, in the site's PHP-FPM pool.
// nginx checks the original and candidate with its own access policy first.
http_response_code(404);
$root = ($_SERVER['LPANEL_IMAGE_ROOT'] ?? '') . '/';
$source = $_SERVER['LPANEL_IMAGE_SOURCE'] ?? '';
$variant = $_SERVER['LPANEL_IMAGE_VARIANT'] ?? '';
if ($root === '/' || strncmp($source, $root, strlen($root)) !== 0
    || strncmp($variant, $root, strlen($root)) !== 0
    || realpath($source) !== $source || realpath($variant) !== $variant
    || !is_file($source) || !is_file($variant)) {
    return;
}

$max = 16 * 1024 * 1024;
// One open gives us both the binding and the bytes that will be served.
$record = @file_get_contents($variant, false, null, 0, $max + 65);
if ($record === false || strlen($record) < 76 || strlen($record) > $max + 64
    || substr($record, 64, 4) !== 'RIFF' || substr($record, 72, 4) !== 'WEBP') {
    return;
}

// Read the current source after the variant. A same-name, same-size or
// same-mtime replacement must still match the bytes used by the encoder.
clearstatcache(true);
if (realpath($source) !== $source || !is_file($source)) {
    return;
}
$original = @file_get_contents($source, false, null, 0, $max + 1);
if ($original === false || strlen($original) > $max
    || !hash_equals(substr($record, 0, 64), hash('sha256', $original))) {
    return;
}

http_response_code(200);
header('Content-Type: image/webp');
header('Content-Length: ' . (strlen($record) - 64));
header('Cache-Control: private, no-store');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'HEAD') {
    echo substr($record, 64);
}
