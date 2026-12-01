<?php
$cfg['blowfish_secret'] = hex2bin('@SECRET@');
$cfg['TempDir'] = '/var/lib/lpanel/pma-tmp';
$cfg['AllowArbitraryServer'] = false;
$cfg['PmaAbsoluteUri'] = 'https://' . ($_SERVER['SERVER_NAME'] ?? 'localhost') . '/phpmyadmin/';
$cfg['CookieSameSite'] = 'Lax';
$cfg['Servers'][1] = [
    'host' => 'localhost',
    'auth_type' => 'signon',
    'SignonSession' => 'lpanel_pma_signon',
    'SignonURL' => $cfg['PmaAbsoluteUri'] . 'lpanel-signon.php',
    'SignonCookieParams' => [
        'path' => '/phpmyadmin',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Lax',
    ],
    'AllowNoPassword' => false,
];
