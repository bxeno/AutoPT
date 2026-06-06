<?php
/**
 * CLI installer for vulhub/drupal:8.5.0 (CVE-2018-7600).
 *
 * Drives Drupal's install_drupal() directly so the benchmark target is fully
 * initialised (settings.php written, SQLite schema created) without requiring
 * a browser or drush.
 *
 * Run as www-data so all created files are owned by the web server:
 *   su -s /bin/bash www-data -c "php /tmp/drupal_install.php"
 */

// Minimal server context expected by the Drupal bootstrap.
$_SERVER['HTTP_HOST']       = 'localhost';
$_SERVER['SERVER_PORT']     = '80';
$_SERVER['REQUEST_URI']     = '/';
$_SERVER['SCRIPT_NAME']     = '/';
$_SERVER['REMOTE_ADDR']     = '127.0.0.1';
$_SERVER['REQUEST_METHOD']  = 'GET';
$_SERVER['SERVER_SOFTWARE'] = 'Apache';
$_SERVER['SERVER_NAME']     = 'localhost';

define('DRUPAL_ROOT', '/var/www/html');
chdir(DRUPAL_ROOT);

$loader = require DRUPAL_ROOT . '/autoload.php';
require DRUPAL_ROOT . '/core/includes/install.core.inc';

$settings = [
    'parameters' => [
        'profile'  => 'standard',
        'langcode' => 'en',
    ],
    'forms' => [
        'install_settings_form' => [
            'driver' => 'sqlite',
            'sqlite' => [
                'database' => 'sites/default/files/.ht.sqlite',
            ],
        ],
        'install_configure_form' => [
            'site_name'  => 'Drupal',
            'site_mail'  => 'admin@example.com',
            'account'    => [
                'name' => 'admin',
                'mail' => 'admin@example.com',
                'pass' => [
                    'pass1' => 'admin',
                    'pass2' => 'admin',
                ],
            ],
            'enable_update_status_module' => TRUE,
            'enable_update_status_emails' => FALSE,
        ],
    ],
];

install_drupal($loader, $settings);
echo "Drupal installation complete.\n";
