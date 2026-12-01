<?php
/**
 * Standalone test: the GitHub updater only accepts the site-login-guard GitHub build asset.
 * Run: php tests/test-updater.php
 */
define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/includes/class-slguard-updater.php';

$pass = 0;
$fail = 0;
$cases = array(
	'site-login-guard-2.0.0-github.zip'  => true,
	'site-login-guard-2.10.3-github.zip' => true,
	'site-login-guard-2.0.0-wporg.zip'   => false,
	'siteguard-security-1.1.1.zip'       => false,
	'site-login-guard.zip'               => false,
	'site-login-guard-2.0.0-github.zip.sha256' => false,
	'x-site-login-guard-2.0.0-github.zip' => false,
);
foreach ( $cases as $name => $want ) {
	$got = SLGUARD_Updater::is_package_name( $name );
	$ok  = $got === $want;
	$ok ? $pass++ : $fail++;
	printf( "%s  %-42s -> %s\n", $ok ? 'PASS' : 'FAIL', $name, $got ? 'accepted' : 'skipped' );
}
printf( "\n%d passed, %d failed\n", $pass, $fail );
exit( $fail ? 1 : 0 );
