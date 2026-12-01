<?php
/**
 * Standalone test for the CSV formula guard (S13). No WordPress needed.
 * Run: php tests/test-csv.php
 *
 * @package SiteLoginGuard
 */

define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/admin/class-slguard-admin.php';

$cases = array(
	array( '=1+1', "'=1+1" ),
	array( '+cmd', "'+cmd" ),
	array( '-2', "'-2" ),
	array( '@SUM(A1)', "'@SUM(A1)" ),
	array( "\t=1+1", "'\t=1+1" ),
	array( "\r=1+1", "'\r=1+1" ),
	array( 'admin', 'admin' ),
	array( '203.0.113.7', '203.0.113.7' ),
	array( '', '' ),
);
$pass = 0;
$fail = 0;
foreach ( $cases as $c ) {
	$got = SLGUARD_Admin::csv_cell( $c[0] );
	$ok  = $got === $c[1];
	$ok ? $pass++ : $fail++;
	printf( "%s  %-14s -> %s\n", $ok ? 'PASS' : 'FAIL', json_encode( $c[0] ), json_encode( $got ) );
}
printf( "\n%d passed, %d failed\n", $pass, $fail );
exit( $fail ? 1 : 0 );
