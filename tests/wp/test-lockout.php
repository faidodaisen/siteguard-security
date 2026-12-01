<?php
/**
 * Integration regression test for the lockout logic (S1, S2, S3). Needs a WordPress install
 * with FDWP Guard active:
 *
 *   wp eval-file wp-content/plugins/fdwp-guard/tests/wp/test-lockout.php
 *
 * (tests/ is not shipped in the release zips; copy it next to the plugin or pass the path.)
 * Exit code 0 = all passed. Leaves no users, lockouts or option changes behind.
 *
 * @package FDWPGuard
 */

if ( ! defined( 'ABSPATH' ) || ! class_exists( 'FDWPG_BruteForce' ) ) {
	fwrite( STDERR, "Run with wp eval-file inside a site where FDWP Guard is active.\n" );
	exit( 2 );
}

$GLOBALS['fdwpg_pass'] = 0; // eval-file runs in function scope: use $GLOBALS explicitly.
$GLOBALS['fdwpg_fail'] = 0;

/**
 * Assert.
 *
 * @param string $name Name.
 * @param bool   $ok   Result.
 * @param string $info Extra info.
 */
function fdwpg_t( $name, $ok, $info = '' ) {
	$ok ? $GLOBALS['fdwpg_pass']++ : $GLOBALS['fdwpg_fail']++;
	printf( "%s  %s%s\n", $ok ? 'PASS' : 'FAIL', $name, '' !== $info ? '  (' . $info . ')' : '' );
}

/**
 * Pretend the next requests come from $ip.
 *
 * @param string $ip IP.
 */
function fdwpg_from( $ip ) {
	$_SERVER['REMOTE_ADDR'] = $ip;
	FDWPG_IP::flush();
}

/**
 * One password attempt through the real authenticate chain (+ wp_login on success).
 *
 * @param string $login Login.
 * @param string $pass  Password.
 * @return bool success
 */
function fdwpg_try( $login, $pass ) {
	$u = wp_authenticate( $login, $pass );
	if ( $u instanceof WP_User ) {
		do_action( 'wp_login', $u->user_login, $u );
		return true;
	}
	return false;
}

$fdwpg_saved = get_option( FDWPG_Options::KEY );
FDWPG_Options::update(
	array(
		'bf_enabled'        => 1,
		'max_retries'       => 3,
		'whitelist'         => '',
		'user_lock_enabled' => 1,
		'user_max_fails'    => 5,
	)
);

$fdwpg_admin_login = 'fdwpg_t_admin';
$fdwpg_sub_login   = 'fdwpg_t_sub';
$fdwpg_admin_id    = wp_insert_user( array( 'user_login' => $fdwpg_admin_login, 'user_pass' => 'Adm1n-pass-xyz', 'user_email' => 'fdwpg_t_admin@example.test', 'role' => 'editor' ) );
$fdwpg_sub_id      = wp_insert_user( array( 'user_login' => $fdwpg_sub_login, 'user_pass' => 'Sub-pass-xyz', 'user_email' => 'fdwpg_t_sub@example.test', 'role' => 'subscriber' ) );

echo "-- S1: success with another account must not reset the IP counter --\n";
fdwpg_from( '198.51.100.77' );
FDWPG_BruteForce::unlock( '198.51.100.77' );
$fdwpg_locked_at = 0;
for ( $fdwpg_i = 1; $fdwpg_i <= 4 && ! $fdwpg_locked_at; $fdwpg_i++ ) {
	fdwpg_try( $fdwpg_admin_login, 'wrong' );
	if ( FDWPG_BruteForce::locked_for() ) {
		$fdwpg_locked_at = $fdwpg_i;
		break;
	}
	fdwpg_try( $fdwpg_admin_login, 'wrong' );
	if ( FDWPG_BruteForce::locked_for() ) {
		$fdwpg_locked_at = $fdwpg_i;
		break;
	}
	fdwpg_try( $fdwpg_sub_login, 'Sub-pass-xyz' );
}
fdwpg_t( 'Alternating 2 wrong (victim) + 1 right (own account) still locks the IP', $fdwpg_locked_at > 0, 'locked in cycle ' . $fdwpg_locked_at );
fdwpg_t( 'Lock happens on the 3rd wrong attempt (cycle 2)', 2 === $fdwpg_locked_at );

echo "-- S1 control: a user's own typos are forgiven by their own login --\n";
fdwpg_from( '198.51.100.78' );
FDWPG_BruteForce::unlock( '198.51.100.78' );
fdwpg_try( $fdwpg_sub_login, 'typo1' );
fdwpg_try( $fdwpg_sub_login, 'typo2' );
fdwpg_try( $fdwpg_sub_login, 'Sub-pass-xyz' );
$fdwpg_row = FDWPG_BruteForce::get_row( '198.51.100.78' );
fdwpg_t( 'Own failures cleared after own successful login', $fdwpg_row && 0 === (int) $fdwpg_row->fails, 'fails=' . ( $fdwpg_row ? $fdwpg_row->fails : 'none' ) );
fdwpg_try( $fdwpg_admin_login, 'wrong' );
fdwpg_try( $fdwpg_sub_login, 'Sub-pass-xyz' );
$fdwpg_row = FDWPG_BruteForce::get_row( '198.51.100.78' );
fdwpg_t( 'Failure against another account survives that login', $fdwpg_row && 1 === (int) $fdwpg_row->fails, 'fails=' . ( $fdwpg_row ? $fdwpg_row->fails : 'none' ) );

echo "-- S2: rotating addresses inside one IPv6 /64 --\n";
FDWPG_BruteForce::unlock( '2001:db8:77:1::/64' );
for ( $fdwpg_i = 1; $fdwpg_i <= 3; $fdwpg_i++ ) {
	fdwpg_from( '2001:db8:77:1::' . dechex( 4096 + $fdwpg_i ) );
	fdwpg_try( $fdwpg_admin_login, 'wrong' );
}
fdwpg_from( '2001:db8:77:1:ffff::1' );
fdwpg_t( 'Three hosts in one /64 -> whole /64 locked', FDWPG_BruteForce::locked_for() > 0 );
fdwpg_from( '2001:db8:77:2::1' );
fdwpg_t( 'Neighbouring /64 not locked', 0 === FDWPG_BruteForce::locked_for() );

echo "-- S3: per-account throttle --\n";
delete_user_meta( $fdwpg_admin_id, FDWPG_BruteForce::M_USER_LOCK );
delete_user_meta( $fdwpg_admin_id, FDWPG_BruteForce::M_KNOWN_IPS );
for ( $fdwpg_i = 1; $fdwpg_i <= 5; $fdwpg_i++ ) {
	fdwpg_from( '203.0.113.' . ( 100 + $fdwpg_i ) ); // A different IP every time (botnet).
	fdwpg_try( $fdwpg_admin_login, 'wrong' );
}
fdwpg_from( '203.0.113.200' );
fdwpg_t( 'Correct password refused from a new IP while the account is throttled', ! fdwpg_try( $fdwpg_admin_login, 'Adm1n-pass-xyz' ) );
update_user_meta( $fdwpg_admin_id, FDWPG_BruteForce::M_KNOWN_IPS, array( '203.0.113.250' => time() ) );
fdwpg_from( '203.0.113.250' );
fdwpg_t( 'Owner still gets in from a network they used before', fdwpg_try( $fdwpg_admin_login, 'Adm1n-pass-xyz' ) );
fdwpg_t( 'Successful login clears the account throttle', '' === get_user_meta( $fdwpg_admin_id, FDWPG_BruteForce::M_USER_LOCK, true ) );

// Cleanup.
global $wpdb;
foreach ( array( '198.51.100.77', '198.51.100.78', '2001:db8:77:1::/64', '203.0.113.101', '203.0.113.102', '203.0.113.103', '203.0.113.104', '203.0.113.105', '203.0.113.200', '203.0.113.250' ) as $fdwpg_k ) {
	FDWPG_BruteForce::unlock( $fdwpg_k );
}
require_once ABSPATH . 'wp-admin/includes/user.php';
wp_delete_user( $fdwpg_admin_id );
wp_delete_user( $fdwpg_sub_id );
update_option( FDWPG_Options::KEY, $fdwpg_saved, true );
FDWPG_Options::flush();

printf( "\n%d passed, %d failed\n", $GLOBALS['fdwpg_pass'], $GLOBALS['fdwpg_fail'] );
exit( $GLOBALS['fdwpg_fail'] ? 1 : 0 );
