<?php
/**
 * Integration regression test for the lockout logic (S1, S2, S3). Needs a WordPress install
 * with Site Login Guard active:
 *
 *   wp eval-file wp-content/plugins/site-login-guard/tests/wp/test-lockout.php
 *
 * (tests/ is not shipped in the release zips; copy it next to the plugin or pass the path.)
 * Exit code 0 = all passed. Leaves no users, lockouts or option changes behind.
 *
 * @package SiteLoginGuard
 */

if ( ! defined( 'ABSPATH' ) || ! class_exists( 'SLGUARD_BruteForce' ) ) {
	fwrite( STDERR, "Run with wp eval-file inside a site where Site Login Guard is active.\n" );
	exit( 2 );
}

$GLOBALS['slguard_pass'] = 0; // eval-file runs in function scope: use $GLOBALS explicitly.
$GLOBALS['slguard_fail'] = 0;

/**
 * Assert.
 *
 * @param string $name Name.
 * @param bool   $ok   Result.
 * @param string $info Extra info.
 */
function slguard_t( $name, $ok, $info = '' ) {
	$ok ? $GLOBALS['slguard_pass']++ : $GLOBALS['slguard_fail']++;
	printf( "%s  %s%s\n", $ok ? 'PASS' : 'FAIL', $name, '' !== $info ? '  (' . $info . ')' : '' );
}

/**
 * Pretend the next requests come from $ip.
 *
 * @param string $ip IP.
 */
function slguard_from( $ip ) {
	$_SERVER['REMOTE_ADDR'] = $ip;
	SLGUARD_IP::flush();
}

/**
 * One password attempt through the real authenticate chain (+ wp_login on success).
 *
 * @param string $login Login.
 * @param string $pass  Password.
 * @return bool success
 */
function slguard_try( $login, $pass ) {
	$u = wp_authenticate( $login, $pass );
	if ( $u instanceof WP_User ) {
		do_action( 'wp_login', $u->user_login, $u );
		return true;
	}
	return false;
}

$slguard_saved = get_option( SLGUARD_Options::KEY );
SLGUARD_Options::update(
	array(
		'bf_enabled'        => 1,
		'max_retries'       => 3,
		'whitelist'         => '',
		'user_lock_enabled' => 1,
		'user_max_fails'    => 5,
	)
);

$slguard_admin_login = 'slguard_t_admin';
$slguard_sub_login   = 'slguard_t_sub';
$slguard_admin_id    = wp_insert_user( array( 'user_login' => $slguard_admin_login, 'user_pass' => 'Adm1n-pass-xyz', 'user_email' => 'slguard_t_admin@example.test', 'role' => 'editor' ) );
$slguard_sub_id      = wp_insert_user( array( 'user_login' => $slguard_sub_login, 'user_pass' => 'Sub-pass-xyz', 'user_email' => 'slguard_t_sub@example.test', 'role' => 'subscriber' ) );

echo "-- S1: success with another account must not reset the IP counter --\n";
slguard_from( '198.51.100.77' );
SLGUARD_BruteForce::unlock( '198.51.100.77' );
$slguard_locked_at = 0;
for ( $slguard_i = 1; $slguard_i <= 4 && ! $slguard_locked_at; $slguard_i++ ) {
	slguard_try( $slguard_admin_login, 'wrong' );
	if ( SLGUARD_BruteForce::locked_for() ) {
		$slguard_locked_at = $slguard_i;
		break;
	}
	slguard_try( $slguard_admin_login, 'wrong' );
	if ( SLGUARD_BruteForce::locked_for() ) {
		$slguard_locked_at = $slguard_i;
		break;
	}
	slguard_try( $slguard_sub_login, 'Sub-pass-xyz' );
}
slguard_t( 'Alternating 2 wrong (victim) + 1 right (own account) still locks the IP', $slguard_locked_at > 0, 'locked in cycle ' . $slguard_locked_at );
slguard_t( 'Lock happens on the 3rd wrong attempt (cycle 2)', 2 === $slguard_locked_at );

echo "-- S1 control: a user's own typos are forgiven by their own login --\n";
slguard_from( '198.51.100.78' );
SLGUARD_BruteForce::unlock( '198.51.100.78' );
slguard_try( $slguard_sub_login, 'typo1' );
slguard_try( $slguard_sub_login, 'typo2' );
slguard_try( $slguard_sub_login, 'Sub-pass-xyz' );
$slguard_row = SLGUARD_BruteForce::get_row( '198.51.100.78' );
slguard_t( 'Own failures cleared after own successful login', $slguard_row && 0 === (int) $slguard_row->fails, 'fails=' . ( $slguard_row ? $slguard_row->fails : 'none' ) );
slguard_try( $slguard_admin_login, 'wrong' );
slguard_try( $slguard_sub_login, 'Sub-pass-xyz' );
$slguard_row = SLGUARD_BruteForce::get_row( '198.51.100.78' );
slguard_t( 'Failure against another account survives that login', $slguard_row && 1 === (int) $slguard_row->fails, 'fails=' . ( $slguard_row ? $slguard_row->fails : 'none' ) );

echo "-- S2: rotating addresses inside one IPv6 /64 --\n";
SLGUARD_BruteForce::unlock( '2001:db8:77:1::/64' );
for ( $slguard_i = 1; $slguard_i <= 3; $slguard_i++ ) {
	slguard_from( '2001:db8:77:1::' . dechex( 4096 + $slguard_i ) );
	slguard_try( $slguard_admin_login, 'wrong' );
}
slguard_from( '2001:db8:77:1:ffff::1' );
slguard_t( 'Three hosts in one /64 -> whole /64 locked', SLGUARD_BruteForce::locked_for() > 0 );
slguard_from( '2001:db8:77:2::1' );
slguard_t( 'Neighbouring /64 not locked', 0 === SLGUARD_BruteForce::locked_for() );

echo "-- S3: per-account throttle --\n";
delete_user_meta( $slguard_admin_id, SLGUARD_BruteForce::M_USER_LOCK );
delete_user_meta( $slguard_admin_id, SLGUARD_BruteForce::M_KNOWN_IPS );
for ( $slguard_i = 1; $slguard_i <= 5; $slguard_i++ ) {
	slguard_from( '203.0.113.' . ( 100 + $slguard_i ) ); // A different IP every time (botnet).
	slguard_try( $slguard_admin_login, 'wrong' );
}
slguard_from( '203.0.113.200' );
slguard_t( 'Correct password refused from a new IP while the account is throttled', ! slguard_try( $slguard_admin_login, 'Adm1n-pass-xyz' ) );
update_user_meta( $slguard_admin_id, SLGUARD_BruteForce::M_KNOWN_IPS, array( '203.0.113.250' => time() ) );
slguard_from( '203.0.113.250' );
slguard_t( 'Owner still gets in from a network they used before', slguard_try( $slguard_admin_login, 'Adm1n-pass-xyz' ) );
slguard_t( 'Successful login clears the account throttle', '' === get_user_meta( $slguard_admin_id, SLGUARD_BruteForce::M_USER_LOCK, true ) );

// Cleanup.
global $wpdb;
foreach ( array( '198.51.100.77', '198.51.100.78', '2001:db8:77:1::/64', '203.0.113.101', '203.0.113.102', '203.0.113.103', '203.0.113.104', '203.0.113.105', '203.0.113.200', '203.0.113.250' ) as $slguard_k ) {
	SLGUARD_BruteForce::unlock( $slguard_k );
}
require_once ABSPATH . 'wp-admin/includes/user.php';
wp_delete_user( $slguard_admin_id );
wp_delete_user( $slguard_sub_id );
update_option( SLGUARD_Options::KEY, $slguard_saved, true );
SLGUARD_Options::flush();

printf( "\n%d passed, %d failed\n", $GLOBALS['slguard_pass'], $GLOBALS['slguard_fail'] );
exit( $GLOBALS['slguard_fail'] ? 1 : 0 );
