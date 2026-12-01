<?php
/**
 * Standalone test for SLGUARD_IP (no WordPress needed).
 * Run: php tests/test-ip.php   (exit code 0 = all passed)
 *
 * @package SiteLoginGuard
 */

define( 'ABSPATH', __DIR__ . '/' );

function sanitize_text_field( $s ) {
	return trim( preg_replace( '/[\r\n\t ]+/', ' ', strip_tags( (string) $s ) ) );
}
function wp_unslash( $s ) {
	return is_string( $s ) ? stripslashes( $s ) : $s;
}
function __( $s, $d = null ) {
	return $s;
}
function apply_filters( $hook, $value ) {
	return $value;
}
function get_site_option( $k, $d = false ) {
	return $d;
}

class SLGUARD_Options {
	public static $o = array();
	public static function get( $k ) {
		$d = array( 'ip_method' => 'REMOTE_ADDR', 'trusted_proxies' => '', 'whitelist' => '', 'blacklist' => '' );
		return array_key_exists( $k, self::$o ) ? self::$o[ $k ] : ( $d[ $k ] ?? null );
	}
}

require dirname( __DIR__ ) . '/includes/class-slguard-ip.php';

$pass = 0;
$fail = 0;

/**
 * One scenario.
 *
 * @param string $name         Name.
 * @param array  $server       $_SERVER keys.
 * @param array  $opts         Option overrides.
 * @param string $want_ip      Expected IP.
 * @param mixed  $want_misconf Expected misconfiguration method.
 * @param bool   $want_cf      Expected CF warning.
 */
function scenario( $name, array $server, array $opts, $want_ip, $want_misconf, $want_cf ) {
	global $pass, $fail;
	$_SERVER          = $server;
	SLGUARD_Options::$o  = $opts;
	SLGUARD_IP::flush();
	$ip   = SLGUARD_IP::current();
	$mc   = SLGUARD_IP::misconfiguration();
	$cf   = SLGUARD_IP::behind_cloudflare_misconfigured();
	$got  = $mc ? $mc['method'] : false;
	$ok   = $ip === $want_ip && $got === $want_misconf && $cf === $want_cf;
	$ok ? $pass++ : $fail++;
	printf(
		"%s  %-58s current=%-15s misconf=%-22s cf_warn=%s\n",
		$ok ? 'PASS' : 'FAIL',
		$name,
		$ip,
		var_export( $got, true ),
		var_export( $cf, true )
	);
	if ( ! $ok ) {
		printf( "      expected current=%s misconf=%s cf_warn=%s\n", $want_ip, var_export( $want_misconf, true ), var_export( $want_cf, true ) );
	}
}

/**
 * Simple equality check.
 *
 * @param string $name Name.
 * @param mixed  $got  Got.
 * @param mixed  $want Want.
 */
function check( $name, $got, $want ) {
	global $pass, $fail;
	$ok = $got === $want;
	$ok ? $pass++ : $fail++;
	printf( "%s  %-58s got=%s\n", $ok ? 'PASS' : 'FAIL', $name, var_export( $got, true ) );
	if ( ! $ok ) {
		printf( "      expected %s\n", var_export( $want, true ) );
	}
}

$cf  = array( 'ip_method' => 'HTTP_CF_CONNECTING_IP' );
$xff = array( 'ip_method' => 'HTTP_X_FORWARDED_FOR' );

echo "-- ip_method = HTTP_CF_CONNECTING_IP (correct setting) --\n";
scenario( 'CF IPv4 peer + CF header -> real IP', array( 'REMOTE_ADDR' => '172.71.10.20', 'HTTP_CF_CONNECTING_IP' => '203.0.113.7' ), $cf, '203.0.113.7', false, false );
scenario( 'Non-CF peer + forged CF header -> REMOTE_ADDR', array( 'REMOTE_ADDR' => '198.51.100.9', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4' ), $cf, '198.51.100.9', false, false );
scenario( 'No header -> REMOTE_ADDR', array( 'REMOTE_ADDR' => '198.51.100.9' ), $cf, '198.51.100.9', false, false );
scenario( 'CF IPv6 peer + CF header (IPv4 client) -> real IP', array( 'REMOTE_ADDR' => '2a06:98c1:3120::7', 'HTTP_CF_CONNECTING_IP' => '203.0.113.7' ), $cf, '203.0.113.7', false, false );
scenario( 'CF IPv6 peer + CF header (IPv6 client) -> real IP', array( 'REMOTE_ADDR' => '2400:cb00:2049:1::a29f:1', 'HTTP_CF_CONNECTING_IP' => '2001:db8::5' ), $cf, '2001:db8::5', false, false );
scenario( 'Non-CF IPv6 peer + forged CF header -> REMOTE_ADDR', array( 'REMOTE_ADDR' => '2001:db8:ffff::1', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4' ), $cf, '2001:db8:ffff::1', false, false );
scenario( 'CF peer + garbage CF header -> REMOTE_ADDR', array( 'REMOTE_ADDR' => '172.71.10.20', 'HTTP_CF_CONNECTING_IP' => 'not-an-ip' ), $cf, '172.71.10.20', false, false );

echo "-- ip_method = REMOTE_ADDR (default) --\n";
scenario( 'CF IPv4 peer + CF header -> warn (tda.my case)', array( 'REMOTE_ADDR' => '172.71.10.20', 'HTTP_CF_CONNECTING_IP' => '203.0.113.7' ), array(), '172.71.10.20', 'HTTP_CF_CONNECTING_IP', true );
scenario( 'CF IPv6 peer + CF header -> warn', array( 'REMOTE_ADDR' => '2a06:98c1:3120::7', 'HTTP_CF_CONNECTING_IP' => '203.0.113.7' ), array(), '2a06:98c1:3120::7', 'HTTP_CF_CONNECTING_IP', true );
scenario( 'Non-CF peer + forged CF header -> no warn', array( 'REMOTE_ADDR' => '198.51.100.9', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4' ), array(), '198.51.100.9', false, false );
scenario( 'No header -> no warn', array( 'REMOTE_ADDR' => '198.51.100.9' ), array(), '198.51.100.9', false, false );
scenario( 'CF peer, no CF header -> no warn', array( 'REMOTE_ADDR' => '172.71.10.20' ), array(), '172.71.10.20', false, false );
scenario( 'CF peer + garbage CF header -> no warn', array( 'REMOTE_ADDR' => '172.71.10.20', 'HTTP_CF_CONNECTING_IP' => 'x' ), array(), '172.71.10.20', false, false );
scenario( 'Private proxy peer + XFF -> warn, suggest XFF', array( 'REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.7' ), array(), '10.0.0.5', 'HTTP_X_FORWARDED_FOR', false );
scenario( 'Private peer, no XFF -> no warn', array( 'REMOTE_ADDR' => '10.0.0.5' ), array(), '10.0.0.5', false, false );
scenario( 'Public peer + forged XFF -> no warn', array( 'REMOTE_ADDR' => '198.51.100.9', 'HTTP_X_FORWARDED_FOR' => '1.2.3.4' ), array(), '198.51.100.9', false, false );
scenario( 'Private peer + XFF of private hops only -> no warn', array( 'REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '10.0.0.9' ), array(), '10.0.0.5', false, false );
scenario( 'Private peer not in custom trusted list + XFF -> no warn', array( 'REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.7' ), array( 'trusted_proxies' => '192.168.1.1' ), '10.0.0.5', false, false );
scenario( 'No REMOTE_ADDR -> 0.0.0.0, no warn', array(), array(), '0.0.0.0', false, false );

echo "-- other methods unchanged --\n";
scenario( 'XFF method, private peer -> right-most untrusted hop', array( 'REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '1.1.1.1, 203.0.113.7, 10.0.0.9' ), $xff, '203.0.113.7', false, false );
scenario( 'XFF method, public peer + forged XFF -> REMOTE_ADDR', array( 'REMOTE_ADDR' => '198.51.100.9', 'HTTP_X_FORWARDED_FOR' => '1.2.3.4' ), $xff, '198.51.100.9', false, false );
scenario( 'CF method but site not behind CF -> no warn', array( 'REMOTE_ADDR' => '198.51.100.9' ), $cf, '198.51.100.9', false, false );

echo "-- S2: counter key (IPv6 aggregated to /64) --\n";
check( 'IPv4 key is the address', SLGUARD_IP::counter_key( '203.0.113.7' ), '203.0.113.7' );
check( 'IPv6 key is the /64', SLGUARD_IP::counter_key( '2001:db8:1:2:aaaa:bbbb:cccc:dddd' ), '2001:db8:1:2::/64' );
check( 'Two hosts in one /64 share a key', SLGUARD_IP::counter_key( '2001:db8:1:2::1' ) === SLGUARD_IP::counter_key( '2001:db8:1:2:ffff::9' ), true );
check( 'Neighbour /64 has its own key', SLGUARD_IP::counter_key( '2001:db8:1:3::1' ) === SLGUARD_IP::counter_key( '2001:db8:1:2::1' ), false );
check( 'IPv4-mapped IPv6 -> IPv4 key', SLGUARD_IP::counter_key( '::ffff:198.51.100.9' ), '198.51.100.9' );
check( 'Invalid -> empty key', SLGUARD_IP::counter_key( 'nope' ), '' );
check( 'valid_key accepts /64 key', SLGUARD_IP::valid_key( '2001:db8:1:2::/64' ), true );
check( 'valid_key rejects non-canonical /64', SLGUARD_IP::valid_key( '2001:db8:1:2::5/64' ), false );
check( '/64 key works in a blacklist', SLGUARD_IP::in_list( '2001:db8:1:2::77', '2001:db8:1:2::/64' ), true );

echo "-- F5: Cloudflare range refresh validation --\n";
check( 'Valid v4 list accepted', SLGUARD_IP::validate_cidr_list( "173.245.48.0/20\n103.21.244.0/22\n", 2, 4 ), "173.245.48.0/20\n103.21.244.0/22" );
check( 'Junk line rejects whole list', SLGUARD_IP::validate_cidr_list( "173.245.48.0/20\n<html>\n", 1, 4 ), '' );
check( 'Bare IP (no CIDR) rejected', SLGUARD_IP::validate_cidr_list( "173.245.48.1\n", 1, 4 ), '' );
check( 'Too wide range rejected', SLGUARD_IP::validate_cidr_list( "0.0.0.0/0\n", 1, 4 ), '' );
check( 'v6 in v4 list rejected', SLGUARD_IP::validate_cidr_list( "2400:cb00::/32\n", 1, 4 ), '' );
check( 'Too few ranges rejected', SLGUARD_IP::validate_cidr_list( "2400:cb00::/32\n", 3, 6 ), '' );

printf( "\n%d passed, %d failed\n", $pass, $fail );
exit( $fail ? 1 : 0 );
