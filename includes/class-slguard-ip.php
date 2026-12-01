<?php
/**
 * Client IP detection and IP list matching.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Client IP detection and IP list matching (single IP, range "a - b", CIDR; IPv4 + IPv6).
 *
 * Proxy headers are only believed when the connecting peer (REMOTE_ADDR) is a trusted proxy:
 *  - CF-Connecting-IP: peer must be in Cloudflare's published ranges (or the trusted list).
 *  - X-Forwarded-For / X-Real-IP: peer must be in the "trusted proxies" list (private/loopback
 *    networks when the list is empty). X-Forwarded-For is read right-to-left, skipping trusted
 *    hops, because left-most entries are whatever the client chose to send.
 */
class SLGUARD_IP {

	/** Supported detection methods ($_SERVER keys). Labels: method_labels(). */
	const METHODS = array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' );

	/** Fallback list, https://www.cloudflare.com/ips/ (filter `slguard_cloudflare_ranges`, optional weekly refresh). */
	const CLOUDFLARE = "173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22\n141.101.64.0/18\n108.162.192.0/18\n190.93.240.0/20\n188.114.96.0/20\n197.234.240.0/22\n198.41.128.0/17\n162.158.0.0/15\n104.16.0.0/13\n104.24.0.0/14\n172.64.0.0/13\n131.0.72.0/22\n2400:cb00::/32\n2606:4700::/32\n2803:f800::/32\n2405:b500::/32\n2405:8100::/32\n2a06:98c0::/29\n2c0f:f248::/32";

	const PRIVATE_NETS = "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n127.0.0.0/8\n100.64.0.0/10\n::1/128\nfc00::/7\nfe80::/10";

	/** Site option holding refreshed Cloudflare ranges. */
	const CF_OPTION = 'slguard_cf_ranges';

	/**
	 * Resolved client IP for this request.
	 *
	 * @var string|null
	 */
	private static $ip = null;

	/**
	 * Cached Cloudflare list.
	 *
	 * @var string|null
	 */
	private static $cf = null;

	/** Reset caches. */
	public static function flush() {
		self::$ip = null;
		self::$cf = null;
	}

	/**
	 * Translated labels for the detection methods.
	 *
	 * @return array<string,string>
	 */
	public static function method_labels() {
		return array(
			'REMOTE_ADDR'           => __( 'REMOTE_ADDR (default, safest)', 'site-login-guard' ),
			'HTTP_CF_CONNECTING_IP' => __( 'CF-Connecting-IP (site behind Cloudflare)', 'site-login-guard' ),
			'HTTP_X_FORWARDED_FOR'  => __( 'X-Forwarded-For (behind proxy / load balancer)', 'site-login-guard' ),
			'HTTP_X_REAL_IP'        => __( 'X-Real-IP (nginx reverse proxy)', 'site-login-guard' ),
		);
	}

	/**
	 * Is $method a supported detection method?
	 *
	 * @param string $method Method.
	 * @return bool
	 */
	public static function is_method( $method ) {
		return in_array( (string) $method, self::METHODS, true );
	}

	/**
	 * Cloudflare ranges: refreshed copy (when enabled and valid) or the built-in list, filtered.
	 *
	 * @return string Newline-separated CIDRs.
	 */
	public static function cloudflare_ranges() {
		if ( null !== self::$cf ) {
			return self::$cf;
		}
		$list = self::CLOUDFLARE;
		if ( function_exists( 'get_site_option' ) ) {
			$saved = get_site_option( self::CF_OPTION );
			if ( is_array( $saved ) && ! empty( $saved['ranges'] ) && is_string( $saved['ranges'] ) ) {
				$list = $saved['ranges'];
			}
		}
		if ( function_exists( 'apply_filters' ) ) {
			/**
			 * Filters the Cloudflare IP ranges trusted for CF-Connecting-IP.
			 *
			 * @param string $list Newline-separated CIDR list.
			 */
			$list = (string) apply_filters( 'slguard_cloudflare_ranges', $list );
		}
		self::$cf = $list;
		return $list;
	}

	/**
	 * Validate a downloaded CIDR list. Returns the cleaned list, or '' when anything is wrong.
	 *
	 * @param string $text     Raw body.
	 * @param int    $min      Minimum number of ranges expected.
	 * @param int    $family   4 or 6.
	 * @return string
	 */
	public static function validate_cidr_list( $text, $min, $family ) {
		$out = array();
		foreach ( preg_split( '/\R/', trim( (string) $text ) ) as $line ) {
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}
			if ( false === strpos( $line, '/' ) || ! self::parse_entry( $line ) ) {
				return '';
			}
			list( $base, $bits ) = explode( '/', $line, 2 );
			$is6                 = false !== strpos( $base, ':' );
			if ( ( 6 === $family ) !== $is6 ) {
				return '';
			}
			// Refuse absurdly wide ranges (would trust half the internet).
			if ( (int) $bits < ( $is6 ? 12 : 8 ) ) {
				return '';
			}
			$out[] = $line;
		}
		return count( $out ) >= $min ? implode( "\n", array_unique( $out ) ) : '';
	}

	/**
	 * Canonical text form (IPv6 compressed, IPv4-mapped IPv6 to IPv4). '' when invalid.
	 *
	 * @param string $ip IP.
	 * @return string
	 */
	public static function normalize( $ip ) {
		$ip = trim( (string) $ip );
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return '';
		}
		if ( 16 === strlen( $bin ) && 0 === strpos( $bin, str_repeat( "\0", 10 ) . "\xff\xff" ) ) {
			$bin = substr( $bin, 12 );
		}
		$out = inet_ntop( $bin );
		return false === $out ? '' : $out;
	}

	/**
	 * Valid IP?
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function valid( $ip ) {
		return '' !== self::normalize( $ip );
	}

	/**
	 * Key used for brute-force counting and locking: the IPv4 address, or the IPv6 /64 network
	 * ("2001:db8:1:2::/64"), because one host usually controls a whole /64.
	 *
	 * @param string $ip IP.
	 * @return string '' when invalid.
	 */
	public static function counter_key( $ip ) {
		$ip = self::normalize( $ip );
		if ( '' === $ip || false === strpos( $ip, ':' ) ) {
			return $ip;
		}
		$bin = substr( inet_pton( $ip ), 0, 8 ) . str_repeat( "\0", 8 );
		return inet_ntop( $bin ) . '/64';
	}

	/**
	 * A stored counter key (IP or IPv6 /64) is well formed?
	 *
	 * @param string $key Key.
	 * @return bool
	 */
	public static function valid_key( $key ) {
		$key = (string) $key;
		if ( '/64' === substr( $key, -3 ) ) {
			$base = substr( $key, 0, -3 );
			return false !== strpos( $base, ':' ) && self::counter_key( $base ) === $key;
		}
		return self::valid( $key );
	}

	/**
	 * Client IP for this request.
	 *
	 * @return string
	 */
	public static function current() {
		if ( null !== self::$ip ) {
			return self::$ip;
		}
		self::$ip = self::resolve( (string) SLGUARD_Options::get( 'ip_method' ) );
		return self::$ip;
	}

	/**
	 * The connecting peer (REMOTE_ADDR), normalized. '' when missing or invalid.
	 *
	 * @return string
	 */
	public static function peer() {
		return isset( $_SERVER['REMOTE_ADDR'] ) ? self::normalize( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
	}

	/**
	 * Client IP for the current request as a given detection method would see it.
	 * Same trust rules as current(); used to preview a method before it is saved.
	 *
	 * @param string $method Method.
	 * @return string
	 */
	public static function resolve( $method ) {
		$peer   = self::peer();
		$method = (string) $method;
		$ip     = $peer;

		if ( 'REMOTE_ADDR' !== $method && self::is_method( $method ) && '' !== $peer && ! empty( $_SERVER[ $method ] ) ) {
			$raw = sanitize_text_field( wp_unslash( $_SERVER[ $method ] ) );
			if ( 'HTTP_CF_CONNECTING_IP' === $method ) {
				if ( self::in_list( $peer, self::cloudflare_ranges() ) || self::is_trusted_proxy( $peer ) ) {
					$cand = self::normalize( $raw );
					$ip   = '' !== $cand ? $cand : $peer;
				}
			} elseif ( self::is_trusted_proxy( $peer ) ) {
				foreach ( array_reverse( explode( ',', $raw ) ) as $hop ) {
					$hop = self::normalize( $hop );
					if ( '' === $hop ) {
						break; // Malformed entry: stop trusting the chain.
					}
					$ip = $hop;
					if ( ! self::is_trusted_proxy( $hop ) ) {
						break; // First untrusted hop from the right is the client.
					}
				}
			}
		}
		return '' !== $ip ? $ip : '0.0.0.0';
	}

	/**
	 * Detects a site that still reads REMOTE_ADDR while every request arrives through a proxy.
	 *
	 * Returns false when the setting is fine (or the method is not REMOTE_ADDR), otherwise
	 * array( 'method' => suggested ip_method, 'peer' => REMOTE_ADDR, 'client' => IP that method gives ).
	 * Only suggests a method whose own trust rules accept this peer.
	 *
	 * @return array|false
	 */
	public static function misconfiguration() {
		if ( 'REMOTE_ADDR' !== (string) SLGUARD_Options::get( 'ip_method' ) ) {
			return false;
		}
		$peer = self::peer();
		if ( '' === $peer ) {
			return false;
		}
		if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && self::in_list( $peer, self::cloudflare_ranges() ) ) {
			$method = 'HTTP_CF_CONNECTING_IP';
		} elseif ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && self::in_list( $peer, self::PRIVATE_NETS ) && self::is_trusted_proxy( $peer ) ) {
			$method = 'HTTP_X_FORWARDED_FOR';
		} else {
			return false;
		}
		$client = self::resolve( $method );
		if ( '0.0.0.0' === $client || $client === $peer ) {
			return false; // Header empty / malformed: switching would change nothing.
		}
		if ( 'HTTP_X_FORWARDED_FOR' === $method && self::is_trusted_proxy( $client ) ) {
			return false; // Chain holds only internal hops: no visitor IP to switch to.
		}
		return array(
			'method' => $method,
			'peer'   => $peer,
			'client' => $client,
		);
	}

	/**
	 * True when the site is behind Cloudflare but ip_method is still REMOTE_ADDR.
	 *
	 * @return bool
	 */
	public static function behind_cloudflare_misconfigured() {
		$m = self::misconfiguration();
		return $m && 'HTTP_CF_CONNECTING_IP' === $m['method'];
	}

	/**
	 * Is $ip one of our trusted proxies?
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_trusted_proxy( $ip ) {
		$list = trim( (string) SLGUARD_Options::get( 'trusted_proxies' ) );
		return self::in_list( $ip, '' !== $list ? $list : self::PRIVATE_NETS );
	}

	/**
	 * Parse textarea list into valid lines; invalid lines dropped.
	 *
	 * @param string $text Text.
	 * @return string[]
	 */
	public static function parse_list( $text ) {
		$out = array();
		foreach ( preg_split( '/[\r\n]+/', (string) $text ) as $line ) {
			$line = trim( preg_replace( '/#.*$/', '', $line ) );
			if ( '' !== $line && self::parse_entry( $line ) ) {
				$out[] = $line;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Parse one entry.
	 *
	 * @param string $entry Entry.
	 * @return array|false [start_bin, end_bin]
	 */
	public static function parse_entry( $entry ) {
		$entry = trim( $entry );
		if ( false !== strpos( $entry, '/' ) ) {
			list( $base, $bits ) = array_map( 'trim', explode( '/', $entry, 2 ) );
			$base                = self::normalize( $base );
			if ( '' === $base || '' === $bits || ! ctype_digit( $bits ) ) {
				return false;
			}
			$bin  = inet_pton( $base );
			$bits = (int) $bits;
			$len  = strlen( $bin );
			if ( $bits > $len * 8 ) {
				return false;
			}
			$start = '';
			$end   = '';
			for ( $i = 0; $i < $len; $i++ ) {
				$keep   = max( 0, min( 8, $bits - $i * 8 ) );
				$mask   = $keep ? ( 0xFF << ( 8 - $keep ) ) & 0xFF : 0;
				$byte   = ord( $bin[ $i ] );
				$start .= chr( $byte & $mask );
				$end   .= chr( ( $byte & $mask ) | ( ~$mask & 0xFF ) );
			}
			return array( $start, $end );
		}
		if ( false !== strpos( $entry, ' - ' ) || ( false !== strpos( $entry, '-' ) && false === strpos( $entry, ':' ) ) ) {
			list( $a, $b ) = array_map( array( __CLASS__, 'normalize' ), explode( '-', $entry, 2 ) );
			if ( '' === $a || '' === $b ) {
				return false;
			}
			$a = inet_pton( $a );
			$b = inet_pton( $b );
			if ( strlen( $a ) !== strlen( $b ) ) {
				return false;
			}
			return strcmp( $a, $b ) <= 0 ? array( $a, $b ) : array( $b, $a );
		}
		$ip = self::normalize( $entry );
		if ( '' === $ip ) {
			return false;
		}
		$bin = inet_pton( $ip );
		return array( $bin, $bin );
	}

	/**
	 * Is $ip inside any entry of $text?
	 *
	 * @param string $ip   IP.
	 * @param string $text List.
	 * @return bool
	 */
	public static function in_list( $ip, $text ) {
		$ip = self::normalize( $ip );
		if ( '' === $ip || '' === trim( (string) $text ) ) {
			return false;
		}
		$bin = inet_pton( $ip );
		foreach ( preg_split( '/[\r\n]+/', (string) $text ) as $line ) {
			$line = trim( preg_replace( '/#.*$/', '', $line ) );
			if ( '' === $line ) {
				continue;
			}
			$range = self::parse_entry( $line );
			if ( $range && strlen( $range[0] ) === strlen( $bin )
				&& strcmp( $bin, $range[0] ) >= 0 && strcmp( $bin, $range[1] ) <= 0 ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whitelisted?
	 *
	 * @param string|null $ip IP (default current).
	 * @return bool
	 */
	public static function is_whitelisted( $ip = null ) {
		return self::in_list( $ip ? $ip : self::current(), SLGUARD_Options::get( 'whitelist' ) );
	}

	/**
	 * Blacklisted (and not whitelisted)?
	 *
	 * @param string|null $ip IP (default current).
	 * @return bool
	 */
	public static function is_blacklisted( $ip = null ) {
		$ip = $ip ? $ip : self::current();
		return ! self::is_whitelisted( $ip ) && self::in_list( $ip, SLGUARD_Options::get( 'blacklist' ) );
	}

	/**
	 * Weekly cron (opt-in): refresh Cloudflare ranges from cloudflare.com/ips-v4 and ips-v6.
	 * Nothing is stored unless both lists download and every line is a valid CIDR.
	 *
	 * @return bool
	 */
	public static function refresh_cloudflare() {
		if ( ! SLGUARD_Options::get( 'cf_refresh' ) ) {
			return false;
		}
		$parts = array();
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- plain-text IP list download (opt-in), not an asset; declared under readme "External services".
		foreach ( array( 4 => 'https://www.cloudflare.com/ips-v4', 6 => 'https://www.cloudflare.com/ips-v6' ) as $family => $url ) {
			$res = wp_remote_get( $url, array( 'timeout' => 10 ) );
			if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
				return false;
			}
			$list = self::validate_cidr_list( wp_remote_retrieve_body( $res ), 4 === $family ? 5 : 3, $family );
			if ( '' === $list ) {
				return false;
			}
			$parts[] = $list;
		}
		update_site_option(
			self::CF_OPTION,
			array(
				'ranges'  => implode( "\n", $parts ),
				'updated' => time(),
			)
		);
		self::flush();
		return true;
	}
}
