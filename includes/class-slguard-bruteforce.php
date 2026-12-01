<?php
/**
 * Brute-force protection, login logging, blacklist enforcement, custom login errors.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Per IP key (IPv4 address, or IPv6 /64): fails++ (atomic) -> when fails >= max_retries:
 * lockouts++, fails = 0, locked_until = now + lockout_minutes (extended_hours once
 * lockouts >= max_lockouts). Counters reset after reset_hours without a failure.
 *
 * A successful login only forgives the failures of the current streak that were made
 * against that same account (user_fails), never failures against other usernames, so an
 * attacker cannot clear the counter by logging in to an account of their own.
 *
 * Per username (existing accounts only): user_max_fails failures from any IP within an
 * hour lock the account's password step for user_lock_minutes, except from whitelisted IPs
 * and from IPs where that user logged in successfully before (so a botnet cannot keep the
 * real owner out).
 */
class SLGUARD_BruteForce {

	/** Error codes that mean "wrong credentials" and count toward a lockout. */
	const CREDENTIAL_CODES = array( 'invalid_username', 'incorrect_password', 'invalid_email', 'slguard_invalid', 'authentication_failed', 'invalid_application_credentials', 'application_passwords_disabled_for_user' );

	/** Events that are collapsed into one row per IP and minute. */
	const NOISY = array( 'failed', 'blocked', 'captcha_fail', '2fa_fail', 'captcha_error' );

	const M_USER_LOCK = '_slguard_user_lock';
	const M_KNOWN_IPS = '_slguard_known_ips';
	const USER_WINDOW = 3600;

	/**
	 * A failure was recorded in this request.
	 *
	 * @var bool
	 */
	private static $failed_this_request = false;

	/** Register hooks. */
	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'gate' ), 99999, 3 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_failed' ), 10, 2 );
		add_action( 'wp_login', array( __CLASS__, 'on_success' ), 10, 2 );
		add_filter( 'login_errors', array( __CLASS__, 'login_errors' ), 99 );
		add_action( 'login_init', array( __CLASS__, 'blocked_screen' ), 1 );
		// REST / XML-RPC application passwords: count failures, refuse locked IPs.
		add_action( 'application_password_failed_authentication', array( __CLASS__, 'on_app_password_failed' ) );
		add_filter( 'application_password_is_api_request', array( __CLASS__, 'app_password_gate' ), 99 );
	}

	/* ---------- state ---------- */

	/**
	 * Row for a counter key.
	 *
	 * @param string $key Counter key.
	 * @return object|null
	 */
	public static function get_row( $key ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live lockout state in the plugin's own table; caching would defeat the lockout.
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE ip = %s', SLGUARD_Install::table_ips(), $key ) );
	}

	/**
	 * Seconds remaining on a lockout, 0 when not locked.
	 *
	 * @param string|null $ip IP (default current).
	 * @return int
	 */
	public static function locked_for( $ip = null ) {
		if ( ! SLGUARD_Options::get( 'bf_enabled' ) ) {
			return 0;
		}
		$ip = $ip ? $ip : SLGUARD_IP::current();
		if ( SLGUARD_IP::is_whitelisted( $ip ) ) {
			return 0;
		}
		$row = self::get_row( SLGUARD_IP::counter_key( $ip ) );
		if ( ! $row ) {
			return 0;
		}
		$left = (int) $row->locked_until - time();
		return $left > 0 ? $left : 0;
	}

	/**
	 * Attempts left for the current IP.
	 *
	 * @param string|null $ip IP.
	 * @return int
	 */
	public static function attempts_left( $ip = null ) {
		$ip  = $ip ? $ip : SLGUARD_IP::current();
		$row = self::get_row( SLGUARD_IP::counter_key( $ip ) );
		$max = max( 1, (int) SLGUARD_Options::get( 'max_retries' ) );
		return $row ? max( 0, $max - (int) $row->fails ) : $max;
	}

	/**
	 * Write a log row. Noisy events are collapsed per IP + event + minute (hits counter).
	 *
	 * @param string      $event    Event.
	 * @param string      $username Username.
	 * @param string      $detail   Detail.
	 * @param string|null $ip       IP.
	 */
	public static function log( $event, $username = '', $detail = '', $ip = null ) {
		global $wpdb;
		$ip    = $ip ? $ip : SLGUARD_IP::current();
		$event = self::cut( $event, 20 );
		$table = SLGUARD_Install::table_log();
		$now   = time();
		if ( in_array( $event, self::NOISY, true ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table, write path.
			$n = $wpdb->query( $wpdb->prepare( 'UPDATE %i SET hits = hits + 1 WHERE ip = %s AND event = %s AND created >= %d ORDER BY id DESC LIMIT 1', $table, $ip, $event, $now - MINUTE_IN_SECONDS ) );
			if ( $n ) {
				return;
			}
		}
		$url = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		if ( '' === $url && ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			$url = 'wp-cli';
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- plugin's own log table.
		$wpdb->insert(
			$table,
			array(
				'ip'       => $ip,
				'username' => self::cut( $username, 190 ),
				'event'    => $event,
				'detail'   => self::cut( $detail, 255 ),
				'url'      => self::cut( $url, 255 ),
				'hits'     => 1,
				'created'  => $now,
			),
			array( '%s', '%s', '%s', '%s', '%s', '%d', '%d' )
		);
	}

	/**
	 * Multibyte-safe truncate.
	 *
	 * @param string $s   String.
	 * @param int    $len Length.
	 * @return string
	 */
	public static function cut( $s, $len ) {
		$s = (string) $s;
		return function_exists( 'mb_substr' ) ? mb_substr( $s, 0, $len ) : substr( $s, 0, $len );
	}

	/**
	 * Resolve a typed login (username or email) to a user.
	 *
	 * @param string $login Login.
	 * @return WP_User|false
	 */
	private static function find_user( $login ) {
		$login = trim( (string) $login );
		if ( '' === $login ) {
			return false;
		}
		$user = get_user_by( 'login', $login );
		if ( ! $user && is_email( $login ) ) {
			$user = get_user_by( 'email', $login );
		}
		return $user ? $user : false;
	}

	/**
	 * Record one failed attempt for the current IP (atomic). Returns lockout seconds applied (0 if none).
	 *
	 * @param string $username   Typed username.
	 * @param string $reason     Log event.
	 * @param bool   $count_user Also count toward the per-username throttle.
	 * @return int
	 */
	public static function record_failure( $username = '', $reason = 'failed', $count_user = true ) {
		global $wpdb;
		$ip                        = SLGUARD_IP::current();
		self::$failed_this_request = true;
		self::log( $reason, $username );

		if ( SLGUARD_IP::is_whitelisted( $ip ) ) {
			return 0;
		}
		if ( $count_user ) {
			self::user_failure( $username );
		}
		if ( ! SLGUARD_Options::get( 'bf_enabled' ) ) {
			return 0;
		}

		$o     = SLGUARD_Options::all();
		$t     = SLGUARD_Install::table_ips();
		$key   = SLGUARD_IP::counter_key( $ip );
		$now   = time();
		$max   = max( 1, (int) $o['max_retries'] );
		$maxl  = max( 1, (int) $o['max_lockouts'] );
		$short = max( 1, (int) $o['lockout_minutes'] ) * MINUTE_IN_SECONDS;
		$long  = max( 1, (int) $o['extended_hours'] ) * HOUR_IN_SECONDS;
		$reset = $now - max( 1, (int) $o['reset_hours'] ) * HOUR_IN_SECONDS;
		$user  = self::cut( $username, 190 );
		if ( '' === $key ) {
			return 0;
		}

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- atomic counters in the plugin's own table; must hit the database every time.
		$wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (ip, username, user_fails, fails, lockouts, last_fail, locked_until) VALUES (%s, %s, 0, 0, 0, %d, 0)', $t, $key, $user, $now ) );
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET fails = 0, user_fails = 0, lockouts = 0 WHERE ip = %s AND last_fail < %d AND locked_until < %d', $t, $key, $reset, $now ) );
		// user_fails is assigned before username, so IF() compares against the previous username.
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET fails = fails + 1, user_fails = IF(username = %s, user_fails + 1, 1), username = %s, last_fail = %d WHERE ip = %s', $t, $user, $user, $now, $key ) );
		// Only one concurrent request can win this (fails is reset in the same statement).
		$won = $wpdb->query( $wpdb->prepare( 'UPDATE %i SET locked_until = %d + IF(lockouts + 1 >= %d, %d, %d), fails = 0, user_fails = 0, lockouts = lockouts + 1 WHERE ip = %s AND fails >= %d', $t, $now, $maxl, $long, $short, $key, $max ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( ! $won ) {
			return 0;
		}
		$row     = self::get_row( $key );
		$locks   = $row ? (int) $row->lockouts : 1;
		$applied = $row ? max( 0, (int) $row->locked_until - $now ) : $short;
		/* translators: 1: lockout number, 2: duration such as "15 mins". */
		self::log( 'lockout', $username, sprintf( __( 'Lockout #%1$d for %2$s', 'site-login-guard' ), $locks, human_time_diff( $now, $now + $applied ) ) );
		if ( $o['notify_admin'] && $locks >= max( 1, (int) $o['notify_after'] ) ) {
			self::notify_admin( $key, $username, $locks, $applied );
		}
		return $applied;
	}

	/* ---------- per-username throttle ---------- */

	/**
	 * Count a failure against an existing account.
	 *
	 * @param string $username Typed login.
	 */
	private static function user_failure( $username ) {
		if ( ! SLGUARD_Options::get( 'user_lock_enabled' ) ) {
			return;
		}
		$user = self::find_user( $username );
		if ( ! $user ) {
			return; // Unknown names: nothing to protect, nothing stored.
		}
		$now = time();
		$s   = get_user_meta( $user->ID, self::M_USER_LOCK, true );
		$s   = is_array( $s ) ? $s : array();
		if ( empty( $s['since'] ) || (int) $s['since'] < $now - self::USER_WINDOW ) {
			$s['since'] = $now;
			$s['count'] = 0;
		}
		$s['count'] = (int) $s['count'] + 1;
		if ( $s['count'] >= max( 1, (int) SLGUARD_Options::get( 'user_max_fails' ) ) ) {
			$s['until'] = $now + max( 1, (int) SLGUARD_Options::get( 'user_lock_minutes' ) ) * MINUTE_IN_SECONDS;
			$s['count'] = 0;
			$s['since'] = $now;
			/* translators: %s: duration such as "15 mins". */
			self::log( 'user_lock', $user->user_login, sprintf( __( 'Account password step locked for %s (failures from many IPs)', 'site-login-guard' ), human_time_diff( $now, (int) $s['until'] ) ) );
		}
		update_user_meta( $user->ID, self::M_USER_LOCK, $s );
	}

	/**
	 * Seconds left on a per-username lock that applies to this request (0 = none).
	 *
	 * @param string $username Typed login.
	 * @return int
	 */
	public static function user_locked_for( $username ) {
		if ( ! SLGUARD_Options::get( 'user_lock_enabled' ) || SLGUARD_IP::is_whitelisted() ) {
			return 0;
		}
		$user = self::find_user( $username );
		if ( ! $user ) {
			return 0;
		}
		$s    = get_user_meta( $user->ID, self::M_USER_LOCK, true );
		$left = is_array( $s ) && ! empty( $s['until'] ) ? (int) $s['until'] - time() : 0;
		if ( $left <= 0 ) {
			return 0;
		}
		$known = get_user_meta( $user->ID, self::M_KNOWN_IPS, true );
		$key   = SLGUARD_IP::counter_key( SLGUARD_IP::current() );
		if ( is_array( $known ) && isset( $known[ $key ] ) ) {
			return 0; // The owner's usual network is never locked out by someone else's guesses.
		}
		return $left;
	}

	/**
	 * Remember the network a user logged in from (max 10, 90 days).
	 *
	 * @param WP_User $user User.
	 */
	private static function remember_ip( WP_User $user ) {
		$key = SLGUARD_IP::counter_key( SLGUARD_IP::current() );
		if ( '' === $key ) {
			return;
		}
		$known = get_user_meta( $user->ID, self::M_KNOWN_IPS, true );
		$known = is_array( $known ) ? $known : array();
		$now   = time();
		foreach ( $known as $k => $ts ) {
			if ( (int) $ts < $now - 90 * DAY_IN_SECONDS ) {
				unset( $known[ $k ] );
			}
		}
		$known[ $key ] = $now;
		arsort( $known );
		update_user_meta( $user->ID, self::M_KNOWN_IPS, array_slice( $known, 0, 10, true ) );
	}

	/**
	 * Unlock a counter key.
	 *
	 * @param string $key Counter key.
	 * @return int|false
	 */
	public static function unlock( $key ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own lockout table.
		return $wpdb->delete( SLGUARD_Install::table_ips(), array( 'ip' => $key ), array( '%s' ) );
	}

	/**
	 * Email the admin about a lockout.
	 *
	 * @param string $ip       Counter key.
	 * @param string $username Username.
	 * @param int    $locks    Lockout count.
	 * @param int    $seconds  Duration.
	 */
	private static function notify_admin( $ip, $username, $locks, $seconds ) {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail(
			get_option( 'admin_email' ),
			/* translators: 1: site name, 2: IP address. */
			sprintf( __( '[%1$s] Login lockout: %2$s', 'site-login-guard' ), $site, $ip ),
			sprintf(
				/* translators: 1: IP address, 2: site URL, 3: duration, 4: username, 5: lockout count, 6: admin URL. */
				__( "IP %1\$s has been locked out of %2\$s for %3\$s after repeated failed logins.\nLast username tried: %4\$s\nTotal lockouts: %5\$d\n\nManage: %6\$s", 'site-login-guard' ),
				$ip,
				home_url( '/' ),
				human_time_diff( 0, $seconds ),
				$username,
				$locks,
				admin_url( 'admin.php?page=site-login-guard' )
			)
		);
	}

	/* ---------- messages ---------- */

	/**
	 * Message template (translated when it is still the default).
	 *
	 * @param string $key Option key.
	 * @return string
	 */
	public static function msg( $key ) {
		$val = (string) SLGUARD_Options::get( $key );
		switch ( $key ) {
			case 'msg_attempts_left':
				/* translators: %d: number of attempts left. */
				return SLGUARD_Options::DEFAULT_ATTEMPTS === $val ? __( '%d attempt(s) left before a temporary lockout.', 'site-login-guard' ) : $val;
			case 'msg_locked':
				/* translators: %s: time remaining, such as "15 mins". */
				return SLGUARD_Options::DEFAULT_LOCKED === $val ? __( 'Too many failed login attempts. Please try again in %s.', 'site-login-guard' ) : $val;
			case 'msg_blacklisted':
				return SLGUARD_Options::DEFAULT_BLOCKED === $val || '' === $val ? __( 'Your IP address has been blocked from logging in.', 'site-login-guard' ) : $val;
		}
		return $val;
	}

	/**
	 * Locked message (plain text, not escaped).
	 *
	 * @param int $seconds Seconds left.
	 * @return string
	 */
	public static function locked_message( $seconds ) {
		return str_replace( '%s', human_time_diff( time(), time() + $seconds ), self::msg( 'msg_locked' ) );
	}

	/* ---------- hooks ---------- */

	/**
	 * Final word on every authentication attempt (wp-login, XML-RPC, WooCommerce, etc.).
	 *
	 * @param WP_User|WP_Error|null $user     User or error.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function gate( $user, $username, $password ) {
		$ip = SLGUARD_IP::current();

		if ( SLGUARD_IP::is_blacklisted( $ip ) ) {
			return new WP_Error( 'slguard_blacklisted', esc_html( self::msg( 'msg_blacklisted' ) ) );
		}
		$left = self::locked_for( $ip );
		if ( $left ) {
			return new WP_Error( 'slguard_locked', esc_html( self::locked_message( $left ) ) );
		}
		if ( '' !== (string) $username && '' !== (string) $password ) {
			$uleft = self::user_locked_for( $username );
			if ( $uleft ) {
				// Same text as an IP lockout: no hint whether the password was right.
				return new WP_Error( 'slguard_user_locked', esc_html( self::locked_message( $uleft ) ) );
			}
		}

		if ( is_wp_error( $user ) ) {
			$cred = array_intersect( $user->get_error_codes(), array( 'invalid_username', 'incorrect_password', 'invalid_email' ) );
			if ( $cred ) {
				$msg = trim( (string) SLGUARD_Options::get( 'msg_failed' ) );
				if ( '' === $msg && SLGUARD_Options::get( 'msg_generic' ) ) {
					$msg = __( 'The username or password you entered is incorrect.', 'site-login-guard' );
				}
				if ( '' !== $msg ) {
					return new WP_Error( 'slguard_invalid', '<strong>' . esc_html__( 'Error:', 'site-login-guard' ) . '</strong> ' . esc_html( $msg ) );
				}
			}
		}
		return $user;
	}

	/**
	 * Failed login.
	 *
	 * @param string   $username Username.
	 * @param WP_Error $error    Error.
	 */
	public static function on_failed( $username, $error = null ) {
		$code = is_wp_error( $error ) ? (string) $error->get_error_code() : 'authentication_failed';
		if ( in_array( $code, array( 'slguard_blacklisted', 'slguard_locked' ), true ) ) {
			self::log( 'blocked', $username, $code );
			return;
		}
		if ( 'slguard_user_locked' === $code ) {
			// Still counts against the IP, but does not extend the account lock.
			self::record_failure( $username, 'blocked', false );
			return;
		}
		if ( 'slguard_captcha' === $code ) {
			self::log( 'captcha_fail', $username );
			return;
		}
		if ( 0 === strpos( $code, 'slguard_2fa' ) || in_array( $code, array( 'empty_username', 'empty_password' ), true ) ) {
			return; // Password was right (2FA refusal, logged elsewhere) or nothing was tried.
		}
		if ( in_array( $code, self::CREDENTIAL_CODES, true ) ) {
			self::record_failure( $username );
			return;
		}
		// Another plugin refused the login for its own reason: log it, do not count it.
		/* translators: %s: error code. */
		self::log( 'failed', $username, sprintf( __( 'Refused by another plugin: %s', 'site-login-guard' ), $code ) );
	}

	/**
	 * Successful login: forgive only this account's own failures; never the whole IP counter.
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 */
	public static function on_success( $user_login, $user = null ) {
		global $wpdb;
		$user = $user instanceof WP_User ? $user : get_user_by( 'login', $user_login );
		$key  = SLGUARD_IP::counter_key( SLGUARD_IP::current() );
		if ( $user && '' !== $key ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- atomic counter update in the plugin's own table.
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET fails = IF(fails > user_fails, fails - user_fails, 0), user_fails = 0 WHERE ip = %s AND username IN (%s, %s) AND locked_until < %d', SLGUARD_Install::table_ips(), $key, $user->user_login, $user->user_email, time() ) );
			delete_user_meta( $user->ID, self::M_USER_LOCK );
			self::remember_ip( $user );
		}
		self::log( 'success', $user_login );
	}

	/**
	 * Application password failure.
	 *
	 * @param WP_Error $error Error.
	 */
	public static function on_app_password_failed( $error ) {
		$code = is_wp_error( $error ) ? $error->get_error_code() : '';
		if ( in_array( $code, array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true ) ) {
			$user = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_user( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : '';
			self::record_failure( $user, 'failed' );
		}
	}

	/**
	 * Locked / blacklisted IPs cannot use application passwords either.
	 *
	 * @param bool $is_api Is API request.
	 * @return bool
	 */
	public static function app_password_gate( $is_api ) {
		if ( $is_api && ( SLGUARD_IP::is_blacklisted() || self::locked_for() ) ) {
			return false;
		}
		return $is_api;
	}

	/**
	 * Append attempts-left / lockout text.
	 *
	 * @param string $errors Errors HTML.
	 * @return string
	 */
	public static function login_errors( $errors ) {
		if ( ! self::$failed_this_request || ! SLGUARD_Options::get( 'bf_enabled' ) || SLGUARD_IP::is_whitelisted() ) {
			return $errors;
		}
		$left = self::locked_for();
		if ( $left ) {
			return '<strong>' . esc_html__( 'Error:', 'site-login-guard' ) . '</strong> ' . esc_html( self::locked_message( $left ) );
		}
		$tpl = trim( self::msg( 'msg_attempts_left' ) );
		if ( '' !== $tpl ) {
			$errors .= '<br>' . esc_html( str_replace( '%d', (string) self::attempts_left(), $tpl ) );
		}
		return $errors;
	}

	/** Replace wp-login.php with a block page for blacklisted / locked IPs. */
	public static function blocked_screen() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only routing on wp-login.php, no state change.
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login';
		if ( in_array( $action, array( 'logout', 'postpass', 'confirmaction', 'rp', 'resetpass' ), true ) ) {
			return;
		}
		$msg = '';
		if ( SLGUARD_IP::is_blacklisted() ) {
			$msg = self::msg( 'msg_blacklisted' );
		} else {
			$left = self::locked_for();
			if ( $left ) {
				$msg = self::locked_message( $left );
			}
		}
		if ( '' === $msg ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login form has no nonce; value is only logged.
		if ( isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'] && isset( $_POST['log'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- login form has no nonce; value is only logged.
			self::log( 'blocked', sanitize_user( wp_unslash( $_POST['log'] ) ), SLGUARD_IP::is_blacklisted() ? 'blacklisted' : 'locked' );
		}
		nocache_headers();
		wp_die(
			'<h1>' . esc_html__( 'Access blocked', 'site-login-guard' ) . '</h1><p>' . esc_html( $msg ) . '</p><p><small>' . esc_html__( 'IP:', 'site-login-guard' ) . ' ' . esc_html( SLGUARD_IP::current() ) . '</small></p>',
			esc_html__( 'Access blocked', 'site-login-guard' ),
			array( 'response' => 403 )
		);
	}
}
