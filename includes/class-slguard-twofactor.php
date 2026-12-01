<?php
/**
 * Two-factor authentication.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Two-factor authentication: authenticator app (TOTP), email code, one-time backup codes.
 *
 * Login flow: valid password -> NO auth cookie is issued. A challenge (hashed token, own row in
 * usermeta) is created, its token goes into the httponly cookie `slguard_2fa` (`__Secure-slguard_2fa`
 * on HTTPS), and the browser is sent to wp-login.php?action=slguard_2fa. Only a correct code
 * issues wp_set_auth_cookie(). Every POST to that screen must also carry an HMAC tied to the
 * challenge.
 *
 * Safety net: logins that skip the `authenticate` filter (SSO / social / magic-link plugins that
 * call wp_set_auth_cookie() then fire `wp_login`) are caught on `wp_login`: the fresh session is
 * destroyed and the user is sent to the same code screen. Filter `slguard_2fa_required` (bool,
 * WP_User, string context) lets a site exempt a trusted integration.
 *
 * Enrollment is per user and therefore network-wide on multisite.
 */
class SLGUARD_TwoFactor {

	const COOKIE        = 'slguard_2fa';
	const ACTION        = 'slguard_2fa';
	const TOKEN_TTL     = 600;
	const MAX_ATTEMPTS  = 5;   // Wrong codes per challenge.
	const MAX_CHALLENGE = 5;   // Open challenges per user (devices/tabs).
	const USER_FAILS    = 10;  // Wrong codes per user per window before a cool-down.
	const USER_WINDOW   = 900;
	const COOLDOWN_BASE = 900; // First cool-down; doubles each time, max one day.
	const BACKUP_COUNT  = 10;
	const PENDING_TTL   = 1800;

	const M_METHOD    = '_slguard_tfa_method';
	const M_SECRET    = '_slguard_totp_secret';
	const M_LAST_STEP = '_slguard_totp_last_step';
	const M_BACKUP    = '_slguard_backup_code';  // One row per code (HMAC).
	const M_FAILS     = '_slguard_2fa_fails';
	const M_CHAL      = '_slguard_chal_';        // Prefix; one row per challenge.

	/**
	 * Profile error to report.
	 *
	 * @var string
	 */
	private static $profile_error = '';

	/**
	 * Our own login completion is running.
	 *
	 * @var bool
	 */
	private static $completing = false;

	/**
	 * Request authenticated with an application password.
	 *
	 * @var bool
	 */
	private static $app_password = false;

	/**
	 * Session token of the auth cookie set in this request.
	 *
	 * @var string
	 */
	private static $last_token = '';

	/** Register hooks. */
	public static function init() {
		// Profile UI is available even when the login step is off, so users can prepare.
		add_action( 'show_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'personal_options_update', array( __CLASS__, 'profile_save' ) );
		add_action( 'edit_user_profile_update', array( __CLASS__, 'profile_save' ) );
		add_action( 'user_profile_update_errors', array( __CLASS__, 'profile_errors' ), 10, 3 );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'profile_assets' ) );
		add_action( 'admin_notices', array( __CLASS__, 'backup_codes_notice' ) );
		add_action( 'admin_notices', array( __CLASS__, 'enroll_nag' ) );

		if ( ! SLGUARD_Options::get( 'tfa_enabled' ) ) {
			return;
		}
		add_filter( 'authenticate', array( __CLASS__, 'intercept' ), 100000, 3 );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'mark_app_password' ) );
		add_action( 'set_auth_cookie', array( __CLASS__, 'remember_token' ), 10, 6 );
		add_action( 'wp_login', array( __CLASS__, 'safety_net' ), 0, 2 );
		add_action( 'login_form_' . self::ACTION, array( __CLASS__, 'login_step' ) );
		add_filter( 'wp_login_errors', array( __CLASS__, 'expired_notice' ) );
	}

	/* =========================================================
	 * Policy
	 * ======================================================= */

	/**
	 * Methods the admin allows.
	 *
	 * @return string[]
	 */
	public static function allowed_methods() {
		$m = array_values( array_intersect( array( 'totp', 'email' ), (array) SLGUARD_Options::get( 'tfa_methods' ) ) );
		return $m ? $m : array( 'email' );
	}

	/**
	 * Translated method names.
	 *
	 * @return array<string,string>
	 */
	public static function method_names() {
		return array(
			'totp'   => __( 'Authenticator app', 'site-login-guard' ),
			'email'  => __( 'Email code', 'site-login-guard' ),
			'enroll' => __( 'Required: app set-up at next login', 'site-login-guard' ),
		);
	}

	/**
	 * Role forces 2FA?
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function is_forced( WP_User $user ) {
		$roles = (array) SLGUARD_Options::get( 'tfa_force_roles' );
		if ( array_intersect( $roles, (array) $user->roles ) ) {
			return true;
		}
		return is_multisite() && in_array( 'administrator', $roles, true ) && is_super_admin( $user->ID );
	}

	/**
	 * Effective method: 'totp' | 'email' | 'enroll' (forced, must set up an app during login) | '' (no 2FA).
	 *
	 * @param WP_User $user User.
	 * @return string
	 */
	public static function effective_method( WP_User $user ) {
		$allowed = self::allowed_methods();
		$method  = (string) get_user_meta( $user->ID, self::M_METHOD, true );
		if ( 'totp' === $method && ! get_user_meta( $user->ID, self::M_SECRET, true ) ) {
			$method = '';
		}
		if ( in_array( $method, $allowed, true ) ) {
			return $method;
		}
		if ( self::is_forced( $user ) ) {
			return in_array( 'email', $allowed, true ) ? 'email' : 'enroll';
		}
		return '';
	}

	/**
	 * Method required for this login, '' when none.
	 *
	 * @param WP_User $user    User.
	 * @param string  $context Context.
	 * @return string
	 */
	private static function required( WP_User $user, $context ) {
		$method = self::effective_method( $user );
		if ( '' === $method ) {
			return '';
		}
		/**
		 * Filters whether a login needs the second factor.
		 *
		 * @param bool    $required Required.
		 * @param WP_User $user     User.
		 * @param string  $context  'authenticate' or 'wp_login'.
		 */
		return apply_filters( 'slguard_2fa_required', true, $user, $context ) ? $method : '';
	}

	/* =========================================================
	 * Helpers
	 * ======================================================= */

	/**
	 * Keyed hash (same scheme as 1.x, so migrated backup codes keep working).
	 *
	 * @param string $value Value.
	 * @return string
	 */
	private static function h( $value ) {
		return hash_hmac( 'sha256', (string) $value, wp_salt( 'auth' ) );
	}

	/**
	 * HMAC that ties a form POST to one challenge.
	 *
	 * @param int    $user_id User.
	 * @param string $chal_id Challenge id.
	 * @return string
	 */
	private static function form_mac( $user_id, $chal_id ) {
		return hash_hmac( 'sha256', 'slguard-2fa-form|' . (int) $user_id . '|' . $chal_id, wp_salt( 'nonce' ) );
	}

	/**
	 * Code screen URL.
	 *
	 * @param array $args Query args.
	 * @return string
	 */
	public static function step_url( $args = array() ) {
		// site_url() (not wp_login_url()) so custom-login-URL plugins rewrite it to their slug.
		return add_query_arg( array_merge( array( 'action' => self::ACTION ), $args ), site_url( 'wp-login.php', 'login' ) );
	}

	/**
	 * Cookie name: __Secure- prefix on HTTPS.
	 *
	 * @return string
	 */
	private static function cookie_name() {
		return is_ssl() ? '__Secure-' . self::COOKIE : self::COOKIE;
	}

	/**
	 * Send the cookie on every relevant path.
	 *
	 * @param string $value  Value.
	 * @param int    $expire Expiry.
	 * @return bool
	 */
	private static function set_cookie( $value, $expire ) {
		if ( headers_sent() ) {
			return false;
		}
		$paths  = array_unique( array( SITECOOKIEPATH, COOKIEPATH, '/' ) );
		$secure = is_ssl() || 'https' === wp_parse_url( site_url(), PHP_URL_SCHEME );
		foreach ( $paths as $path ) {
			setcookie(
				self::cookie_name(),
				$value,
				array(
					'expires'  => $expire,
					'path'     => $path ? $path : '/',
					'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
					'secure'   => is_ssl() ? true : $secure,
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
		return true;
	}

	/** Expire the cookie. */
	private static function clear_cookie() {
		self::set_cookie( '', time() - YEAR_IN_SECONDS );
	}

	/**
	 * Drop the user meta cache.
	 *
	 * @param int $user_id User.
	 */
	private static function flush_meta_cache( $user_id ) {
		wp_cache_delete( $user_id, 'user_meta' );
	}

	/**
	 * Notify the account owner about a 2FA change (S6).
	 *
	 * @param WP_User $user  User.
	 * @param string  $event enabled|disabled|changed|reset|backup_used|enrolled.
	 */
	public static function notify_user( WP_User $user, $event ) {
		if ( ! SLGUARD_Options::get( 'tfa_notify' ) || ! is_email( $user->user_email ) ) {
			return;
		}
		$texts = array(
			'enabled'     => __( 'Two-factor authentication was turned on for your account.', 'site-login-guard' ),
			'disabled'    => __( 'Two-factor authentication was turned off for your account.', 'site-login-guard' ),
			'changed'     => __( 'The two-factor settings of your account were changed (method, authenticator app or backup codes).', 'site-login-guard' ),
			'reset'       => __( 'An administrator reset the two-factor authentication of your account. Your authenticator app and backup codes no longer work.', 'site-login-guard' ),
			'backup_used' => __( 'A backup code was used to log in to your account.', 'site-login-guard' ),
			'enrolled'    => __( 'A new authenticator app was set up for your account during login.', 'site-login-guard' ),
		);
		if ( ! isset( $texts[ $event ] ) ) {
			return;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail(
			$user->user_email,
			/* translators: %s: site name. */
			sprintf( __( '[%s] Security notice: two-factor authentication', 'site-login-guard' ), $site ),
			sprintf(
				/* translators: 1: display name, 2: what happened, 3: site URL, 4: date and time, 5: IP address. */
				__( "Hi %1\$s,\n\n%2\$s\n\nSite: %3\$s\nTime: %4\$s\nIP address: %5\$s\n\nIf this was not you, change your password now and contact the site administrator.", 'site-login-guard' ),
				$user->display_name,
				$texts[ $event ],
				home_url( '/' ),
				wp_date( 'Y-m-d H:i T' ),
				SLGUARD_IP::current()
			)
		);
	}

	/* =========================================================
	 * Challenges (one usermeta row each, atomic claim by DELETE)
	 * ======================================================= */

	/**
	 * Challenge rows.
	 *
	 * @param int $user_id User.
	 * @return array
	 */
	private static function challenge_rows( $user_id ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prefix search over usermeta; must be uncached for the atomic claim.
		return $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, meta_key, meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key LIKE %s ORDER BY umeta_id ASC", $user_id, $wpdb->esc_like( self::M_CHAL ) . '%' ) );
	}

	/**
	 * Open a challenge and set the cookie.
	 *
	 * @param WP_User $user    User.
	 * @param string  $method  Method.
	 * @param string  $context Context.
	 * @return array [token, mail_ok]
	 */
	private static function create_challenge( WP_User $user, $method, $context ) {
		global $wpdb;
		// Drop expired challenges; cap open ones (oldest first).
		$rows = self::challenge_rows( $user->ID );
		$open = array();
		foreach ( $rows as $r ) {
			$d = maybe_unserialize( $r->meta_value );
			if ( ! is_array( $d ) || (int) ( $d['expires'] ?? 0 ) < time() ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- delete by umeta_id; meta API cannot.
				$wpdb->delete( $wpdb->usermeta, array( 'umeta_id' => (int) $r->umeta_id ), array( '%d' ) );
			} else {
				$open[] = (int) $r->umeta_id;
			}
		}
		while ( count( $open ) >= self::MAX_CHALLENGE ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- delete by umeta_id; meta API cannot.
			$wpdb->delete( $wpdb->usermeta, array( 'umeta_id' => array_shift( $open ) ), array( '%d' ) );
		}
		self::flush_meta_cache( $user->ID );

		// phpcs:disable WordPress.Security.NonceVerification -- reading the login request that just passed the password check.
		$redirect = '';
		foreach ( array( 'redirect_to', 'redirect' ) as $k ) {
			if ( ! empty( $_REQUEST[ $k ] ) && is_string( $_REQUEST[ $k ] ) ) {
				$redirect = sanitize_url( wp_unslash( $_REQUEST[ $k ] ) );
				break;
			}
		}
		if ( '' === $redirect && ( 'wp_login' === $context || ! isset( $GLOBALS['pagenow'] ) || 'wp-login.php' !== $GLOBALS['pagenow'] ) ) {
			// Front-end forms (WooCommerce My Account, checkout, SSO callbacks): return to that page.
			$redirect = (string) wp_validate_redirect( (string) wp_get_raw_referer(), '' );
			if ( '' === $redirect && isset( $_POST['woocommerce-login-nonce'] ) && function_exists( 'wc_get_page_permalink' ) ) {
				$redirect = (string) wc_get_page_permalink( 'myaccount' );
			}
		}
		$remember = ! empty( $_POST['rememberme'] );
		$interim  = isset( $_REQUEST['interim-login'] );
		// phpcs:enable WordPress.Security.NonceVerification

		$token = wp_generate_password( 40, false, false );
		$hash  = self::h( $token );
		$data  = array(
			'hash'     => $hash,
			'expires'  => time() + self::TOKEN_TTL,
			'attempts' => 0,
			'remember' => $remember,
			'redirect' => esc_url_raw( $redirect ),
			'interim'  => $interim,
			'blog'     => get_current_blog_id(),
			'email'    => '',
			'sent'     => 0,
			'ip'       => SLGUARD_IP::current(),
			// Forced enrolment: the new secret only lives as long as this challenge.
			'pending'  => 'enroll' === $method ? SLGUARD_TOTP::generate_secret() : '',
		);
		add_user_meta( $user->ID, self::M_CHAL . substr( $hash, 0, 24 ), $data, true );
		self::set_cookie( $user->ID . '|' . $token, time() + self::TOKEN_TTL );

		$mail_ok = true;
		if ( 'email' === $method ) {
			$mail_ok = self::send_email_code( $user, substr( $hash, 0, 24 ) );
		}
		return array( $token, $mail_ok );
	}

	/**
	 * Challenge for the cookie in this request.
	 *
	 * @return array|false [user, meta_key, data]
	 */
	private static function current_challenge() {
		$raw = '';
		foreach ( array_unique( array( self::cookie_name(), self::COOKIE ) ) as $name ) {
			if ( ! empty( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ) {
				$raw = sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) );
				break;
			}
		}
		$parts = explode( '|', $raw, 2 );
		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[0] ) ) {
			return false;
		}
		$user = get_user_by( 'id', (int) $parts[0] );
		if ( ! $user ) {
			return false;
		}
		$hash = self::h( $parts[1] );
		$key  = self::M_CHAL . substr( $hash, 0, 24 );
		self::flush_meta_cache( $user->ID );
		$data = get_user_meta( $user->ID, $key, true );
		if ( ! is_array( $data ) || empty( $data['hash'] ) || ! hash_equals( $data['hash'], $hash )
			|| (int) $data['expires'] < time() || (int) $data['attempts'] >= self::MAX_ATTEMPTS
			|| (int) ( $data['blog'] ?? 0 ) !== get_current_blog_id() ) {
			return false;
		}
		return array( $user, $key, $data );
	}

	/**
	 * Atomically consume a challenge; only one request can ever get true.
	 *
	 * @param int    $user_id User.
	 * @param string $key     Meta key.
	 * @return bool
	 */
	private static function claim( $user_id, $key ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- atomic claim: the affected-row count decides the winner.
		$n = $wpdb->delete( $wpdb->usermeta, array( 'user_id' => $user_id, 'meta_key' => $key ), array( '%d', '%s' ) );
		self::flush_meta_cache( $user_id );
		return 1 === (int) $n;
	}

	/**
	 * Email a fresh code for a challenge.
	 *
	 * @param WP_User $user    User.
	 * @param string  $chal_id Challenge id.
	 * @return bool
	 */
	private static function send_email_code( WP_User $user, $chal_id ) {
		$key  = self::M_CHAL . $chal_id;
		$data = get_user_meta( $user->ID, $key, true );
		if ( ! is_array( $data ) ) {
			return false;
		}
		$code          = (string) random_int( 100000, 999999 );
		$data['email'] = self::h( $code );
		$data['sent']  = time();
		update_user_meta( $user->ID, $key, $data );

		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$ok   = wp_mail(
			$user->user_email,
			/* translators: 1: site name, 2: login code. */
			sprintf( __( '[%1$s] Your login code: %2$s', 'site-login-guard' ), $site, $code ),
			sprintf(
				/* translators: 1: display name, 2: site URL, 3: login code, 4: IP address. */
				__( "Hi %1\$s,\n\nYour login verification code for %2\$s is:\n\n%3\$s\n\nThe code expires in 10 minutes. Request IP: %4\$s\nIf this was not you, change your password now.", 'site-login-guard' ),
				$user->display_name,
				home_url( '/' ),
				$code,
				SLGUARD_IP::current()
			)
		);
		if ( ! $ok ) {
			$data['email'] = '';
			update_user_meta( $user->ID, $key, $data );
			SLGUARD_BruteForce::log( 'email_fail', $user->user_login, __( 'wp_mail() failed for the 2FA code', 'site-login-guard' ) );
		}
		return (bool) $ok;
	}

	/* =========================================================
	 * Step 1: password accepted -> divert to the code screen
	 * ======================================================= */

	/** Application password used in this request. */
	public static function mark_app_password() {
		self::$app_password = true;
	}

	/**
	 * Remember the session token of a cookie set in this request.
	 *
	 * @param string $cookie     Cookie.
	 * @param int    $expire     Expire.
	 * @param int    $expiration Expiration.
	 * @param int    $user_id    User.
	 * @param string $scheme     Scheme.
	 * @param string $token      Session token.
	 */
	public static function remember_token( $cookie, $expire, $expiration, $user_id, $scheme = '', $token = '' ) {
		self::$last_token = (string) $token;
	}

	/**
	 * Divert a correct password to the code screen.
	 *
	 * @param WP_User|WP_Error|null $user     User.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function intercept( $user, $username, $password ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}
		// Application passwords are app-specific secrets made for non-interactive clients.
		if ( self::$app_password ) {
			return $user;
		}
		$method = self::required( $user, 'authenticate' );
		if ( '' === $method ) {
			return $user;
		}

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			if ( SLGUARD_Options::get( 'tfa_xmlrpc_block' ) ) {
				SLGUARD_BruteForce::log( 'blocked', $user->user_login, __( 'XML-RPC password login refused (2FA user)', 'site-login-guard' ) );
				return new WP_Error( 'slguard_2fa_xmlrpc', __( 'Two-factor authentication is enabled for this account; XML-RPC password login is disabled. Use an application password.', 'site-login-guard' ) );
			}
			return $user;
		}

		$is_post = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
		$is_rest = defined( 'REST_REQUEST' ) && REST_REQUEST;

		if ( $is_post && ! $is_rest && ! wp_doing_ajax() && ! headers_sent() ) {
			self::create_challenge( $user, $method, 'authenticate' );
			nocache_headers();
			wp_safe_redirect( self::step_url() );
			exit;
		}

		// AJAX / REST / programmatic callers cannot render a second step: never let them in, but
		// still open a challenge so the user can finish via the link.
		if ( $is_post && ! headers_sent() ) {
			self::create_challenge( $user, $method, 'authenticate' );
		}
		SLGUARD_BruteForce::log( 'challenge', $user->user_login, __( 'Non-interactive login asked for 2FA', 'site-login-guard' ) );
		return new WP_Error(
			'slguard_2fa_required',
			sprintf(
				/* translators: %s: URL of the verification code screen. */
				__( 'This account uses two-factor authentication. <a href="%s">Continue to enter your verification code</a>.', 'site-login-guard' ),
				esc_url( self::step_url() )
			)
		);
	}

	/**
	 * Logins that bypassed `authenticate` (SSO, social, magic links): kill the new session and
	 * require the code. Our own completion sets $completing.
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 */
	public static function safety_net( $user_login, $user = null ) {
		if ( self::$completing || ! ( $user instanceof WP_User ) ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only detects the User Switching plugin's own (nonce-checked) actions.
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		if ( in_array( $action, array( 'switch_to_user', 'switch_to_olduser', 'switch_off' ), true ) ) {
			return; // User Switching plugin: an admin acting, not a login.
		}
		$method = self::required( $user, 'wp_login' );
		if ( '' === $method ) {
			return;
		}

		if ( '' !== self::$last_token && class_exists( 'WP_Session_Tokens' ) ) {
			WP_Session_Tokens::get_instance( $user->ID )->destroy( self::$last_token );
		}
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );
		SLGUARD_BruteForce::log( 'challenge', $user->user_login, __( 'Login without password step: 2FA required', 'site-login-guard' ) );

		self::create_challenge( $user, $method, 'wp_login' );
		$url = self::step_url();
		if ( wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			wp_send_json_error(
				array(
					'message'  => __( 'Two-factor verification required.', 'site-login-guard' ),
					'redirect' => $url,
				),
				401
			);
		}
		if ( ! headers_sent() ) {
			nocache_headers();
			wp_safe_redirect( $url );
			exit;
		}
		wp_die( sprintf( '<a href="%s">%s</a>', esc_url( $url ), esc_html__( 'Continue to two-factor verification', 'site-login-guard' ) ), '', array( 'response' => 401 ) );
	}

	/**
	 * Explain why the user is back at the login form.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function expired_notice( $errors ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag.
		if ( isset( $_GET['slguard2fa'] ) && is_wp_error( $errors ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag.
			$why = sanitize_key( wp_unslash( $_GET['slguard2fa'] ) );
			$msg = 'cooldown' === $why
				? __( 'Too many wrong verification codes for this account. Please wait a while and log in again.', 'site-login-guard' )
				: __( 'Your verification session expired or had too many wrong codes. Please log in again.', 'site-login-guard' );
			$errors->add( 'slguard_2fa_expired', $msg );
		}
		return $errors;
	}

	/* =========================================================
	 * Step 2: wp-login.php?action=slguard_2fa
	 * ======================================================= */

	/**
	 * User is in an (escalating) cool-down.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function user_cooling_down( WP_User $user ) {
		$f = get_user_meta( $user->ID, self::M_FAILS, true );
		return is_array( $f ) && (int) ( $f['until'] ?? 0 ) > time();
	}

	/**
	 * Count a wrong code. Every USER_FAILS wrong codes in USER_WINDOW start a cool-down that
	 * doubles each time (15 min, 30 min, 1 h ... max 24 h); the level resets after a day
	 * without failures or on a successful login.
	 *
	 * @param WP_User $user User.
	 */
	private static function user_fail( WP_User $user ) {
		$now = time();
		$f   = get_user_meta( $user->ID, self::M_FAILS, true );
		$f   = is_array( $f ) ? $f : array();
		$f   = array_merge(
			array(
				'count' => 0,
				'since' => $now,
				'level' => 0,
				'until' => 0,
				'last'  => 0,
			),
			$f
		);
		if ( (int) $f['last'] < $now - DAY_IN_SECONDS ) {
			$f['level'] = 0;
		}
		if ( (int) $f['since'] <= $now - self::USER_WINDOW ) {
			$f['count'] = 0;
			$f['since'] = $now;
		}
		$f['count'] = (int) $f['count'] + 1;
		$f['last']  = $now;
		if ( $f['count'] >= self::USER_FAILS ) {
			$f['until'] = $now + (int) min( DAY_IN_SECONDS, self::COOLDOWN_BASE * pow( 2, (int) $f['level'] ) );
			$f['level'] = (int) $f['level'] + 1;
			$f['count'] = 0;
			$f['since'] = $now;
		}
		update_user_meta( $user->ID, self::M_FAILS, $f );
	}

	/**
	 * Back to the login form with a reason.
	 *
	 * @param string $why Reason.
	 */
	private static function bail( $why = 'expired' ) {
		self::clear_cookie();
		nocache_headers();
		wp_safe_redirect( add_query_arg( 'slguard2fa', $why, site_url( 'wp-login.php', 'login' ) ) );
		exit;
	}

	/** The code screen. */
	public static function login_step() {
		nocache_headers();
		$c = self::current_challenge();
		if ( ! $c ) {
			self::bail();
		}
		list( $user, $key, $data ) = $c;
		if ( self::user_cooling_down( $user ) ) {
			self::claim( $user->ID, $key );
			self::bail( 'cooldown' );
		}

		$method = self::effective_method( $user );
		if ( '' === $method ) {
			$method = 'email'; // Policy changed mid-login; still demand a factor.
		}
		$valid = array( $method );
		if ( 'enroll' !== $method && in_array( 'email', self::allowed_methods(), true ) ) {
			$valid[] = 'email';
		}
		if ( self::backup_count( $user ) ) {
			$valid[] = 'backup';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- choice of input method only; POSTs are checked against the challenge HMAC below.
		$use = isset( $_REQUEST['slguard_use'] ) ? sanitize_key( wp_unslash( $_REQUEST['slguard_use'] ) ) : $method;
		if ( ! in_array( $use, $valid, true ) ) {
			$use = $method;
		}
		$chal_id = substr( $key, strlen( self::M_CHAL ) );
		if ( 'enroll' === $use && empty( $data['pending'] ) ) {
			$data['pending'] = SLGUARD_TOTP::generate_secret();
			update_user_meta( $user->ID, $key, $data );
		}

		$error       = '';
		$field_error = '';
		$notice      = '';
		$is_post     = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- this IS the CSRF check: HMAC bound to the challenge.
		$mac    = isset( $_POST['slguard_mac'] ) ? sanitize_text_field( wp_unslash( $_POST['slguard_mac'] ) ) : '';
		$mac_ok = '' !== $mac && hash_equals( self::form_mac( $user->ID, $chal_id ), $mac );

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- POSTs are only acted on when $mac_ok (HMAC bound to this challenge).
		if ( $is_post && ! $mac_ok ) {
			$error = __( 'The form expired. Please try again.', 'site-login-guard' );
		} elseif ( 'email' === $use && empty( $data['sent'] ) && ! $is_post ) {
			// Switched to email from another method: send the first code now.
			if ( self::send_email_code( $user, $chal_id ) ) {
				$notice = __( 'A code has been sent to your email address.', 'site-login-guard' );
			} else {
				$error = __( 'We could not send the email. Use another method or contact the site administrator.', 'site-login-guard' );
			}
		} elseif ( $is_post && isset( $_POST['slguard_send_email'] ) ) {
			$use = 'email';
			if ( time() - (int) $data['sent'] < 60 ) {
				$error = __( 'Please wait a minute before requesting another code.', 'site-login-guard' );
			} elseif ( self::send_email_code( $user, $chal_id ) ) {
				$notice = __( 'A new code has been sent to your email address.', 'site-login-guard' );
			} else {
				$error = __( 'We could not send the email. Use another method or contact the site administrator.', 'site-login-guard' );
			}
		} elseif ( $is_post && isset( $_POST['slguard_code'] ) && is_string( $_POST['slguard_code'] ) ) {
			$code = sanitize_text_field( wp_unslash( $_POST['slguard_code'] ) );
			if ( self::check_code( $user, $use, $code, $data ) && self::claim( $user->ID, $key ) ) {
				self::complete_login( $user, $data );
			}
			$data['attempts'] = (int) $data['attempts'] + 1;
			if ( get_user_meta( $user->ID, $key, true ) ) {
				update_user_meta( $user->ID, $key, $data );
			}
			self::user_fail( $user );
			SLGUARD_BruteForce::record_failure( $user->user_login, '2fa_fail' );
			if ( $data['attempts'] >= self::MAX_ATTEMPTS || SLGUARD_BruteForce::locked_for() ) {
				self::claim( $user->ID, $key );
				self::bail();
			}
			if ( self::user_cooling_down( $user ) ) {
				self::claim( $user->ID, $key );
				self::bail( 'cooldown' );
			}
			$field_error = __( 'Invalid or expired code. Please try again.', 'site-login-guard' );
		} elseif ( 'email' === $use && ! empty( $data['sent'] ) && empty( $data['email'] ) ) {
			$error = __( 'We could not send the email. Use another method or contact the site administrator.', 'site-login-guard' );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		self::render_step( $user, $method, $use, $error, $field_error, $notice, $data, $chal_id );
		exit;
	}

	/**
	 * Move the TOTP replay guard forward to $step; only one request can win.
	 *
	 * @param int $user_id User.
	 * @param int $step    Step.
	 * @return bool
	 */
	private static function consume_step( $user_id, $step ) {
		global $wpdb;
		if ( '' === get_user_meta( $user_id, self::M_LAST_STEP, true ) ) {
			add_user_meta( $user_id, self::M_LAST_STEP, '0', true );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- atomic compare-and-set replay guard.
		$n = $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->usermeta} SET meta_value = %s WHERE user_id = %d AND meta_key = %s AND CAST(meta_value AS UNSIGNED) < %d", (string) $step, $user_id, self::M_LAST_STEP, $step ) );
		self::flush_meta_cache( $user_id );
		return 1 === (int) $n;
	}

	/**
	 * Check a code.
	 *
	 * @param WP_User $user User.
	 * @param string  $use  Method in use.
	 * @param string  $code Code.
	 * @param array   $data Challenge.
	 * @return bool
	 */
	private static function check_code( WP_User $user, $use, $code, array $data ) {
		global $wpdb;
		$code = trim( (string) $code );

		if ( 'enroll' === $use ) {
			$secret = (string) ( $data['pending'] ?? '' );
			$step   = SLGUARD_TOTP::verify( $secret, $code, 0 );
			if ( false === $step ) {
				return false;
			}
			update_user_meta( $user->ID, self::M_SECRET, $secret );
			update_user_meta( $user->ID, self::M_LAST_STEP, (string) $step );
			update_user_meta( $user->ID, self::M_METHOD, 'totp' );
			if ( ! self::backup_count( $user ) ) {
				self::generate_backup_codes( $user->ID );
			}
			SLGUARD_BruteForce::log( '2fa_enrolled', $user->user_login, __( 'Authenticator app set up during login', 'site-login-guard' ) );
			self::notify_user( $user, 'enrolled' );
			return true;
		}

		if ( 'totp' === $use ) {
			$secret = (string) get_user_meta( $user->ID, self::M_SECRET, true );
			$step   = SLGUARD_TOTP::verify( $secret, $code, (int) get_user_meta( $user->ID, self::M_LAST_STEP, true ) );
			return false !== $step && self::consume_step( $user->ID, $step );
		}

		if ( 'email' === $use ) {
			$code = preg_replace( '/\D/', '', $code );
			return ! empty( $data['email'] ) && (int) $data['sent'] >= time() - self::TOKEN_TTL && hash_equals( (string) $data['email'], self::h( $code ) );
		}

		if ( 'backup' === $use ) {
			$code = strtolower( preg_replace( '/[^A-Za-z0-9]/', '', $code ) );
			if ( '' === $code ) {
				return false;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- atomic single-use consume.
			$n = $wpdb->delete( $wpdb->usermeta, array( 'user_id' => $user->ID, 'meta_key' => self::M_BACKUP, 'meta_value' => self::h( $code ) ), array( '%d', '%s', '%s' ) );
			self::flush_meta_cache( $user->ID );
			if ( $n ) {
				/* translators: %d: number of backup codes left. */
				SLGUARD_BruteForce::log( 'backup_code', $user->user_login, sprintf( __( '%d backup code(s) left', 'site-login-guard' ), self::backup_count( $user ) ) );
				self::notify_user( $user, 'backup_used' );
				return true;
			}
		}
		return false;
	}

	/**
	 * Issue the auth cookie and redirect.
	 *
	 * @param WP_User $user User.
	 * @param array   $data Challenge.
	 */
	private static function complete_login( WP_User $user, array $data ) {
		self::clear_cookie();
		delete_user_meta( $user->ID, self::M_FAILS );
		self::$completing = true;
		wp_set_auth_cookie( $user->ID, ! empty( $data['remember'] ) );
		wp_set_current_user( $user->ID );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, fired after our second factor.

		if ( ! empty( $data['interim'] ) && function_exists( 'login_header' ) ) {
			$GLOBALS['interim_login'] = 'success'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- core interim-login flag.
			login_header( '', '<p class="message">' . esc_html__( 'You have logged in successfully.', 'site-login-guard' ) . '</p>' );
			echo '</div>';
			do_action( 'login_footer' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
			echo '</body></html>';
			exit;
		}

		$requested = ! empty( $data['redirect'] ) ? $data['redirect'] : admin_url();
		$redirect  = apply_filters( 'login_redirect', $requested, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
		if ( empty( $redirect ) || 'wp-admin/' === $redirect || admin_url() === $redirect ) {
			if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
				$redirect = user_admin_url();
			} elseif ( is_multisite() && ! $user->has_cap( 'read' ) ) {
				$redirect = get_dashboard_url( $user->ID );
			} elseif ( ! $user->has_cap( 'edit_posts' ) ) {
				$redirect = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
			}
		}
		wp_safe_redirect( $redirect ? $redirect : admin_url() );
		exit;
	}

	/**
	 * Render the code screen.
	 *
	 * @param WP_User $user        User.
	 * @param string  $method      Effective method.
	 * @param string  $use         Method in use.
	 * @param string  $error       Top error.
	 * @param string  $field_error Error tied to the code field.
	 * @param string  $notice      Notice.
	 * @param array   $data        Challenge.
	 * @param string  $chal_id     Challenge id.
	 */
	private static function render_step( WP_User $user, $method, $use, $error, $field_error, $notice, array $data, $chal_id ) {
		$errors = new WP_Error();
		if ( $error ) {
			$errors->add( 'slguard_2fa', $error );
		}
		if ( $notice ) {
			$errors->add( 'slguard_2fa_notice', $notice, 'message' );
		}
		wp_enqueue_style( 'slguard-login', SLGUARD_URL . 'assets/css/slguard-login.css', array( 'login' ), SLGUARD_VERSION );
		if ( 'enroll' === $use ) {
			wp_enqueue_script( 'slguard-qrcode', SLGUARD_URL . 'assets/js/qrcode.js', array(), SLGUARD_VERSION, true );
			wp_enqueue_script( 'slguard-qr', SLGUARD_URL . 'assets/js/slguard-qr.js', array( 'slguard-qrcode' ), SLGUARD_VERSION, true );
		}
		login_header( __( 'Two-factor authentication', 'site-login-guard' ), '', $errors );

		$labels = array(
			'totp'   => __( 'Enter the 6-digit code from your authenticator app.', 'site-login-guard' ),
			/* translators: %s: masked email address. */
			'email'  => sprintf( __( 'Enter the 6-digit code we emailed to %s.', 'site-login-guard' ), self::mask_email( $user->user_email ) ),
			'backup' => __( 'Enter one of your backup codes. Each code works once.', 'site-login-guard' ),
			'enroll' => __( 'Your account requires two-factor authentication. Scan this QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy…), then enter the 6-digit code it shows.', 'site-login-guard' ),
		);
		$args   = array( 'slguard_use' => $use );
		if ( ! empty( $data['interim'] ) ) {
			$args['interim-login'] = 1;
		}
		$action    = self::step_url( $args );
		$mac       = self::form_mac( $user->ID, $chal_id );
		$described = 'slguard-2fa-help' . ( $field_error ? ' slguard-2fa-error' : '' );
		?>
		<form name="slguard_2fa" id="loginform" action="<?php echo esc_url( $action ); ?>" method="post">
			<input type="hidden" name="slguard_mac" value="<?php echo esc_attr( $mac ); ?>" />
			<p class="message slguard-2fa-help" id="slguard-2fa-help"><?php echo esc_html( $labels[ $use ] ); ?></p>
			<?php
			if ( 'enroll' === $use ) :
				$pending = (string) $data['pending'];
				$uri     = SLGUARD_TOTP::uri( $pending, $user->user_login, wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );
				?>
				<div id="slguard-qr" class="slguard-qr" role="img" aria-label="<?php esc_attr_e( 'QR code for setting up your authenticator app. If you cannot scan it, type the manual key shown below.', 'site-login-guard' ); ?>" data-uri="<?php echo esc_attr( $uri ); ?>" data-size="4"></div>
				<p class="slguard-manual-key"><?php esc_html_e( 'Manual key:', 'site-login-guard' ); ?> <code><?php echo esc_html( trim( chunk_split( $pending, 4, ' ' ) ) ); ?></code></p>
			<?php endif; ?>
			<p>
				<?php if ( 'backup' === $use ) : ?>
					<label for="slguard_code"><?php esc_html_e( 'Backup code', 'site-login-guard' ); ?></label>
					<input type="text" name="slguard_code" id="slguard_code" class="input" value="" size="20" inputmode="text" maxlength="11" pattern="[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}" autocapitalize="none" spellcheck="false" autocorrect="off" enterkeyhint="done" aria-describedby="<?php echo esc_attr( $described ); ?>"<?php echo $field_error ? ' aria-invalid="true"' : ''; ?> autofocus required />
				<?php else : ?>
					<label for="slguard_code"><?php esc_html_e( 'Verification code', 'site-login-guard' ); ?></label>
					<input type="text" name="slguard_code" id="slguard_code" class="input" value="" size="20" autocomplete="one-time-code" inputmode="numeric" pattern="\d{6}" maxlength="6" autocapitalize="none" spellcheck="false" autocorrect="off" enterkeyhint="done" aria-describedby="<?php echo esc_attr( $described ); ?>"<?php echo $field_error ? ' aria-invalid="true"' : ''; ?> autofocus required />
				<?php endif; ?>
				<?php if ( $field_error ) : ?>
					<span id="slguard-2fa-error" class="slguard-field-error" role="alert"><?php echo esc_html( $field_error ); ?></span>
				<?php endif; ?>
			</p>
			<p class="submit">
				<input type="submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify', 'site-login-guard' ); ?>" />
			</p>
		</form>
		<?php if ( 'email' === $use ) : ?>
			<form method="post" action="<?php echo esc_url( $action ); ?>" class="slguard-resend">
				<input type="hidden" name="slguard_mac" value="<?php echo esc_attr( $mac ); ?>" />
				<button type="submit" name="slguard_send_email" value="1" class="button-link"><?php esc_html_e( 'Resend code', 'site-login-guard' ); ?></button>
			</form>
		<?php endif; ?>
		<p id="nav" class="slguard-nav">
			<?php if ( in_array( $method, array( 'totp', 'enroll' ), true ) && $method !== $use ) : ?>
				<a href="<?php echo esc_url( self::step_url( array_merge( $args, array( 'slguard_use' => $method ) ) ) ); ?>"><?php echo esc_html( 'enroll' === $method ? __( 'Set up authenticator app', 'site-login-guard' ) : __( 'Use authenticator app', 'site-login-guard' ) ); ?></a><br>
			<?php endif; ?>
			<?php if ( 'email' !== $use && 'enroll' !== $method && in_array( 'email', self::allowed_methods(), true ) ) : ?>
				<a href="<?php echo esc_url( self::step_url( array_merge( $args, array( 'slguard_use' => 'email' ) ) ) ); ?>"><?php esc_html_e( 'Email me a code instead', 'site-login-guard' ); ?></a><br>
			<?php endif; ?>
			<?php if ( 'backup' !== $use && self::backup_count( $user ) ) : ?>
				<a href="<?php echo esc_url( self::step_url( array_merge( $args, array( 'slguard_use' => 'backup' ) ) ) ); ?>"><?php esc_html_e( 'Use a backup code', 'site-login-guard' ); ?></a><br>
			<?php endif; ?>
			<a href="<?php echo esc_url( site_url( 'wp-login.php', 'login' ) ); ?>"><?php esc_html_e( '&larr; Back to login', 'site-login-guard' ); ?></a>
		</p>
		<?php
		login_footer( 'slguard_code' );
	}

	/**
	 * Mask an email address.
	 *
	 * @param string $email Email.
	 * @return string
	 */
	private static function mask_email( $email ) {
		list( $local, $domain ) = array_pad( explode( '@', (string) $email, 2 ), 2, '' );
		return substr( $local, 0, 2 ) . str_repeat( '*', max( 1, strlen( $local ) - 2 ) ) . '@' . $domain;
	}

	/**
	 * Backup codes left.
	 *
	 * @param WP_User $user User.
	 * @return int
	 */
	public static function backup_count( WP_User $user ) {
		return count( (array) get_user_meta( $user->ID, self::M_BACKUP, false ) );
	}

	/**
	 * New backup codes (plain codes are shown once).
	 *
	 * @param int $user_id User.
	 * @return string[]
	 */
	public static function generate_backup_codes( $user_id ) {
		delete_user_meta( $user_id, self::M_BACKUP );
		$plain = array();
		for ( $i = 0; $i < self::BACKUP_COUNT; $i++ ) {
			$c       = strtolower( wp_generate_password( 10, false, false ) );
			$plain[] = substr( $c, 0, 5 ) . '-' . substr( $c, 5 );
			add_user_meta( $user_id, self::M_BACKUP, self::h( $c ) );
		}
		set_transient( 'slguard_backup_show_' . $user_id, $plain, 30 * MINUTE_IN_SECONDS );
		return $plain;
	}

	/**
	 * Remove a user's whole 2FA set-up.
	 *
	 * @param int $user_id User.
	 */
	public static function reset_user( $user_id ) {
		global $wpdb;
		foreach ( array( self::M_METHOD, self::M_SECRET, self::M_LAST_STEP, self::M_BACKUP, self::M_FAILS ) as $k ) {
			delete_user_meta( $user_id, $k );
		}
		delete_transient( 'slguard_pending_' . $user_id );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prefix delete over usermeta; cache flushed below.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key LIKE %s", $user_id, $wpdb->esc_like( self::M_CHAL ) . '%' ) );
		self::flush_meta_cache( $user_id );
	}

	/* =========================================================
	 * Profile screen
	 * ======================================================= */

	/**
	 * Profile scripts and styles.
	 *
	 * @param string $hook Admin page.
	 */
	public static function profile_assets( $hook ) {
		if ( in_array( $hook, array( 'profile.php', 'user-edit.php' ), true ) ) {
			wp_enqueue_style( 'slguard-admin', SLGUARD_URL . 'assets/css/slguard-admin.css', array(), SLGUARD_VERSION );
			wp_enqueue_script( 'slguard-qrcode', SLGUARD_URL . 'assets/js/qrcode.js', array(), SLGUARD_VERSION, true );
			wp_enqueue_script( 'slguard-qr', SLGUARD_URL . 'assets/js/slguard-qr.js', array( 'slguard-qrcode' ), SLGUARD_VERSION, true );
		}
	}

	/**
	 * Can the current user reset other users' 2FA?
	 *
	 * @return bool
	 */
	private static function can_reset_others() {
		return is_multisite() ? current_user_can( 'manage_network_users' ) : current_user_can( 'edit_users' );
	}

	/**
	 * Pending (not yet confirmed) secret for the profile screen. Lives in a short-lived
	 * transient, never in usermeta, and only becomes the real secret after a correct code.
	 *
	 * @param int $user_id User.
	 * @return string
	 */
	private static function profile_pending( $user_id ) {
		$pending = get_transient( 'slguard_pending_' . $user_id );
		if ( ! is_string( $pending ) || '' === $pending ) {
			$pending = SLGUARD_TOTP::generate_secret();
			set_transient( 'slguard_pending_' . $user_id, $pending, self::PENDING_TTL );
		}
		return $pending;
	}

	/**
	 * Profile section.
	 *
	 * @param WP_User $user User.
	 */
	public static function profile_section( $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		$own     = get_current_user_id() === $user->ID;
		$allowed = self::allowed_methods();
		$method  = (string) get_user_meta( $user->ID, self::M_METHOD, true );
		$has_tot = (bool) get_user_meta( $user->ID, self::M_SECRET, true );
		$forced  = self::is_forced( $user );
		$eff     = self::effective_method( $user );
		$names   = self::method_names();
		if ( ! $own && ! self::can_reset_others() ) {
			return;
		}
		wp_nonce_field( 'slguard_tfa_profile_' . $user->ID, '_slguard_tfa_nonce' );
		?>
		<h2 id="slguard-2fa"><?php esc_html_e( 'Two-Factor Authentication (Site Login Guard)', 'site-login-guard' ); ?></h2>
		<?php if ( ! SLGUARD_Options::get( 'tfa_enabled' ) ) : ?>
			<p class="description"><?php esc_html_e( 'Two-factor login is currently switched off by the site administrator. Settings saved here apply once it is enabled.', 'site-login-guard' ); ?></p>
		<?php endif; ?>
		<table class="form-table" role="presentation">
			<tr>
				<th><?php esc_html_e( 'Status', 'site-login-guard' ); ?></th>
				<td>
					<?php
					if ( $eff ) {
						/* translators: %s: 2FA method name. */
						echo '<strong class="slguard-on">' . esc_html( sprintf( __( 'On: %s', 'site-login-guard' ), $names[ $eff ] ) ) . '</strong>';
					} else {
						echo '<strong class="slguard-off">' . esc_html__( 'Off', 'site-login-guard' ) . '</strong>';
					}
					if ( $forced ) {
						echo ' <span class="description">' . esc_html__( '(required for this role)', 'site-login-guard' ) . '</span>';
					}
					/* translators: %d: number of backup codes left. */
					echo '<br><span class="description">' . esc_html( sprintf( __( 'Backup codes left: %d', 'site-login-guard' ), self::backup_count( $user ) ) ) . '</span>';
					?>
				</td>
			</tr>
			<?php if ( $own ) : ?>
			<tr>
				<th><label for="slguard_tfa_method"><?php esc_html_e( 'Method', 'site-login-guard' ); ?></label></th>
				<td>
					<select name="slguard_tfa_method" id="slguard_tfa_method">
						<option value=""><?php echo esc_html( $forced ? __( 'Default (set by administrator)', 'site-login-guard' ) : __( 'Off', 'site-login-guard' ) ); ?></option>
						<?php foreach ( $allowed as $m ) : ?>
							<option value="<?php echo esc_attr( $m ); ?>" <?php selected( $method, $m ); ?>><?php echo esc_html( $names[ $m ] ); ?></option>
						<?php endforeach; ?>
					</select>
				</td>
			</tr>
				<?php
				if ( in_array( 'totp', $allowed, true ) ) :
					$pending = self::profile_pending( $user->ID );
					$uri     = SLGUARD_TOTP::uri( $pending, $user->user_login, wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );
					$hidden  = 'totp' === $method && $has_tot;
					?>
			<tr id="slguard-totp-setup"<?php echo $hidden ? ' hidden' : ''; ?>>
				<th><?php echo $has_tot ? esc_html__( 'Replace authenticator', 'site-login-guard' ) : esc_html__( 'Set up authenticator', 'site-login-guard' ); ?></th>
				<td>
					<p><?php esc_html_e( 'Scan with Google Authenticator, Microsoft Authenticator, Authy, 1Password, etc., then type the 6-digit code it shows and save.', 'site-login-guard' ); ?></p>
					<div id="slguard-qr" class="slguard-qr slguard-qr-profile" role="img" aria-label="<?php esc_attr_e( 'QR code for setting up your authenticator app. If you cannot scan it, type the manual key shown below.', 'site-login-guard' ); ?>" data-uri="<?php echo esc_attr( $uri ); ?>" data-size="5"></div>
					<p><?php esc_html_e( 'Manual key:', 'site-login-guard' ); ?> <code><?php echo esc_html( trim( chunk_split( $pending, 4, ' ' ) ) ); ?></code></p>
					<p>
						<label for="slguard_totp_code"><?php esc_html_e( 'Code from the app', 'site-login-guard' ); ?></label><br>
						<input type="text" name="slguard_totp_code" id="slguard_totp_code" class="regular-text slguard-code-input" autocomplete="one-time-code" inputmode="numeric" pattern="\d{6}" maxlength="6" autocapitalize="none" spellcheck="false" autocorrect="off" aria-describedby="slguard-totp-code-desc" />
						<span class="description" id="slguard-totp-code-desc"><?php esc_html_e( 'Required when switching to Authenticator app.', 'site-login-guard' ); ?></span>
					</p>
				</td>
			</tr>
					<?php if ( $hidden ) : ?>
			<tr><th></th><td><button type="button" class="button" data-slguard-reveal="slguard-totp-setup"><?php esc_html_e( 'Move to a new phone', 'site-login-guard' ); ?></button></td></tr>
					<?php endif; ?>
				<?php endif; ?>
			<tr>
				<th><?php esc_html_e( 'Backup codes', 'site-login-guard' ); ?></th>
				<td><label><input type="checkbox" name="slguard_regen_backup" value="1" /> <?php esc_html_e( 'Generate new backup codes (old codes stop working). They are shown once after saving.', 'site-login-guard' ); ?></label></td>
			</tr>
				<?php if ( '' !== $method ) : ?>
			<tr>
				<th><label for="slguard_reauth"><?php esc_html_e( 'Confirm it is you', 'site-login-guard' ); ?></label></th>
				<td>
					<input type="password" name="slguard_reauth" id="slguard_reauth" class="regular-text" autocomplete="current-password" aria-describedby="slguard-reauth-desc" />
					<p class="description" id="slguard-reauth-desc"><?php esc_html_e( 'Required to turn off or change two-factor authentication, replace the authenticator or make new backup codes: enter your current password, or a current code from your authenticator app.', 'site-login-guard' ); ?></p>
				</td>
			</tr>
				<?php endif; ?>
			<?php else : ?>
			<tr>
				<th><?php esc_html_e( 'Reset', 'site-login-guard' ); ?></th>
				<td><label><input type="checkbox" name="slguard_tfa_reset" value="1" /> <?php esc_html_e( 'Turn off this user\'s 2FA and delete their authenticator key and backup codes (use if they lost their phone). The user gets an email about it.', 'site-login-guard' ); ?></label>
				<?php if ( is_multisite() ) : ?>
					<p class="description"><?php esc_html_e( '2FA set-up is per user, so this applies on every site in the network.', 'site-login-guard' ); ?></p>
				<?php endif; ?>
				</td>
			</tr>
			<?php endif; ?>
		</table>
		<?php
	}

	/**
	 * Re-authentication for changes to an existing 2FA set-up: account password or current TOTP.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function reauth_ok( WP_User $user ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- caller already verified the profile nonce.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- password is compared by hash and must not be altered.
		$given = isset( $_POST['slguard_reauth'] ) && is_string( $_POST['slguard_reauth'] ) ? wp_unslash( $_POST['slguard_reauth'] ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		if ( '' === $given ) {
			return false;
		}
		if ( wp_check_password( $given, $user->user_pass, $user->ID ) ) {
			return true;
		}
		$secret = (string) get_user_meta( $user->ID, self::M_SECRET, true );
		if ( '' !== $secret && preg_match( '/^\s*\d{3}\s?\d{3}\s*$/', $given ) ) {
			$step = SLGUARD_TOTP::verify( $secret, $given, (int) get_user_meta( $user->ID, self::M_LAST_STEP, true ) );
			return false !== $step && self::consume_step( $user->ID, $step );
		}
		return false;
	}

	/**
	 * Save the profile section.
	 *
	 * @param int $user_id User.
	 */
	public static function profile_save( $user_id ) {
		$user_id = (int) $user_id;
		if ( ! isset( $_POST['_slguard_tfa_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_slguard_tfa_nonce'] ) ), 'slguard_tfa_profile_' . $user_id ) ) {
			return;
		}
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		if ( get_current_user_id() !== $user_id ) {
			if ( ! empty( $_POST['slguard_tfa_reset'] ) && self::can_reset_others() ) {
				self::reset_user( $user_id );
				/* translators: %s: login of the administrator who reset 2FA. */
				SLGUARD_BruteForce::log( '2fa_reset', $user->user_login, sprintf( __( 'Reset by %s', 'site-login-guard' ), wp_get_current_user()->user_login ) );
				self::notify_user( $user, 'reset' );
			}
			return;
		}

		$current = (string) get_user_meta( $user_id, self::M_METHOD, true );
		$new     = isset( $_POST['slguard_tfa_method'] ) ? sanitize_key( wp_unslash( $_POST['slguard_tfa_method'] ) ) : '';
		if ( '' !== $new && ! in_array( $new, self::allowed_methods(), true ) ) {
			$new = '';
		}
		$code    = isset( $_POST['slguard_totp_code'] ) ? sanitize_text_field( wp_unslash( $_POST['slguard_totp_code'] ) ) : '';
		$pending = get_transient( 'slguard_pending_' . $user_id );
		$pending = is_string( $pending ) ? $pending : '';
		$regen   = ! empty( $_POST['slguard_regen_backup'] );
		$replace = '' !== trim( $code ) && '' !== $pending;

		if ( '' !== $current && ( $new !== $current || $replace || $regen ) && ! self::reauth_ok( $user ) ) {
			self::user_fail( $user );
			self::$profile_error = __( 'Enter your current password (or a current authenticator code) to change two-factor settings. Nothing was changed.', 'site-login-guard' );
			return;
		}

		if ( $replace ) {
			$step = SLGUARD_TOTP::verify( $pending, $code );
			if ( false === $step ) {
				self::$profile_error = __( 'The authenticator code is wrong; 2FA settings were not changed. Check your phone\'s clock and try again.', 'site-login-guard' );
				return;
			}
			update_user_meta( $user_id, self::M_SECRET, $pending );
			update_user_meta( $user_id, self::M_LAST_STEP, (string) $step );
			delete_transient( 'slguard_pending_' . $user_id );
			if ( 'email' !== $new ) {
				$new = 'totp';
			}
		} elseif ( 'totp' === $new && ! get_user_meta( $user_id, self::M_SECRET, true ) ) {
			self::$profile_error = __( 'Enter the 6-digit code from your authenticator app to switch on app-based 2FA.', 'site-login-guard' );
			return;
		}

		update_user_meta( $user_id, self::M_METHOD, $new );
		if ( '' === $new ) {
			delete_user_meta( $user_id, self::M_SECRET );
			delete_user_meta( $user_id, self::M_LAST_STEP );
		}

		if ( $regen || ( $new && ! self::backup_count( $user ) ) ) {
			self::generate_backup_codes( $user_id );
		}

		if ( '' === $current && '' !== $new ) {
			self::notify_user( $user, 'enabled' );
		} elseif ( '' !== $current && '' === $new ) {
			self::notify_user( $user, 'disabled' );
		} elseif ( $new !== $current || $replace || $regen ) {
			self::notify_user( $user, 'changed' );
		}
	}

	/**
	 * Report profile errors.
	 *
	 * @param WP_Error $errors Errors.
	 * @param bool     $update Update.
	 * @param object   $user   User.
	 */
	public static function profile_errors( $errors, $update, $user ) {
		if ( self::$profile_error && is_wp_error( $errors ) ) {
			$errors->add( 'slguard_tfa', self::$profile_error );
		}
	}

	/** Show fresh backup codes once. */
	public static function backup_codes_notice() {
		$uid   = get_current_user_id();
		$codes = $uid ? get_transient( 'slguard_backup_show_' . $uid ) : false;
		if ( ! $codes || ! is_array( $codes ) ) {
			return;
		}
		delete_transient( 'slguard_backup_show_' . $uid );
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Site Login Guard backup codes: save these now, they will not be shown again.', 'site-login-guard' ) . '</strong></p>';
		echo '<ul class="slguard-backup-codes">';
		foreach ( $codes as $c ) {
			echo '<li><code>' . esc_html( $c ) . '</code></li>';
		}
		echo '</ul></div>';
	}

	/** Remind forced users who still rely on the email fallback to set up an app. */
	public static function enroll_nag() {
		if ( ! SLGUARD_Options::get( 'tfa_enabled' ) || ! is_user_logged_in() ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && 'profile' === $screen->id ) {
			return;
		}
		$user = wp_get_current_user();
		if ( self::is_forced( $user ) && '' === (string) get_user_meta( $user->ID, self::M_METHOD, true ) && in_array( 'totp', self::allowed_methods(), true ) ) {
			echo '<div class="notice notice-info"><p>' . wp_kses(
				sprintf(
					/* translators: %s: URL of the profile screen. */
					__( 'Two-factor login is required for your account. You are currently using email codes: <a href="%s">set up an authenticator app</a> for faster, more reliable logins.', 'site-login-guard' ),
					esc_url( admin_url( 'profile.php#slguard-2fa' ) )
				),
				array( 'a' => array( 'href' => array() ) )
			) . '</p></div>';
		}
	}
}
