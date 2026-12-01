<?php
/**
 * CAPTCHA integration.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * CAPTCHA: Google reCAPTCHA v2 (checkbox), reCAPTCHA v3 (invisible score) or Cloudflare Turnstile.
 *
 * Rendering and validation are always paired per form, so programmatic callers of the same
 * core hooks (other plugins registering users, importing comments, etc.) are never blocked:
 *  - wp-login.php login / register / lost password
 *  - WooCommerce My Account login / register / lost password, checkout login
 *  - comment form (wp-comments-post.php only; the provider script loads on first interaction)
 * Inactive until both keys are filled in.
 *
 * Verification checks success, the hostname the token was solved on, and (v3 / Turnstile)
 * the action. When the provider cannot be reached (network error / HTTP 5xx, not an invalid
 * token) the `captcha_fail_open` option decides: 'none' (refuse), 'admins' (let logins of
 * administrators through; default), 'all' (let everything through).
 */
class SLGUARD_Captcha {

	/** Provider keys (labels: providers(), translated, only after init). */
	const PROVIDER_KEYS = array( 'none', 'recaptcha_v2', 'recaptcha_v3', 'turnstile' );

	const API_HANDLE = 'slguard-captcha-api';
	const JS_HANDLE  = 'slguard-captcha';

	/**
	 * Per-request verification cache, keyed by expected action.
	 *
	 * @var array<string,bool>
	 */
	private static $verified = array();

	/**
	 * The provider could not be reached during verify().
	 *
	 * @var bool
	 */
	private static $unreachable = false;

	/** Register hooks. */
	public static function init() {
		if ( ! self::active() ) {
			return;
		}
		$o = SLGUARD_Options::all();

		add_action( 'login_enqueue_scripts', array( __CLASS__, 'login_assets' ) );
		add_filter( 'login_body_class', array( __CLASS__, 'login_body_class' ) );

		if ( $o['captcha_login'] ) {
			add_action( 'login_form', array( __CLASS__, 'render' ) );
			add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 30, 3 );
		}
		if ( $o['captcha_register'] ) {
			add_action( 'register_form', array( __CLASS__, 'render' ) );
			add_filter( 'registration_errors', array( __CLASS__, 'check_core_register' ), 10, 1 );
		}
		if ( $o['captcha_lostpass'] ) {
			add_action( 'lostpassword_form', array( __CLASS__, 'render' ) );
		}
		if ( $o['captcha_lostpass'] || ( $o['captcha_woocommerce'] && class_exists( 'WooCommerce' ) ) ) {
			add_action( 'lostpassword_post', array( __CLASS__, 'check_lostpassword' ), 10, 1 );
		}
		if ( $o['captcha_comments'] ) {
			add_action( 'comment_form_after_fields', array( __CLASS__, 'render_comment' ) );
			add_action( 'comment_form_logged_in_after', array( __CLASS__, 'render_comment' ) );
			add_filter( 'preprocess_comment', array( __CLASS__, 'check_comment' ), 1 );
		}
		if ( $o['captcha_woocommerce'] ) {
			add_action( 'woocommerce_login_form', array( __CLASS__, 'render' ) );
			add_action( 'woocommerce_register_form', array( __CLASS__, 'render' ) );
			add_action( 'woocommerce_lostpassword_form', array( __CLASS__, 'render' ) );
			add_filter( 'woocommerce_process_registration_errors', array( __CLASS__, 'check_wc_register' ), 10, 1 );
		}
	}

	/**
	 * Translated provider labels.
	 *
	 * @return array<string,string>
	 */
	public static function providers() {
		return array(
			'none'         => __( 'Disabled', 'site-login-guard' ),
			'recaptcha_v2' => __( 'Google reCAPTCHA v2 (checkbox)', 'site-login-guard' ),
			'recaptcha_v3' => __( 'Google reCAPTCHA v3 (invisible)', 'site-login-guard' ),
			'turnstile'    => __( 'Cloudflare Turnstile', 'site-login-guard' ),
		);
	}

	/**
	 * Fail-open choices.
	 *
	 * @return array<string,string>
	 */
	public static function fail_open_modes() {
		return array(
			'none'   => __( 'Refuse every submission (fail closed)', 'site-login-guard' ),
			'admins' => __( 'Let administrator logins through, refuse the rest (recommended)', 'site-login-guard' ),
			'all'    => __( 'Let every submission through (fail open)', 'site-login-guard' ),
		);
	}

	/**
	 * CAPTCHA is configured.
	 *
	 * @return bool
	 */
	public static function active() {
		$o = SLGUARD_Options::all();
		return in_array( $o['captcha_provider'], self::PROVIDER_KEYS, true ) && 'none' !== $o['captcha_provider']
			&& '' !== trim( (string) $o['captcha_site_key'] ) && '' !== trim( (string) $o['captcha_secret_key'] );
	}

	/**
	 * On wp-login.php?
	 *
	 * @return bool
	 */
	private static function is_login_page() {
		return isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'];
	}

	/**
	 * POST request?
	 *
	 * @return bool
	 */
	private static function is_post() {
		return isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
	}

	/**
	 * Provider script URL.
	 *
	 * @return string
	 */
	private static function script_url() {
		$p = SLGUARD_Options::get( 'captcha_provider' );
		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- the provider's own widget script; cannot be bundled, declared under readme "External services".
		if ( 'turnstile' === $p ) {
			return 'https://challenges.cloudflare.com/turnstile/v0/api.js';
		}
		if ( 'recaptcha_v3' === $p ) {
			return 'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( SLGUARD_Options::get( 'captcha_site_key' ) );
		}
		return 'https://www.google.com/recaptcha/api.js';
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
	}

	/**
	 * Enqueue our helper and, unless lazy, the provider script.
	 *
	 * @param bool $lazy Load the provider script only on first interaction with the form.
	 */
	private static function enqueue( $lazy ) {
		$p = (string) SLGUARD_Options::get( 'captcha_provider' );
		wp_enqueue_script( self::JS_HANDLE, SLGUARD_URL . 'assets/js/slguard-captcha.js', array(), SLGUARD_VERSION, true );
		static $configured = false;
		if ( ! $configured ) {
			$configured = true;
			wp_add_inline_script(
				self::JS_HANDLE,
				'window.slguardCaptcha = ' . wp_json_encode(
					array(
						'provider'  => $p,
						'siteKey'   => (string) SLGUARD_Options::get( 'captcha_site_key' ),
						'scriptUrl' => self::script_url(),
						'errorText' => __( 'The security check could not load. Please reload the page and try again.', 'site-login-guard' ),
					)
				) . ';',
				'before'
			);
		}
		if ( ! $lazy ) {
			// Provider scripts are dynamic: no version, no SRI possible.
			// phpcs:disable WordPress.WP.EnqueuedResourceParameters.MissingVersion -- third-party URL; a ver query would be ignored by the provider.
			wp_enqueue_script(
				self::API_HANDLE,
				self::script_url(),
				array( self::JS_HANDLE ),
				null,
				array(
					'in_footer' => true,
					'strategy'  => 'defer',
				)
			);
			// phpcs:enable WordPress.WP.EnqueuedResourceParameters.MissingVersion
		}
	}

	/** Login screen stylesheet. */
	public static function login_assets() {
		wp_enqueue_style( 'slguard-login', SLGUARD_URL . 'assets/css/slguard-login.css', array( 'login' ), SLGUARD_VERSION );
	}

	/**
	 * Widen the login box for the reCAPTCHA v2 widget.
	 *
	 * @param string[] $classes Classes.
	 * @return string[]
	 */
	public static function login_body_class( $classes ) {
		if ( 'recaptcha_v2' === SLGUARD_Options::get( 'captcha_provider' ) ) {
			$classes[] = 'slguard-wide-captcha';
		}
		return $classes;
	}

	/**
	 * Expected action name for the form being rendered or checked.
	 *
	 * @param string $hook Hook name.
	 * @return string
	 */
	private static function action_for_hook( $hook ) {
		if ( false !== strpos( $hook, 'register' ) ) {
			return 'register';
		}
		if ( false !== strpos( $hook, 'lostpassword' ) ) {
			return 'lostpassword';
		}
		if ( false !== strpos( $hook, 'comment' ) ) {
			return 'comment';
		}
		return 'login';
	}

	/**
	 * Widget markup.
	 *
	 * @param bool $lazy Lazy-load the provider script.
	 */
	public static function render( $lazy = false ) {
		static $count = 0;
		++$count;
		$lazy = true === $lazy;
		self::enqueue( $lazy );
		$p      = SLGUARD_Options::get( 'captcha_provider' );
		$key    = (string) SLGUARD_Options::get( 'captcha_site_key' );
		$action = self::action_for_hook( (string) current_action() );
		echo '<div class="slguard-captcha"' . ( $lazy ? ' data-slguard-lazy="1"' : '' ) . '><input type="hidden" name="slguard_captcha" value="1">';
		if ( 'turnstile' === $p ) {
			echo '<div class="cf-turnstile" data-sitekey="' . esc_attr( $key ) . '" data-action="' . esc_attr( $action ) . '"></div>';
		} elseif ( 'recaptcha_v2' === $p ) {
			echo '<div class="g-recaptcha" data-sitekey="' . esc_attr( $key ) . '"></div>';
		} else {
			echo '<input type="hidden" name="g-recaptcha-response" class="slguard-rc3" id="' . esc_attr( 'slguard-rc3-' . $count ) . '" data-action="' . esc_attr( $action ) . '" value="">';
		}
		echo '</div>';
	}

	/** Comment form: skipped for logged-in users when set; provider script loads lazily. */
	public static function render_comment() {
		if ( SLGUARD_Options::get( 'captcha_skip_logged_in' ) && is_user_logged_in() ) {
			return;
		}
		self::render( true );
	}

	/**
	 * Hosts a token may legitimately be solved on.
	 *
	 * @return string[]
	 */
	private static function allowed_hosts() {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $url ) {
			$h = wp_parse_url( $url, PHP_URL_HOST );
			if ( $h ) {
				$hosts[] = strtolower( $h );
			}
		}
		/**
		 * Filters the hostnames accepted in a CAPTCHA verification response.
		 *
		 * @param string[] $hosts Hostnames.
		 */
		return array_unique( array_map( 'strtolower', (array) apply_filters( 'slguard_captcha_hostnames', $hosts ) ) );
	}

	/**
	 * Verify the token in the current POST. Cached per request and action.
	 *
	 * @param string $action Expected action (login, register, lostpassword, comment).
	 * @return bool
	 */
	public static function verify( $action = 'login' ) {
		if ( isset( self::$verified[ $action ] ) ) {
			return self::$verified[ $action ];
		}
		self::$unreachable = false;
		if ( SLGUARD_IP::is_whitelisted() ) {
			self::$verified[ $action ] = true;
			return true;
		}
		$p     = SLGUARD_Options::get( 'captcha_provider' );
		$field = 'turnstile' === $p ? 'cf-turnstile-response' : 'g-recaptcha-response';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the CAPTCHA token is the anti-automation check itself.
		$token = isset( $_POST[ $field ] ) ? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
		if ( '' === $token ) {
			self::$verified[ $action ] = false;
			return false;
		}
		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- server-side verification API endpoints (not assets), declared under readme "External services".
		$endpoint = 'turnstile' === $p
			? 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
			: 'https://www.google.com/recaptcha/api/siteverify';
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent

		$res  = wp_remote_post(
			$endpoint,
			array(
				'timeout' => 10,
				'body'    => array(
					'secret'   => SLGUARD_Options::get( 'captcha_secret_key' ),
					'response' => $token,
					'remoteip' => SLGUARD_IP::current(),
				),
			)
		);
		$code = is_wp_error( $res ) ? 0 : (int) wp_remote_retrieve_response_code( $res );
		if ( is_wp_error( $res ) || $code >= 500 || 0 === $code ) {
			self::$unreachable = true;
			/* translators: %s: error message or HTTP status. */
			SLGUARD_BruteForce::log( 'captcha_error', '', sprintf( __( 'Provider unreachable: %s', 'site-login-guard' ), is_wp_error( $res ) ? $res->get_error_message() : 'HTTP ' . $code ) );
			self::$verified[ $action ] = false;
			return false;
		}
		$body = 200 === $code ? json_decode( (string) wp_remote_retrieve_body( $res ), true ) : null;
		$ok   = is_array( $body ) && ! empty( $body['success'] );
		if ( $ok && ! empty( $body['hostname'] ) && ! in_array( strtolower( (string) $body['hostname'] ), self::allowed_hosts(), true ) ) {
			$ok = false;
			/* translators: %s: hostname reported by the CAPTCHA provider. */
			SLGUARD_BruteForce::log( 'captcha_fail', '', sprintf( __( 'Token solved on another host: %s', 'site-login-guard' ), sanitize_text_field( (string) $body['hostname'] ) ) );
		}
		if ( $ok && 'recaptcha_v3' === $p ) {
			$ok = isset( $body['score'] ) && (float) $body['score'] >= (float) SLGUARD_Options::get( 'captcha_v3_score' )
				&& isset( $body['action'] ) && $action === $body['action'];
		}
		if ( $ok && 'turnstile' === $p && ! empty( $body['action'] ) && $action !== $body['action'] ) {
			$ok = false;
		}
		if ( ! $ok && is_array( $body ) && ! empty( $body['error-codes'] ) ) {
			$codes = implode( ',', array_map( 'sanitize_key', (array) $body['error-codes'] ) );
			if ( preg_match( '/invalid-input-secret|missing-input-secret|invalid-keys|sitekey-secret-mismatch/', $codes ) ) {
				/* translators: %s: provider error codes. */
				SLGUARD_BruteForce::log( 'captcha_error', '', sprintf( __( 'Provider says the secret key is wrong: %s', 'site-login-guard' ), $codes ) );
			}
		}
		self::$verified[ $action ] = $ok;
		return $ok;
	}

	/**
	 * Provider down: may this submission pass anyway?
	 *
	 * @param string $username Login being attempted ('' for non-login forms).
	 * @return bool
	 */
	private static function fail_open( $username = '' ) {
		if ( ! self::$unreachable ) {
			return false;
		}
		$mode = (string) SLGUARD_Options::get( 'captcha_fail_open' );
		if ( 'all' === $mode ) {
			return true;
		}
		if ( 'admins' === $mode && '' !== $username ) {
			$user = get_user_by( 'login', $username );
			if ( ! $user && is_email( $username ) ) {
				$user = get_user_by( 'email', $username );
			}
			return $user && ( user_can( $user, 'manage_options' ) || is_super_admin( $user->ID ) );
		}
		return false;
	}

	/**
	 * Error text.
	 *
	 * @return string
	 */
	private static function message() {
		return '<strong>' . esc_html__( 'Error:', 'site-login-guard' ) . '</strong> ' . esc_html__( 'Please complete the CAPTCHA verification.', 'site-login-guard' );
	}

	/**
	 * Login: wp-login.php POSTs always; WooCommerce / other forms only when they carry our widget.
	 *
	 * @param WP_User|WP_Error|null $user     User.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function check_login( $user, $username, $password ) {
		if ( ! self::is_post() || '' === (string) $username || '' === (string) $password ) {
			return $user;
		}
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return $user;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- only checks which form posted; WooCommerce verifies its own nonce.
		$core = self::is_login_page() && isset( $_POST['log'] );
		$wc   = SLGUARD_Options::get( 'captcha_woocommerce' ) && isset( $_POST['woocommerce-login-nonce'] );
		$ours = isset( $_POST['slguard_captcha'] );
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		if ( ! $core && ! $wc && ! $ours ) {
			return $user;
		}
		if ( self::verify( 'login' ) || self::fail_open( (string) $username ) ) {
			return $user;
		}
		return new WP_Error( 'slguard_captcha', self::message() );
	}

	/**
	 * Core registration.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function check_core_register( $errors ) {
		if ( self::is_login_page() && self::is_post() && is_wp_error( $errors ) && ! self::verify( 'register' ) && ! self::fail_open() ) {
			$errors->add( 'slguard_captcha', self::message() );
		}
		return $errors;
	}

	/**
	 * Lost password (core + WooCommerce).
	 *
	 * @param WP_Error $errors Errors.
	 */
	public static function check_lostpassword( $errors ) {
		if ( ! self::is_post() || ! is_wp_error( $errors ) ) {
			return;
		}
		$core = SLGUARD_Options::get( 'captcha_lostpass' ) && self::is_login_page();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- only checks which form posted; WooCommerce verifies its own nonce.
		$wc = SLGUARD_Options::get( 'captcha_woocommerce' ) && isset( $_POST['woocommerce-lost-password-nonce'] );
		if ( ( $core || $wc ) && ! self::verify( 'lostpassword' ) && ! self::fail_open() ) {
			$errors->add( 'slguard_captcha', self::message() );
		}
	}

	/**
	 * WooCommerce registration.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function check_wc_register( $errors ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- only checks which form posted; WooCommerce verifies its own nonce.
		if ( self::is_post() && isset( $_POST['woocommerce-register-nonce'] ) && is_wp_error( $errors ) && ! self::verify( 'register' ) && ! self::fail_open() ) {
			$errors->add( 'slguard_captcha', self::message() );
		}
		return $errors;
	}

	/**
	 * Comments.
	 *
	 * @param array $data Comment data.
	 * @return array
	 */
	public static function check_comment( $data ) {
		// Only real form submissions (wp-comments-post.php); never REST, imports or other plugins.
		if ( ! did_action( 'pre_comment_on_post' ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return $data;
		}
		if ( ! empty( $data['comment_type'] ) && 'comment' !== $data['comment_type'] ) {
			return $data;
		}
		if ( SLGUARD_Options::get( 'captcha_skip_logged_in' ) && is_user_logged_in() ) {
			return $data;
		}
		if ( ! self::verify( 'comment' ) && ! self::fail_open() ) {
			wp_die(
				wp_kses_post( self::message() ),
				esc_html__( 'CAPTCHA failed', 'site-login-guard' ),
				array(
					'response'  => 403,
					'back_link' => true,
				)
			);
		}
		return $data;
	}
}
