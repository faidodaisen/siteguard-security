<?php
/**
 * Settings storage.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Single per-site option array `slguard_options` with defaults.
 */
class SLGUARD_Options {

	const KEY = 'slguard_options';

	/**
	 * Default English message templates. Stored values equal to these are shown translated.
	 */
	const DEFAULT_ATTEMPTS = '%d attempt(s) left before a temporary lockout.';
	const DEFAULT_LOCKED   = 'Too many failed login attempts. Please try again in %s.';
	const DEFAULT_BLOCKED  = 'Your IP address has been blocked from logging in.';

	/**
	 * Cache keyed by blog id (multisite switch_to_blog safe).
	 *
	 * @var array<int,array>
	 */
	private static $cache = array();

	/** Register hooks. */
	public static function init() {
		add_action( 'switch_blog', array( __CLASS__, 'flush' ) );
	}

	/** Drop the in-memory cache. */
	public static function flush() {
		self::$cache = array();
		if ( class_exists( 'SLGUARD_IP' ) ) {
			SLGUARD_IP::flush();
		}
	}

	/**
	 * Defaults.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			// Brute force (per IP; IPv6 counted per /64).
			'bf_enabled'             => 1,
			'max_retries'            => 3,
			'lockout_minutes'        => 15,
			'max_lockouts'           => 5,
			'extended_hours'         => 24,
			'reset_hours'            => 6,
			'notify_admin'           => 0,
			'notify_after'           => 3,
			'ip_method'              => 'REMOTE_ADDR',
			'trusted_proxies'        => '',
			'cf_refresh'             => 0,
			'log_days'               => 30,
			'log_max_rows'           => 100000,
			// Per-username throttle.
			'user_lock_enabled'      => 1,
			'user_max_fails'         => 10,
			'user_lock_minutes'      => 15,
			// Hardening.
			'block_user_enum'        => 0,
			// Messages ('' = WordPress default).
			'msg_generic'            => 0,
			'msg_failed'             => '',
			'msg_attempts_left'      => self::DEFAULT_ATTEMPTS,
			'msg_locked'             => self::DEFAULT_LOCKED,
			'msg_blacklisted'        => self::DEFAULT_BLOCKED,
			// IP lists.
			'blacklist'              => '',
			'whitelist'              => '',
			// CAPTCHA.
			'captcha_provider'       => 'none',
			'captcha_site_key'       => '',
			'captcha_secret_key'     => '',
			'captcha_v3_score'       => 0.5,
			'captcha_fail_open'      => 'admins',
			'captcha_login'          => 1,
			'captcha_register'       => 1,
			'captcha_lostpass'       => 1,
			'captcha_comments'       => 0,
			'captcha_woocommerce'    => 1,
			'captcha_skip_logged_in' => 1,
			// Two-factor.
			'tfa_enabled'            => 1,
			'tfa_methods'            => array( 'totp', 'email' ),
			'tfa_force_roles'        => array(),
			'tfa_xmlrpc_block'       => 1,
			'tfa_notify'             => 1,
		);
	}

	/**
	 * All options merged with defaults.
	 *
	 * @return array
	 */
	public static function all() {
		$blog = function_exists( 'get_current_blog_id' ) ? get_current_blog_id() : 0;
		if ( ! isset( self::$cache[ $blog ] ) ) {
			$saved                = get_option( self::KEY, array() );
			self::$cache[ $blog ] = wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
		}
		return self::$cache[ $blog ];
	}

	/**
	 * One option.
	 *
	 * @param string $key Option key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/**
	 * Merge values into the stored array.
	 *
	 * @param array $values Values.
	 */
	public static function update( array $values ) {
		$saved = get_option( self::KEY, array() );
		$saved = is_array( $saved ) ? $saved : array();
		update_option( self::KEY, array_merge( self::defaults(), $saved, $values ), true );
		self::flush();
	}
}
