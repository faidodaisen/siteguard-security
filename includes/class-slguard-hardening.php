<?php
/**
 * Optional hardening: user enumeration.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * When `block_user_enum` is on (off by default), visitors who are not logged in cannot list
 * users through REST /wp/v2/users or discover usernames with ?author=N scans.
 */
class SLGUARD_Hardening {

	/** Register hooks. */
	public static function init() {
		if ( ! SLGUARD_Options::get( 'block_user_enum' ) ) {
			return;
		}
		add_filter( 'rest_pre_dispatch', array( __CLASS__, 'rest_users' ), 10, 3 );
		add_action( 'parse_request', array( __CLASS__, 'author_scan' ), 1 );
	}

	/**
	 * Refuse /wp/v2/users for visitors who are not logged in.
	 *
	 * @param mixed           $result  Result.
	 * @param WP_REST_Server  $server  Server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public static function rest_users( $result, $server, $request ) {
		if ( null !== $result || is_user_logged_in() ) {
			return $result;
		}
		$route = (string) $request->get_route();
		if ( preg_match( '#^/wp/v2/users(/|$)#', $route ) ) {
			return new WP_Error( 'slguard_rest_users', __( 'Listing users requires authentication.', 'site-login-guard' ), array( 'status' => 401 ) );
		}
		return $result;
	}

	/**
	 * ?author=N scans on the front end: send visitors home instead of to /author/<login>/.
	 *
	 * @param WP $wp Request.
	 */
	public static function author_scan( $wp ) {
		if ( is_admin() || is_user_logged_in() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only check of a public query var.
		if ( isset( $_GET['author'] ) ) {
			wp_safe_redirect( home_url( '/' ), 302 );
			exit;
		}
	}
}
