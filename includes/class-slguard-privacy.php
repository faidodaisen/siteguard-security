<?php
/**
 * Privacy: policy text, personal data exporter and eraser for the login log.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * The login log stores IP addresses and the usernames/emails typed on login forms.
 */
class SLGUARD_Privacy {

	const PER_PAGE = 500;

	/** Register hooks. */
	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'policy' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_eraser' ) );
	}

	/** Suggested privacy policy text. */
	public static function policy() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$text  = '<p class="privacy-policy-tutorial">' . esc_html__( 'This plugin protects the login, registration, lost password and (optionally) comment forms.', 'site-login-guard' ) . '</p>';
		$text .= '<p><strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'site-login-guard' ) . '</strong> ';
		$text .= esc_html__( 'When you log in, or try to, we record your IP address, the username or email address you entered, the time and the result (for example success, failed, locked out) to protect accounts from password-guessing attacks. These records are kept for a limited number of days and then deleted automatically. If you set up two-factor authentication, we store your authenticator key and one-way hashes of your backup codes with your account.', 'site-login-guard' ) . '</p>';
		$text .= '<p>' . esc_html__( 'If CAPTCHA is enabled, the form loads a script from Google reCAPTCHA or Cloudflare Turnstile, and your answer and IP address are sent to that provider for verification. See the provider\'s privacy policy for details.', 'site-login-guard' ) . '</p>';
		wp_add_privacy_policy_content( 'Site Login Guard', wp_kses_post( $text ) );
	}

	/**
	 * Register exporter.
	 *
	 * @param array $exporters Exporters.
	 * @return array
	 */
	public static function register_exporter( $exporters ) {
		$exporters['site-login-guard'] = array(
			'exporter_friendly_name' => __( 'Site Login Guard login log', 'site-login-guard' ),
			'callback'               => array( __CLASS__, 'export' ),
		);
		return $exporters;
	}

	/**
	 * Register eraser.
	 *
	 * @param array $erasers Erasers.
	 * @return array
	 */
	public static function register_eraser( $erasers ) {
		$erasers['site-login-guard'] = array(
			'eraser_friendly_name' => __( 'Site Login Guard login log', 'site-login-guard' ),
			'callback'             => array( __CLASS__, 'erase' ),
		);
		return $erasers;
	}

	/**
	 * Identifiers the log may hold for this person.
	 *
	 * @param string $email Email.
	 * @return string[]
	 */
	private static function identifiers( $email ) {
		$ids  = array( (string) $email );
		$user = get_user_by( 'email', $email );
		if ( $user ) {
			$ids[] = $user->user_login;
		}
		return array_values( array_unique( array_filter( $ids ) ) );
	}

	/**
	 * Export log rows.
	 *
	 * @param string $email Email.
	 * @param int    $page  Page.
	 * @return array
	 */
	public static function export( $email, $page = 1 ) {
		global $wpdb;
		$items = array();
		if ( ! SLGUARD_Install::tables_ok() ) {
			return array(
				'data' => $items,
				'done' => true,
			);
		}
		$ids    = self::identifiers( $email );
		$ids    = array_pad( $ids, 2, $ids[0] );
		$offset = ( max( 1, (int) $page ) - 1 ) * self::PER_PAGE;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table, privacy export.
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE username IN (%s, %s) ORDER BY id ASC LIMIT %d OFFSET %d', SLGUARD_Install::table_log(), $ids[0], $ids[1], self::PER_PAGE, $offset ) );
		foreach ( (array) $rows as $r ) {
			$items[] = array(
				'group_id'    => 'site-login-guard-log',
				'group_label' => __( 'Login log', 'site-login-guard' ),
				'item_id'     => 'slguard-log-' . (int) $r->id,
				'data'        => array(
					array(
						'name'  => __( 'Time', 'site-login-guard' ),
						'value' => wp_date( 'Y-m-d H:i:s', (int) $r->created ),
					),
					array(
						'name'  => __( 'IP address', 'site-login-guard' ),
						'value' => $r->ip,
					),
					array(
						'name'  => __( 'Username', 'site-login-guard' ),
						'value' => $r->username,
					),
					array(
						'name'  => __( 'Event', 'site-login-guard' ),
						'value' => $r->event,
					),
					array(
						'name'  => __( 'URL', 'site-login-guard' ),
						'value' => $r->url,
					),
				),
			);
		}
		return array(
			'data' => $items,
			'done' => count( (array) $rows ) < self::PER_PAGE,
		);
	}

	/**
	 * Erase log rows.
	 *
	 * @param string $email Email.
	 * @param int    $page  Page.
	 * @return array
	 */
	public static function erase( $email, $page = 1 ) {
		global $wpdb;
		$removed = 0;
		if ( SLGUARD_Install::tables_ok() ) {
			$ids = self::identifiers( $email );
			$ids = array_pad( $ids, 2, $ids[0] );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table, privacy erasure.
			$removed = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE username IN (%s, %s) LIMIT %d', SLGUARD_Install::table_log(), $ids[0], $ids[1], self::PER_PAGE ) );
		}
		return array(
			'items_removed'  => $removed,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => $removed < self::PER_PAGE,
		);
	}
}
