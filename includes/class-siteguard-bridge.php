<?php
/**
 * Bridge to Site Login Guard (1.1.1 only).
 *
 * SiteGuard Security was renamed to Site Login Guard (slug site-login-guard, main file
 * site-login-guard.php). The 1.x GitHub updater can only replace files inside
 * siteguard-security/, so this release installs the new plugin next to it and activates it.
 * The new plugin's activation hook copies the settings, logs and 2FA data and deactivates
 * this plugin. Until that has happened this plugin keeps protecting the site.
 *
 * - Runs once per admin load (user who can install + activate plugins) behind a lock, and from
 *   a single WP-cron event.
 * - At most one attempt per 6 hours, backing off to 24 hours after repeated failures.
 * - Never leaves the site without an active login-protection plugin: if the new plugin is not
 *   active afterwards (or the request dies), this plugin is (re)activated.
 * - DISALLOW_FILE_MODS or a filesystem that needs FTP credentials: notice only.
 *
 * Filter `siteguard_bridge_package_url` (string|null): a package URL to use instead of the
 * GitHub lookup (testing, mirrors).
 */

defined( 'ABSPATH' ) || exit;

class SiteGuard_Bridge {

	const TARGET      = 'site-login-guard/site-login-guard.php';
	const TARGET_SLUG = 'site-login-guard';
	const STATE       = 'siteguard_bridge_state';   // Site option.
	const LOCK        = 'siteguard_bridge_lock';    // Site transient.
	const CRON_HOOK   = 'siteguard_bridge';
	const MIN_GAP     = 21600;  // 6h between attempts.
	const MAX_GAP     = 86400;  // Backoff cap.
	const LOCK_TTL    = 600;

	/** @var bool Set while an attempt runs, read by the shutdown safety net. */
	private static $running = false;

	/** @var bool Whether this plugin was network-active when the attempt started. */
	private static $network = false;

	public static function init() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'cron' ) );
		add_action( 'admin_init', array( __CLASS__, 'admin_init' ), 20 );
		add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'notice' ) );

		if ( ! self::done() && ! wp_next_scheduled( self::CRON_HOOK ) && ! wp_installing() ) {
			$state = self::state();
			wp_schedule_single_event( max( time() + 60, (int) $state['next_try'] ), self::CRON_HOOK );
		}
	}

	/** Clear the cron event (deactivation). */
	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
	}

	/* ---------------- state ---------------- */

	public static function state() {
		$s = get_site_option( self::STATE, array() );
		return wp_parse_args(
			is_array( $s ) ? $s : array(),
			array(
				'attempts' => 0,
				'last_try' => 0,
				'next_try' => 0,
				'error'    => '',
				'done'     => 0,
				'log'      => array(),
			)
		);
	}

	private static function save( array $s ) {
		update_site_option( self::STATE, $s );
	}

	public static function target_active() {
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return is_plugin_active( self::TARGET ) || ( is_multisite() && is_plugin_active_for_network( self::TARGET ) );
	}

	public static function done() {
		return self::target_active();
	}

	private static function file_mods_blocked() {
		return defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS;
	}

	/* ---------------- triggers ---------------- */

	public static function admin_init() {
		if ( wp_doing_ajax() || self::done() || self::file_mods_blocked() ) {
			return;
		}
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'install_plugins' ) || ! current_user_can( 'activate_plugins' ) ) {
			return;
		}
		self::maybe_run( 'admin' );
	}

	public static function cron() {
		if ( self::done() ) {
			return;
		}
		if ( self::file_mods_blocked() ) {
			return;
		}
		self::maybe_run( 'cron' );
		if ( ! self::done() ) {
			$state = self::state();
			wp_clear_scheduled_hook( self::CRON_HOOK );
			wp_schedule_single_event( max( time() + 60, (int) $state['next_try'] ), self::CRON_HOOK );
		}
	}

	/**
	 * One attempt, if due and not locked.
	 *
	 * @param string $via admin|cron|cli.
	 * @return bool True when Site Login Guard is active afterwards.
	 */
	public static function maybe_run( $via = 'admin' ) {
		$state = self::state();
		if ( time() < (int) $state['next_try'] ) {
			return false;
		}
		if ( get_site_transient( self::LOCK ) ) {
			return false;
		}
		set_site_transient( self::LOCK, time(), self::LOCK_TTL );

		$state['attempts'] = (int) $state['attempts'] + 1;
		$state['last_try'] = time();
		// Book the next slot before working, so a request that dies still respects the gap.
		$state['next_try'] = time() + self::gap( $state['attempts'] );
		self::save( $state );

		$result = self::run();

		$state = self::state();
		if ( true === $result ) {
			$state['error']    = '';
			$state['done']     = time();
			$state['next_try'] = 0;
			self::record( $state, 'ok', sprintf( 'Site Login Guard installed and active (via %s).', $via ) );
		} else {
			$state['error'] = trim( html_entity_decode( wp_strip_all_tags( $result->get_error_message() ), ENT_QUOTES, 'UTF-8' ) );
			self::record( $state, 'error', sprintf( '%s (via %s)', $state['error'], $via ) );
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator-visible failure log.
			error_log( 'SiteGuard bridge: ' . $state['error'] );
		}
		self::save( $state );
		delete_site_transient( self::LOCK );
		return true === $result;
	}

	private static function gap( $attempts ) {
		return (int) min( self::MAX_GAP, self::MIN_GAP * pow( 2, max( 0, $attempts - 1 ) ) );
	}

	private static function record( array &$state, $type, $msg ) {
		$state['log'][] = array( 't' => time(), 'type' => $type, 'msg' => $msg );
		$state['log']   = array_slice( $state['log'], -10 );
	}

	/* ---------------- the work ---------------- */

	/** @return true|WP_Error */
	private static function run() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

		$self          = plugin_basename( SITEGUARD_FILE );
		self::$network = is_multisite() && is_plugin_active_for_network( $self );
		$file          = WP_PLUGIN_DIR . '/' . self::TARGET;

		if ( ! file_exists( $file ) ) {
			if ( 'direct' !== get_filesystem_method( array(), WP_PLUGIN_DIR ) ) {
				return new WP_Error( 'siteguard_bridge_fs', __( 'WordPress cannot write to the plugins folder without FTP credentials.', 'siteguard-security' ) );
			}
			$package = self::package_url();
			if ( is_wp_error( $package ) ) {
				return $package;
			}
			$installed = self::install( $package );
			if ( is_wp_error( $installed ) ) {
				return $installed;
			}
			if ( ! file_exists( $file ) ) {
				return new WP_Error( 'siteguard_bridge_missing', __( 'The downloaded package did not contain site-login-guard/site-login-guard.php.', 'siteguard-security' ) );
			}
		}

		$data = get_plugin_data( $file, false, false );
		if ( empty( $data['Name'] ) || version_compare( (string) $data['Version'], '2.0.0', '<' ) ) {
			return new WP_Error( 'siteguard_bridge_invalid', __( 'The installed Site Login Guard package is not valid.', 'siteguard-security' ) );
		}

		self::$running = true;
		register_shutdown_function( array( __CLASS__, 'safety_net' ) );

		// Not silent: its activation hook migrates the data and deactivates this plugin.
		$activated = activate_plugin( self::TARGET, '', self::$network, false );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'active_plugins', 'options' );

		if ( is_wp_error( $activated ) || ! self::target_active() ) {
			self::keep_old_active();
			self::$running = false;
			return is_wp_error( $activated ) ? $activated : new WP_Error( 'siteguard_bridge_inactive', __( 'Site Login Guard was installed but could not be activated.', 'siteguard-security' ) );
		}
		self::$running = false;
		return true;
	}

	/**
	 * Package URL: filter, else the newest GitHub release asset site-login-guard-<ver>-github.zip.
	 *
	 * @return string|WP_Error
	 */
	public static function package_url() {
		$url = apply_filters( 'siteguard_bridge_package_url', null );
		if ( is_string( $url ) && '' !== $url ) {
			return $url;
		}
		$res = wp_remote_get(
			'https://api.github.com/repos/' . SiteGuard_Updater::repo() . '/releases?per_page=20',
			array(
				'timeout' => 15,
				'headers' => SiteGuard_Updater::request_headers(),
			)
		);
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( 200 !== $code ) {
			/* translators: %d HTTP status */
			return new WP_Error( 'siteguard_bridge_api', sprintf( __( 'GitHub returned HTTP %d while looking for Site Login Guard.', 'siteguard-security' ), $code ) );
		}
		$releases = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		$best     = null;
		foreach ( is_array( $releases ) ? $releases : array() as $r ) {
			if ( ! is_array( $r ) || ! empty( $r['draft'] ) || ! empty( $r['prerelease'] ) ) {
				continue;
			}
			foreach ( ( isset( $r['assets'] ) && is_array( $r['assets'] ) ) ? $r['assets'] : array() as $a ) {
				$name = is_array( $a ) && isset( $a['name'] ) ? strtolower( (string) $a['name'] ) : '';
				if ( ! preg_match( '/^site-login-guard-(\d+(?:\.\d+)+)-github\.zip$/', $name, $m ) ) {
					continue;
				}
				if ( $best && version_compare( $m[1], $best['version'], '<=' ) ) {
					continue;
				}
				$url = '' !== SiteGuard_Updater::token() ? (string) ( $a['url'] ?? '' ) : (string) ( $a['browser_download_url'] ?? '' );
				if ( '' !== $url ) {
					$best = array(
						'version' => $m[1],
						'url'     => $url,
					);
				}
			}
		}
		if ( ! $best ) {
			return new WP_Error( 'siteguard_bridge_noasset', __( 'No Site Login Guard release (site-login-guard-<version>-github.zip) was found on GitHub yet.', 'siteguard-security' ) );
		}
		return $best['url'];
	}

	/**
	 * Install the package into wp-content/plugins/site-login-guard/ with a silent skin.
	 * GitHub asset URLs on a private repository are fetched by SiteGuard_Updater::download().
	 *
	 * @return true|WP_Error
	 */
	private static function install( $package ) {
		$skin      = new Automatic_Upgrader_Skin();
		$upgrader  = new Plugin_Upgrader( $skin );
		$keep_name = static function ( $source ) {
			// The asset unpacks to site-login-guard/; refuse anything else instead of guessing.
			if ( is_wp_error( $source ) ) {
				return $source;
			}
			if ( self::TARGET_SLUG !== basename( untrailingslashit( $source ) ) ) {
				return new WP_Error( 'siteguard_bridge_layout', __( 'The package does not unpack to a site-login-guard folder.', 'siteguard-security' ) );
			}
			return $source;
		};
		add_filter( 'upgrader_source_selection', $keep_name, 5 );
		$result = $upgrader->install( $package, array( 'overwrite_package' => true ) );
		remove_filter( 'upgrader_source_selection', $keep_name, 5 );

		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( is_wp_error( $skin->result ) ) {
			return $skin->result;
		}
		if ( true !== $result ) {
			$msgs = array_filter( array_map( 'wp_strip_all_tags', (array) $skin->get_upgrade_messages() ) );
			return new WP_Error( 'siteguard_bridge_install', $msgs ? implode( ' ', $msgs ) : __( 'Installing Site Login Guard failed.', 'siteguard-security' ) );
		}
		return true;
	}

	/** Make sure this plugin is active again (when the new one is not). */
	private static function keep_old_active() {
		$self = plugin_basename( SITEGUARD_FILE );
		if ( self::$network ) {
			$active = (array) get_site_option( 'active_sitewide_plugins', array() );
			if ( ! isset( $active[ $self ] ) ) {
				$active[ $self ] = time();
				update_site_option( 'active_sitewide_plugins', $active );
			}
			return;
		}
		$active = (array) get_option( 'active_plugins', array() );
		if ( ! in_array( $self, $active, true ) ) {
			$active[] = $self;
			sort( $active );
			update_option( 'active_plugins', $active );
		}
	}

	/** If the request dies mid-activation and neither plugin is active, put this one back. */
	public static function safety_net() {
		if ( ! self::$running ) {
			return;
		}
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'active_plugins', 'options' );
		if ( ! self::target_active() ) {
			self::keep_old_active();
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operator-visible failure log.
			error_log( 'SiteGuard bridge: request ended during activation; SiteGuard Security kept active.' );
		}
		delete_site_transient( self::LOCK );
	}

	/* ---------------- notice ---------------- */

	public static function notice() {
		if ( self::done() || ! current_user_can( 'activate_plugins' ) ) {
			return;
		}
		$state   = self::state();
		$blocked = self::file_mods_blocked();
		if ( ! $blocked && '' === $state['error'] ) {
			return;
		}
		$link = 'https://github.com/' . SiteGuard_Updater::repo() . '/releases/latest';
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'SiteGuard Security has been renamed to Site Login Guard.', 'siteguard-security' ) . '</strong> ';
		if ( $blocked ) {
			esc_html_e( 'File changes are disabled on this site (DISALLOW_FILE_MODS), so it cannot be installed automatically.', 'siteguard-security' );
		} else {
			/* translators: %s: error message */
			echo esc_html( sprintf( __( 'Automatic install failed: %s', 'siteguard-security' ), $state['error'] ) ) . ' ';
			if ( (int) $state['next_try'] > time() ) {
				/* translators: %s: human time difference, e.g. "6 hours" */
				echo esc_html( sprintf( __( 'Next automatic try in %s.', 'siteguard-security' ), human_time_diff( time(), (int) $state['next_try'] ) ) );
			}
		}
		echo '</p><p>' . esc_html__( 'SiteGuard Security stays active and keeps protecting your logins until then.', 'siteguard-security' ) . ' ';
		printf(
			/* translators: %s: link to the GitHub release */
			esc_html__( 'Manual install: download site-login-guard-<version>-github.zip from %s, upload it under Plugins → Add New → Upload Plugin and activate it; your settings and 2FA are copied over.', 'siteguard-security' ),
			'<a href="' . esc_url( $link ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'the latest release', 'siteguard-security' ) . '</a>'
		);
		echo '</p></div>';
	}
}
