<?php
/**
 * Schema, activation, cron.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Per-site tables:
 *  {prefix}slguard_ips  - live brute-force state per IP (IPv6 per /64).
 *  {prefix}slguard_log  - history of login events.
 * Multisite: every site gets its own tables + cron (created lazily on first load, or at
 * network activation / new-site creation).
 */
class SLGUARD_Install {

	const CRON_HOOK   = 'slguard_daily';
	const WEEKLY_HOOK = 'slguard_weekly';
	const LEGACY      = 'siteguard-security/siteguard-security.php';

	/**
	 * Schema state cache.
	 *
	 * @var bool|null
	 */
	private static $ok = null;

	/** Register hooks. */
	public static function init() {
		self::maybe_upgrade();
		add_action( self::CRON_HOOK, array( __CLASS__, 'prune_logs' ) );
		add_action( self::WEEKLY_HOOK, array( 'SLGUARD_IP', 'refresh_cloudflare' ) );
		add_action( 'wp_initialize_site', array( __CLASS__, 'new_site' ), 200 );
		add_action( 'admin_notices', array( __CLASS__, 'legacy_notice' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'legacy_notice' ) );
		// Self-heal the schedules (network activation, cron table wiped, migrations).
		if ( self::tables_ok() && ! wp_installing() ) {
			if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
			}
			if ( ! wp_next_scheduled( self::WEEKLY_HOOK ) ) {
				wp_schedule_event( time() + 2 * HOUR_IN_SECONDS, 'weekly', self::WEEKLY_HOOK );
			}
		}
	}

	/**
	 * IP state table.
	 *
	 * @return string
	 */
	public static function table_ips() {
		global $wpdb;
		return $wpdb->prefix . 'slguard_ips';
	}

	/**
	 * Log table.
	 *
	 * @return string
	 */
	public static function table_log() {
		global $wpdb;
		return $wpdb->prefix . 'slguard_log';
	}

	/**
	 * Activation.
	 *
	 * @param bool $network_wide Network activation.
	 */
	public static function activate( $network_wide = false ) {
		if ( is_multisite() && $network_wide ) {
			$offset = 0;
			do {
				$sites = get_sites(
					array(
						'fields' => 'ids',
						'number' => 100,
						'offset' => $offset,
					)
				);
				foreach ( $sites as $id ) {
					switch_to_blog( $id );
					self::activate_site();
					restore_current_blog();
				}
				$offset += 100;
			} while ( count( $sites ) === 100 );
		} else {
			self::activate_site();
		}
		SLGUARD_Migration::migrate_usermeta();
		self::deactivate_legacy( $network_wide );
	}

	/** Activate on the current site. */
	private static function activate_site() {
		self::create_tables();
		SLGUARD_Migration::migrate_site();
		if ( false === get_option( SLGUARD_Options::KEY ) ) {
			add_option( SLGUARD_Options::KEY, SLGUARD_Options::defaults(), '', true );
		}
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
		if ( ! wp_next_scheduled( self::WEEKLY_HOOK ) ) {
			wp_schedule_event( time() + 2 * HOUR_IN_SECONDS, 'weekly', self::WEEKLY_HOOK );
		}
	}

	/**
	 * Running the old "SiteGuard Security" plugin next to this one would ask for two codes and
	 * keep two lockout tables: switch it off and say so once.
	 *
	 * @param bool $network_wide Network activation.
	 */
	private static function deactivate_legacy( $network_wide ) {
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$network = is_multisite() && is_plugin_active_for_network( self::LEGACY );
		if ( ! $network && ! is_plugin_active( self::LEGACY ) ) {
			return;
		}
		deactivate_plugins( self::LEGACY, false, $network ); // Not silent: its own hook clears its cron.
		if ( $network || $network_wide ) {
			update_site_option( 'slguard_legacy_notice', 1 );
		} else {
			update_option( 'slguard_legacy_notice', 1, false );
		}
	}

	/** One-time notice after the legacy plugin was switched off. */
	public static function legacy_notice() {
		if ( ! current_user_can( 'activate_plugins' ) ) {
			return;
		}
		$site = (bool) get_option( 'slguard_legacy_notice' );
		$net  = is_multisite() && (bool) get_site_option( 'slguard_legacy_notice' );
		if ( ! $site && ! $net ) {
			return;
		}
		if ( $site ) {
			delete_option( 'slguard_legacy_notice' );
		}
		if ( $net ) {
			delete_site_option( 'slguard_legacy_notice' );
		}
		echo '<div class="notice notice-info is-dismissible"><p>' . esc_html__( 'Site Login Guard replaces SiteGuard Security. The old plugin was deactivated, and its settings, logs, lockouts and every user\'s two-factor set-up were copied over. You can delete SiteGuard Security from the Plugins screen.', 'site-login-guard' ) . '</p></div>';
	}

	/**
	 * New multisite site.
	 *
	 * @param WP_Site $site Site.
	 */
	public static function new_site( $site ) {
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( is_object( $site ) && isset( $site->blog_id ) && is_plugin_active_for_network( plugin_basename( SLGUARD_FILE ) ) ) {
			switch_to_blog( (int) $site->blog_id );
			self::activate_site();
			restore_current_blog();
		}
	}

	/**
	 * Deactivation.
	 *
	 * @param bool $network_wide Network deactivation.
	 */
	public static function deactivate( $network_wide = false ) {
		if ( is_multisite() && $network_wide ) {
			foreach ( get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			) as $id ) {
				switch_to_blog( $id );
				wp_clear_scheduled_hook( self::CRON_HOOK );
				wp_clear_scheduled_hook( self::WEEKLY_HOOK );
				restore_current_blog();
			}
			return;
		}
		wp_clear_scheduled_hook( self::CRON_HOOK );
		wp_clear_scheduled_hook( self::WEEKLY_HOOK );
	}

	/** Create/upgrade the schema when the stored DB version differs; migrate legacy data. */
	public static function maybe_upgrade() {
		if ( get_option( 'slguard_db_version' ) !== SLGUARD_DB_VERSION ) {
			// Throttle retries when the DB user cannot create tables.
			if ( get_transient( 'slguard_db_retry' ) ) {
				return;
			}
			if ( ! self::create_tables() ) {
				set_transient( 'slguard_db_retry', 1, 5 * MINUTE_IN_SECONDS );
				return;
			}
		}
		if ( ! get_option( SLGUARD_Migration::SITE_FLAG ) ) {
			SLGUARD_Migration::migrate_site();
		}
		if ( ! get_site_option( SLGUARD_Migration::META_FLAG ) ) {
			SLGUARD_Migration::migrate_usermeta();
		}
	}

	/**
	 * True when the schema is in place for the current site.
	 *
	 * @return bool
	 */
	public static function tables_ok() {
		if ( null === self::$ok || is_multisite() ) {
			self::$ok = get_option( 'slguard_db_version' ) === SLGUARD_DB_VERSION;
		}
		return self::$ok;
	}

	/**
	 * Create or upgrade both tables.
	 *
	 * @return bool
	 */
	public static function create_tables() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$ips     = self::table_ips();
		$log     = self::table_log();

		$suppress = $wpdb->suppress_errors( true );
		dbDelta(
			"CREATE TABLE {$ips} (
  ip varchar(64) NOT NULL,
  username varchar(190) NOT NULL DEFAULT '',
  user_fails int(10) unsigned NOT NULL DEFAULT 0,
  fails int(10) unsigned NOT NULL DEFAULT 0,
  lockouts int(10) unsigned NOT NULL DEFAULT 0,
  last_fail int(10) unsigned NOT NULL DEFAULT 0,
  locked_until int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (ip),
  KEY locked_until (locked_until)
) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$log} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip varchar(45) NOT NULL,
  username varchar(190) NOT NULL DEFAULT '',
  event varchar(20) NOT NULL,
  detail varchar(255) NOT NULL DEFAULT '',
  url varchar(255) NOT NULL DEFAULT '',
  hits int(10) unsigned NOT NULL DEFAULT 1,
  created int(10) unsigned NOT NULL,
  PRIMARY KEY  (id),
  KEY created (created),
  KEY ip_event (ip,event,created),
  KEY username (username)
) {$charset};"
		);
		$wpdb->suppress_errors( $suppress );

		$ok = self::table_exists( $ips ) && self::table_exists( $log );
		if ( $ok ) {
			update_option( 'slguard_db_version', SLGUARD_DB_VERSION, true );
			delete_transient( 'slguard_db_retry' );
		}
		self::$ok = $ok;
		return $ok;
	}

	/**
	 * Does $table exist?
	 *
	 * @param string $table Table.
	 * @return bool
	 */
	public static function table_exists( $table ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema check, must not be cached.
		return $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
	}

	/** Daily: prune old logs, cap the log size and drop stale IP rows, in bounded batches. */
	public static function prune_logs() {
		global $wpdb;
		if ( ! self::tables_ok() ) {
			return;
		}
		$log    = self::table_log();
		$days   = max( 1, (int) SLGUARD_Options::get( 'log_days' ) );
		$cutoff = time() - $days * DAY_IN_SECONDS;
		for ( $i = 0; $i < 50; $i++ ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table.
			$n = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created < %d LIMIT 5000', $log, $cutoff ) );
			if ( ! $n || $n < 5000 ) {
				break;
			}
		}

		// Hard cap on rows, so a botnet flood cannot fill the disk.
		$max = max( 1000, (int) SLGUARD_Options::get( 'log_max_rows' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table.
		$edge = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET %d', $log, $max ) );
		if ( $edge > 0 ) {
			for ( $i = 0; $i < 100; $i++ ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table.
				$n = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d LIMIT 5000', $log, $edge ) );
				if ( ! $n || $n < 5000 ) {
					break;
				}
			}
		}

		$reset = max( 1, (int) SLGUARD_Options::get( 'reset_hours' ) ) * HOUR_IN_SECONDS;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own lockout table.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE locked_until < %d AND last_fail < %d LIMIT 50000', self::table_ips(), time(), time() - max( $reset, DAY_IN_SECONDS ) ) );
	}
}
