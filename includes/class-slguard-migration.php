<?php
/**
 * One-time, idempotent copy of data from the old "SiteGuard Security" plugin.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Legacy names (siteguard_* options, {prefix}siteguard_* tables, _sg_* usermeta) are copied
 * into the new slguard names. Legacy data is left in place (so a rollback still works) and is
 * removed by uninstall.php. Every step skips data that already exists under the new name,
 * so running it again never duplicates or overwrites anything.
 */
class SLGUARD_Migration {

	const SITE_FLAG = 'slguard_migrated';
	const META_FLAG = 'slguard_meta_migrated';

	/** Legacy usermeta key => new key (single value per user). */
	const META_MAP = array(
		'_sg_tfa_method'     => '_slguard_tfa_method',
		'_sg_totp_secret'    => '_slguard_totp_secret',
		'_sg_totp_last_step' => '_slguard_totp_last_step',
		'_sg_2fa_fails'      => '_slguard_2fa_fails',
	);

	/** Legacy backup-code key (one row per code) => new key. */
	const META_BACKUP = array( '_sg_backup_code', '_slguard_backup_code' );

	/** Copy options and table rows for the current site. */
	public static function migrate_site() {
		global $wpdb;
		if ( get_option( self::SITE_FLAG ) || ! SLGUARD_Install::tables_ok() ) {
			return;
		}

		$legacy = get_option( 'siteguard_options' );
		if ( is_array( $legacy ) ) {
			$current = get_option( SLGUARD_Options::KEY );
			if ( ! is_array( $current ) || $current === SLGUARD_Options::defaults() ) {
				$merged = array_merge( SLGUARD_Options::defaults(), array_intersect_key( $legacy, SLGUARD_Options::defaults() ) );
				update_option( SLGUARD_Options::KEY, $merged, true );
				SLGUARD_Options::flush();
			}
		}
		// @slguard-updater-start
		$token = get_site_option( 'siteguard_github_token' );
		if ( is_string( $token ) && '' !== $token && false === get_site_option( 'slguard_github_token' ) ) {
			update_site_option( 'slguard_github_token', $token );
		}
		// @slguard-updater-end

		$old_log = $wpdb->prefix . 'siteguard_log';
		$old_ips = $wpdb->prefix . 'siteguard_ips';
		$new_log = SLGUARD_Install::table_log();
		$new_ips = SLGUARD_Install::table_ips();

		if ( SLGUARD_Install::table_exists( $old_log ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time copy between the plugin's own tables.
			$wpdb->query(
				$wpdb->prepare(
					'INSERT INTO %i (ip, username, event, detail, url, hits, created)
					SELECT l.ip, l.username, l.event, l.detail, l.url, 1, l.created FROM %i l
					WHERE NOT EXISTS ( SELECT 1 FROM %i n WHERE n.ip = l.ip AND n.event = l.event AND n.created = l.created AND n.username = l.username )
					ORDER BY l.id ASC',
					$new_log,
					$old_log,
					$new_log
				)
			);
		}

		if ( SLGUARD_Install::table_exists( $old_ips ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time copy between the plugin's own tables.
			$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY locked_until DESC LIMIT 5000', $old_ips ) );
			foreach ( (array) $rows as $r ) {
				$key = SLGUARD_IP::counter_key( $r->ip );
				if ( '' === $key ) {
					continue;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time copy between the plugin's own tables.
				$wpdb->query(
					$wpdb->prepare(
						'INSERT IGNORE INTO %i (ip, username, user_fails, fails, lockouts, last_fail, locked_until) VALUES (%s, %s, 0, %d, %d, %d, %d)',
						$new_ips,
						$key,
						(string) $r->username,
						(int) $r->fails,
						(int) $r->lockouts,
						(int) $r->last_fail,
						(int) $r->locked_until
					)
				);
			}
		}

		update_option( self::SITE_FLAG, time(), false );
	}

	/** Copy every user's 2FA set-up (usermeta is shared by the whole network). */
	public static function migrate_usermeta() {
		global $wpdb;
		if ( get_site_option( self::META_FLAG ) ) {
			return;
		}
		foreach ( self::META_MAP as $old => $new ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time migration over all users; meta API has no "all users with key" query.
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s", $old ) );
			foreach ( (array) $rows as $r ) {
				if ( ! metadata_exists( 'user', (int) $r->user_id, $new ) ) {
					add_user_meta( (int) $r->user_id, $new, maybe_unserialize( $r->meta_value ), true );
				}
			}
		}

		list( $old, $new ) = self::META_BACKUP;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time migration over all users.
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s ORDER BY umeta_id ASC", $old ) );
		$codes = array();
		foreach ( (array) $rows as $r ) {
			$codes[ (int) $r->user_id ][] = (string) $r->meta_value;
		}
		foreach ( $codes as $user_id => $hashes ) {
			if ( metadata_exists( 'user', $user_id, $new ) ) {
				continue; // Already migrated (or regenerated under the new plugin).
			}
			foreach ( $hashes as $hash ) {
				add_user_meta( $user_id, $new, $hash ); // Same HMAC scheme: old codes keep working.
			}
		}

		update_site_option( self::META_FLAG, time() );
	}
}
