<?php
/**
 * Remove all FDWP Guard data (and leftovers of the old "SiteGuard Security" plugin)
 * when the plugin is deleted from wp-admin.
 *
 * @package FDWPGuard
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Per-site cleanup.
 */
function fdwpg_uninstall_site() {
	global $wpdb;
	foreach ( array( 'fdwpg_ips', 'fdwpg_log', 'siteguard_ips', 'siteguard_log' ) as $fdwpg_table ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- dropping the plugin's own tables on uninstall.
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . $fdwpg_table ) );
	}
	foreach ( array( 'fdwpg_options', 'fdwpg_db_version', 'fdwpg_migrated', 'fdwpg_legacy_notice', 'siteguard_options', 'siteguard_db_version' ) as $fdwpg_option ) {
		delete_option( $fdwpg_option );
	}
	delete_transient( 'fdwpg_db_retry' );
	delete_transient( 'siteguard_db_retry' );
	// Short-lived per-user transients (pending authenticator keys, backup codes shown once).
	foreach ( array( 'fdwpg_pending_', 'fdwpg_backup_show_', 'sg_backup_show_' ) as $fdwpg_prefix ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prefix delete of our transients on uninstall.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_' . $fdwpg_prefix ) . '%', $wpdb->esc_like( '_transient_timeout_' . $fdwpg_prefix ) . '%' ) );
	}
	wp_clear_scheduled_hook( 'fdwpg_daily' );
	wp_clear_scheduled_hook( 'fdwpg_weekly' );
	wp_clear_scheduled_hook( 'siteguard_daily' );
}

if ( is_multisite() ) {
	$fdwpg_offset = 0;
	do {
		$fdwpg_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 100,
				'offset' => $fdwpg_offset,
			)
		);
		foreach ( $fdwpg_ids as $fdwpg_id ) {
			switch_to_blog( $fdwpg_id );
			fdwpg_uninstall_site();
			restore_current_blog();
		}
		$fdwpg_offset += 100;
	} while ( count( $fdwpg_ids ) === 100 );
} else {
	fdwpg_uninstall_site();
}

// Per-user 2FA data (shared by all sites) and network-level options.
global $wpdb;
$fdwpg_meta_keys = array(
	'_fdwpg_tfa_method',
	'_fdwpg_totp_secret',
	'_fdwpg_totp_last_step',
	'_fdwpg_backup_code',
	'_fdwpg_2fa_fails',
	'_fdwpg_user_lock',
	'_fdwpg_known_ips',
	'_sg_tfa_method',
	'_sg_totp_secret',
	'_sg_totp_pending',
	'_sg_totp_last_step',
	'_sg_backup_code',
	'_sg_2fa_fails',
);
foreach ( $fdwpg_meta_keys as $fdwpg_key ) {
	delete_metadata( 'user', 0, $fdwpg_key, '', true );
}
foreach ( array( '_fdwpg_chal_', '_sg_chal_' ) as $fdwpg_prefix ) {
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prefix delete of 2FA challenge rows on uninstall.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s", $wpdb->esc_like( $fdwpg_prefix ) . '%' ) );
}
delete_site_option( 'fdwpg_meta_migrated' );
delete_site_option( 'fdwpg_cf_ranges' );
delete_site_option( 'fdwpg_legacy_notice' );
// @fdwpg-updater-start
delete_site_option( 'fdwpg_github_token' );
delete_site_transient( 'fdwpg_update_check' );
delete_site_option( 'siteguard_github_token' );
delete_site_transient( 'siteguard_update_check' );
// @fdwpg-updater-end
