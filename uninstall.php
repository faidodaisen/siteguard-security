<?php
/**
 * Remove all Site Login Guard data (and leftovers of the old "SiteGuard Security" plugin)
 * when the plugin is deleted from wp-admin.
 *
 * @package SiteLoginGuard
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Per-site cleanup.
 */
function slguard_uninstall_site() {
	global $wpdb;
	foreach ( array( 'slguard_ips', 'slguard_log', 'siteguard_ips', 'siteguard_log' ) as $slguard_table ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- dropping the plugin's own tables on uninstall.
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . $slguard_table ) );
	}
	foreach ( array( 'slguard_options', 'slguard_db_version', 'slguard_migrated', 'slguard_legacy_notice', 'siteguard_options', 'siteguard_db_version' ) as $slguard_option ) {
		delete_option( $slguard_option );
	}
	delete_transient( 'slguard_db_retry' );
	delete_transient( 'siteguard_db_retry' );
	// Short-lived per-user transients (pending authenticator keys, backup codes shown once).
	foreach ( array( 'slguard_pending_', 'slguard_backup_show_', 'sg_backup_show_' ) as $slguard_prefix ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prefix delete of our transients on uninstall.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_' . $slguard_prefix ) . '%', $wpdb->esc_like( '_transient_timeout_' . $slguard_prefix ) . '%' ) );
	}
	wp_clear_scheduled_hook( 'slguard_daily' );
	wp_clear_scheduled_hook( 'slguard_weekly' );
	wp_clear_scheduled_hook( 'siteguard_daily' );
}

if ( is_multisite() ) {
	$slguard_offset = 0;
	do {
		$slguard_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 100,
				'offset' => $slguard_offset,
			)
		);
		foreach ( $slguard_ids as $slguard_id ) {
			switch_to_blog( $slguard_id );
			slguard_uninstall_site();
			restore_current_blog();
		}
		$slguard_offset += 100;
	} while ( count( $slguard_ids ) === 100 );
} else {
	slguard_uninstall_site();
}

// Per-user 2FA data (shared by all sites) and network-level options.
global $wpdb;
$slguard_meta_keys = array(
	'_slguard_tfa_method',
	'_slguard_totp_secret',
	'_slguard_totp_last_step',
	'_slguard_backup_code',
	'_slguard_2fa_fails',
	'_slguard_user_lock',
	'_slguard_known_ips',
	'_sg_tfa_method',
	'_sg_totp_secret',
	'_sg_totp_pending',
	'_sg_totp_last_step',
	'_sg_backup_code',
	'_sg_2fa_fails',
);
foreach ( $slguard_meta_keys as $slguard_key ) {
	delete_metadata( 'user', 0, $slguard_key, '', true );
}
foreach ( array( '_slguard_chal_', '_sg_chal_' ) as $slguard_prefix ) {
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prefix delete of 2FA challenge rows on uninstall.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s", $wpdb->esc_like( $slguard_prefix ) . '%' ) );
}
delete_site_option( 'slguard_meta_migrated' );
delete_site_option( 'slguard_cf_ranges' );
delete_site_option( 'slguard_legacy_notice' );
// @slguard-updater-start
delete_site_option( 'slguard_github_token' );
delete_site_transient( 'slguard_update_check' );
delete_site_option( 'siteguard_github_token' );
delete_site_transient( 'siteguard_update_check' );
// @slguard-updater-end
