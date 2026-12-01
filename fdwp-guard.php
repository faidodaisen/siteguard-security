<?php
/**
 * Plugin Name:       FDWP Guard
 * Plugin URI:        https://github.com/faidodaisen/siteguard-security
 * Description:       Login protection: brute-force lockout, login logs, IP blacklist/whitelist, custom login errors, CAPTCHA (reCAPTCHA v2/v3, Cloudflare Turnstile) and two-factor authentication (authenticator app + email code).
 * Version:           2.0.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Fido Design
 * Author URI:        https://fidodesign.net
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       fdwp-guard
 * Update URI:        https://github.com/faidodaisen/siteguard-security
 *
 * Emergency off switch: add  define( 'FDWPG_DISABLE', true );  to wp-config.php
 * (the old SITEGUARD_DISABLE constant still works), or rename this plugin folder,
 * to bypass every login check.
 *
 * @package FDWPGuard
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'FDWPG_VERSION' ) ) {
	return; // Another copy of this plugin is already loaded.
}

define( 'FDWPG_VERSION', '2.0.0' );
define( 'FDWPG_FILE', __FILE__ );
define( 'FDWPG_DIR', plugin_dir_path( __FILE__ ) );
define( 'FDWPG_URL', plugin_dir_url( __FILE__ ) );
define( 'FDWPG_DB_VERSION', '3' );

require_once FDWPG_DIR . 'includes/class-fdwpg-options.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-ip.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-install.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-migration.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-bruteforce.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-captcha.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-totp.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-twofactor.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-hardening.php';
require_once FDWPG_DIR . 'includes/class-fdwpg-privacy.php';
// @fdwpg-updater-start
if ( file_exists( FDWPG_DIR . 'includes/class-fdwpg-updater.php' ) ) {
	require_once FDWPG_DIR . 'includes/class-fdwpg-updater.php';
}
// @fdwpg-updater-end

register_activation_hook( __FILE__, array( 'FDWPG_Install', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'FDWPG_Install', 'deactivate' ) );

add_action( 'plugins_loaded', 'fdwpg_boot' );

/**
 * True when the emergency kill switch is set (new or legacy constant).
 *
 * @return bool
 */
function fdwpg_disabled() {
	return ( defined( 'FDWPG_DISABLE' ) && FDWPG_DISABLE ) || ( defined( 'SITEGUARD_DISABLE' ) && SITEGUARD_DISABLE );
}

/**
 * Boot every module.
 */
function fdwpg_boot() {
	FDWPG_Options::init();
	FDWPG_Install::init();
	FDWPG_Privacy::init();
	// @fdwpg-updater-start
	if ( class_exists( 'FDWPG_Updater' ) ) {
		FDWPG_Updater::init();
	}
	// @fdwpg-updater-end

	if ( is_admin() ) {
		require_once FDWPG_DIR . 'admin/class-fdwpg-admin.php';
		FDWPG_Admin::init();
	}

	if ( fdwpg_disabled() ) {
		return;
	}
	if ( ! FDWPG_Install::tables_ok() ) {
		return; // Fail open rather than fatal; the admin dashboard shows the problem.
	}

	FDWPG_BruteForce::init();
	FDWPG_Captcha::init();
	FDWPG_TwoFactor::init();
	FDWPG_Hardening::init();
}
