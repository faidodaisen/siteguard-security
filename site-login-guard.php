<?php
/**
 * Plugin Name:       Site Login Guard
 * Plugin URI:        https://github.com/faidodaisen/siteguard-security
 * Description:       Login protection: brute-force lockout, login logs, IP blacklist/whitelist, custom login errors, CAPTCHA (reCAPTCHA v2/v3, Cloudflare Turnstile) and two-factor authentication (authenticator app + email code).
 * Version:           2.0.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Fido Design
 * Author URI:        https://fidodesign.net
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       site-login-guard
 * Update URI:        https://github.com/faidodaisen/siteguard-security
 *
 * Emergency off switch: add  define( 'SLGUARD_DISABLE', true );  to wp-config.php
 * (the old SITEGUARD_DISABLE constant still works), or rename this plugin folder,
 * to bypass every login check.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'SLGUARD_VERSION' ) ) {
	return; // Another copy of this plugin is already loaded.
}

define( 'SLGUARD_VERSION', '2.0.0' );
define( 'SLGUARD_FILE', __FILE__ );
define( 'SLGUARD_DIR', plugin_dir_path( __FILE__ ) );
define( 'SLGUARD_URL', plugin_dir_url( __FILE__ ) );
define( 'SLGUARD_DB_VERSION', '3' );

require_once SLGUARD_DIR . 'includes/class-slguard-options.php';
require_once SLGUARD_DIR . 'includes/class-slguard-ip.php';
require_once SLGUARD_DIR . 'includes/class-slguard-install.php';
require_once SLGUARD_DIR . 'includes/class-slguard-migration.php';
require_once SLGUARD_DIR . 'includes/class-slguard-bruteforce.php';
require_once SLGUARD_DIR . 'includes/class-slguard-captcha.php';
require_once SLGUARD_DIR . 'includes/class-slguard-totp.php';
require_once SLGUARD_DIR . 'includes/class-slguard-twofactor.php';
require_once SLGUARD_DIR . 'includes/class-slguard-hardening.php';
require_once SLGUARD_DIR . 'includes/class-slguard-privacy.php';
// @slguard-updater-start
if ( file_exists( SLGUARD_DIR . 'includes/class-slguard-updater.php' ) ) {
	require_once SLGUARD_DIR . 'includes/class-slguard-updater.php';
}
// @slguard-updater-end

register_activation_hook( __FILE__, array( 'SLGUARD_Install', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'SLGUARD_Install', 'deactivate' ) );

add_action( 'plugins_loaded', 'slguard_boot' );

/**
 * True when the emergency kill switch is set (new or legacy constant).
 *
 * @return bool
 */
function slguard_disabled() {
	return ( defined( 'SLGUARD_DISABLE' ) && SLGUARD_DISABLE ) || ( defined( 'SITEGUARD_DISABLE' ) && SITEGUARD_DISABLE );
}

/**
 * Boot every module.
 */
function slguard_boot() {
	SLGUARD_Options::init();
	SLGUARD_Install::init();
	SLGUARD_Privacy::init();
	// @slguard-updater-start
	if ( class_exists( 'SLGUARD_Updater' ) ) {
		SLGUARD_Updater::init();
	}
	// @slguard-updater-end

	if ( is_admin() ) {
		require_once SLGUARD_DIR . 'admin/class-slguard-admin.php';
		SLGUARD_Admin::init();
	}

	if ( slguard_disabled() ) {
		return;
	}
	if ( ! SLGUARD_Install::tables_ok() ) {
		return; // Fail open rather than fatal; the admin dashboard shows the problem.
	}

	SLGUARD_BruteForce::init();
	SLGUARD_Captcha::init();
	SLGUARD_TwoFactor::init();
	SLGUARD_Hardening::init();
}
