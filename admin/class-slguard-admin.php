<?php
/**
 * Admin screens.
 *
 * @package SiteLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Admin screens: Dashboard, Brute Force, IP Lists, Messages, CAPTCHA, Two-Factor, Logs (+ Updates on the GitHub build).
 */
class SLGUARD_Admin {

	const SLUG = 'site-login-guard';
	const CAP  = 'manage_options';

	/** Register hooks. */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_post_slguard_save', array( __CLASS__, 'save' ) );
		add_action( 'admin_post_slguard_action', array( __CLASS__, 'action' ) );
		add_action( 'admin_post_slguard_export', array( __CLASS__, 'export' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( SLGUARD_FILE ), array( __CLASS__, 'links' ) );
		add_action( 'admin_notices', array( __CLASS__, 'conflict_notice' ) );
		add_action( 'admin_post_slguard_fix_ip', array( __CLASS__, 'fix_ip' ) );
		add_action( 'admin_notices', array( __CLASS__, 'ip_notice' ) );
	}

	/**
	 * Tags and attributes allowed in the HTML snippets this class builds (forms, inputs, links).
	 *
	 * @return array
	 */
	public static function allowed_html() {
		$common = array(
			'class'            => true,
			'id'               => true,
			'style'            => true,
			'aria-label'       => true,
			'aria-describedby' => true,
			'aria-current'     => true,
			'hidden'           => true,
		);
		return array(
			'div'      => $common,
			'p'        => $common,
			'span'     => $common,
			'strong'   => $common,
			'b'        => $common,
			'em'       => $common,
			'code'     => $common,
			'br'       => array(),
			'label'    => $common + array( 'for' => true ),
			'a'        => $common + array(
				'href'   => true,
				'target' => true,
				'rel'    => true,
			),
			'form'     => $common + array(
				'method'             => true,
				'action'             => true,
				'data-slguard-confirm'  => true,
				'data-slguard-confirm-ok' => true,
			),
			'input'    => $common + array(
				'type'         => true,
				'name'         => true,
				'value'        => true,
				'checked'      => true,
				'min'          => true,
				'max'          => true,
				'step'         => true,
				'size'         => true,
				'placeholder'  => true,
				'autocomplete' => true,
				'required'     => true,
			),
			'button'   => $common + array(
				'type'  => true,
				'name'  => true,
				'value' => true,
			),
			'select'   => $common + array( 'name' => true ),
			'option'   => array(
				'value'    => true,
				'selected' => true,
			),
			'textarea' => $common + array(
				'name'        => true,
				'rows'        => true,
				'cols'        => true,
				'placeholder' => true,
			),
		);
	}

	/**
	 * Echo an HTML snippet built by this class, filtered through the allow-list.
	 *
	 * @param string $html HTML.
	 */
	private static function out( $html ) {
		echo wp_kses( $html, self::allowed_html() );
	}

	/**
	 * Admin assets on our screen.
	 *
	 * @param string $hook Hook suffix.
	 */
	public static function assets( $hook ) {
		if ( 'toplevel_page_' . self::SLUG !== $hook ) {
			return;
		}
		wp_enqueue_style( 'slguard-admin', SLGUARD_URL . 'assets/css/slguard-admin.css', array(), SLGUARD_VERSION );
		wp_enqueue_script( 'slguard-admin', SLGUARD_URL . 'assets/js/slguard-admin.js', array(), SLGUARD_VERSION, true );
		wp_add_inline_script(
			'slguard-admin',
			'window.slguardAdmin = ' . wp_json_encode(
				array(
					'cancel'  => __( 'Cancel', 'site-login-guard' ),
					'confirm' => __( 'Yes, continue', 'site-login-guard' ),
				)
			) . ';',
			'before'
		);
	}

	/** Site-wide warning when ip_method still reads a proxy's address (our screens render their own). */
	public static function ip_notice() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && false !== strpos( (string) $screen->id, self::SLUG ) ) {
			return;
		}
		self::out( self::ip_warning() );
	}

	/**
	 * Yellow notice with a one-click fix, or '' when the IP setting is fine.
	 *
	 * @return string
	 */
	public static function ip_warning() {
		$m = SLGUARD_IP::misconfiguration();
		if ( ! $m ) {
			return '';
		}
		$cf = 'HTTP_CF_CONNECTING_IP' === $m['method'];
		if ( $cf ) {
			/* translators: 1: Cloudflare edge IP, 2: visitor's real IP. */
			$text   = __( 'This site is behind Cloudflare, but Site Login Guard is reading the Cloudflare IP (%1$s) instead of the visitor\'s real IP (%2$s). Brute-force lockouts then block a Cloudflare edge shared by many real visitors, and Login Logs and IP lists record the wrong address.', 'site-login-guard' );
			$button = __( 'Use CF-Connecting-IP', 'site-login-guard' );
		} else {
			/* translators: 1: proxy IP, 2: visitor's real IP. */
			$text   = __( 'This site is behind a proxy or load balancer, but Site Login Guard is reading the proxy IP (%1$s) instead of the visitor\'s real IP (%2$s). Brute-force lockouts then block every visitor behind that proxy, and Login Logs and IP lists record the wrong address.', 'site-login-guard' );
			$button = __( 'Use X-Forwarded-For', 'site-login-guard' );
		}
		$out  = '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Site Login Guard:', 'site-login-guard' ) . '</strong> ' . esc_html( sprintf( $text, $m['peer'], $m['client'] ) ) . '</p>';
		$out .= '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="slguard-notice-form">';
		$out .= '<input type="hidden" name="action" value="slguard_fix_ip"><input type="hidden" name="method" value="' . esc_attr( $m['method'] ) . '">';
		$out .= wp_nonce_field( 'slguard_fix_ip', '_wpnonce', true, false );
		$out .= '<button type="submit" class="button button-primary">' . esc_html( $button ) . '</button> ';
		$out .= '<a href="' . esc_url( self::url( 'bruteforce' ) ) . '">' . esc_html__( 'Open IP detection settings', 'site-login-guard' ) . '</a>';
		$out .= '</form></div>';
		return $out;
	}

	/**
	 * Other plugins that also run a login 2FA / lockout step.
	 *
	 * @return string[]
	 */
	public static function conflicts() {
		$found = array();
		$map   = array(
			'SiteGuard_TwoFactor'  => __( 'SiteGuard Security (the old version of this plugin)', 'site-login-guard' ),
			'Two_Factor_Core'      => 'Two Factor',
			'wordfence'            => __( 'Wordfence (if its 2FA / login security is on)', 'site-login-guard' ),
			'LOGINIZER_VERSION'    => 'Loginizer',
			'Limit_Login_Attempts' => 'Limit Login Attempts Reloaded',
			'WP_2FA\\WP2FA'        => 'WP 2FA',
			'ITSEC_Core'           => 'Solid Security / iThemes Security',
			'AIO_WP_Security'      => 'All In One WP Security',
			'MiniOrange_2_Factor'  => 'miniOrange 2FA',
		);
		foreach ( $map as $symbol => $name ) {
			if ( class_exists( $symbol ) || defined( $symbol ) ) {
				$found[] = $name;
			}
		}
		return $found;
	}

	/** Conflict warning on Plugins and our screen. */
	public static function conflict_notice() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || ( 'plugins' !== $screen->id && false === strpos( (string) $screen->id, self::SLUG ) ) ) {
			return;
		}
		$c = self::conflicts();
		if ( $c ) {
			/* translators: %s: comma-separated plugin names. */
			$msg = sprintf( __( 'Another login-security plugin is active (%s). Running two lockout/2FA systems at once causes double prompts or lockouts. Turn off the overlapping feature in one of them.', 'site-login-guard' ), implode( ', ', $c ) );
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Site Login Guard:', 'site-login-guard' ) . '</strong> ' . esc_html( $msg ) . '</p></div>';
		}
	}

	/**
	 * Tabs.
	 *
	 * @return array<string,string>
	 */
	public static function tabs() {
		$tabs = array(
			'dashboard'  => __( 'Dashboard', 'site-login-guard' ),
			'bruteforce' => __( 'Brute Force', 'site-login-guard' ),
			'iplists'    => __( 'IP Lists', 'site-login-guard' ),
			'messages'   => __( 'Messages', 'site-login-guard' ),
			'captcha'    => __( 'CAPTCHA', 'site-login-guard' ),
			'twofactor'  => __( 'Two-Factor', 'site-login-guard' ),
			'logs'       => __( 'Login Logs', 'site-login-guard' ),
		);
		// @slguard-updater-start
		if ( class_exists( 'SLGUARD_Updater' ) ) {
			$tabs['updates'] = __( 'Updates', 'site-login-guard' );
		}
		// @slguard-updater-end
		return $tabs;
	}

	/** Menu. */
	public static function menu() {
		add_menu_page( __( 'Site Login Guard', 'site-login-guard' ), __( 'Site Login Guard', 'site-login-guard' ), self::CAP, self::SLUG, array( __CLASS__, 'page' ), 'dashicons-shield', 80 );
	}

	/**
	 * Settings link on Plugins.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::SLUG ) ) . '">' . esc_html__( 'Settings', 'site-login-guard' ) . '</a>' );
		return $links;
	}

	/**
	 * Tab URL.
	 *
	 * @param string $tab  Tab.
	 * @param array  $args Extra args.
	 * @return string
	 */
	private static function url( $tab, $args = array() ) {
		return add_query_arg(
			array_merge(
				array(
					'page' => self::SLUG,
					'tab'  => $tab,
				),
				$args
			),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * A POST form with one button for a state-changing action (nonce + capability checked in action()).
	 *
	 * @param string $do      Action.
	 * @param string $label   Button text.
	 * @param array  $args    Extra hidden fields.
	 * @param string $class   Button class.
	 * @param string $confirm Confirmation question ('' = none).
	 * @return string
	 */
	private static function action_form( $do, $label, $args = array(), $class = 'button', $confirm = '' ) {
		$h = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="slguard-inline-form"' . ( '' !== $confirm ? ' data-slguard-confirm="' . esc_attr( $confirm ) . '"' : '' ) . '>';
		$h .= '<input type="hidden" name="action" value="slguard_action"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		foreach ( $args as $k => $v ) {
			$h .= '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">';
		}
		$h .= wp_nonce_field( 'slguard_action', '_wpnonce', true, false );
		$h .= '<button type="submit" class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
		return $h;
	}

	/* ---------------- page ---------------- */

	/** Settings page. */
	public static function page() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		$tabs = self::tabs();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only tab switch.
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'dashboard';
		if ( ! isset( $tabs[ $tab ] ) ) {
			$tab = 'dashboard';
		}
		?>
		<div class="wrap slguard-wrap">
			<h1><span class="dashicons dashicons-shield slguard-title-icon" aria-hidden="true"></span><?php esc_html_e( 'Site Login Guard', 'site-login-guard' ); ?></h1>
			<?php self::notices(); ?>
			<?php self::out( self::ip_warning() ); ?>
			<nav class="nav-tab-wrapper" aria-label="<?php esc_attr_e( 'Site Login Guard sections', 'site-login-guard' ); ?>">
				<?php foreach ( $tabs as $k => $label ) : ?>
					<a href="<?php echo esc_url( self::url( $k ) ); ?>" class="nav-tab<?php echo $tab === $k ? ' nav-tab-active' : ''; ?>"<?php echo $tab === $k ? ' aria-current="page"' : ''; ?>><?php echo esc_html( $label ); ?></a>
				<?php endforeach; ?>
			</nav>
			<?php
			if ( 'updates' !== $tab && ! SLGUARD_Install::tables_ok() ) {
				echo '<div class="notice notice-error"><p>' . esc_html__( 'Site Login Guard could not create its database tables, so login protection is currently OFF. The database user needs CREATE TABLE permission.', 'site-login-guard' ) . ' ';
				self::out( self::action_form( 'repair', __( 'Try again', 'site-login-guard' ) ) );
				echo '</p></div>';
				if ( 'dashboard' === $tab || 'logs' === $tab ) {
					echo '</div>';
					return;
				}
			}
			if ( slguard_disabled() ) {
				echo '<div class="notice notice-warning"><p>' . esc_html__( 'SLGUARD_DISABLE (or the old SITEGUARD_DISABLE) is set in wp-config.php: all login protection is OFF.', 'site-login-guard' ) . '</p></div>';
			}
			$method = 'tab_' . $tab;
			self::$method();
			?>
		</div>
		<?php
	}

	/** Result notices after redirects. */
	private static function notices() {
		$map = array(
			'saved'       => array( 'success', __( 'Settings saved.', 'site-login-guard' ) ),
			'pruned'      => array( 'success', __( 'Cleanup finished.', 'site-login-guard' ) ),
			'unlocked'    => array( 'success', __( 'IP unlocked.', 'site-login-guard' ) ),
			'unlockall'   => array( 'success', __( 'All lockouts cleared.', 'site-login-guard' ) ),
			'cleared'     => array( 'success', __( 'Logs cleared.', 'site-login-guard' ) ),
			'blacklisted' => array( 'success', __( 'IP added to blacklist.', 'site-login-guard' ) ),
			// @slguard-updater-start
			'checked'     => array( 'success', __( 'Checked GitHub for updates.', 'site-login-guard' ) ),
			'token'       => array( 'success', __( 'Update token saved.', 'site-login-guard' ) ),
			// @slguard-updater-end
			'ipfixed'     => array( 'success', __( 'IP detection updated. Site Login Guard now records the visitor\'s real IP. Lockouts recorded earlier against the proxy IP expire on their own, or use Unlock all below.', 'site-login-guard' ) ),
			'ipnochange'  => array( 'warning', __( 'IP detection was not changed: this request no longer shows the proxy problem. Check the Brute Force tab.', 'site-login-guard' ) ),
			'selfblock'   => array( 'error', __( 'Your own IP is in the blacklist. It was saved, but add your IP to the whitelist or you will be locked out on next login.', 'site-login-guard' ) ),
		);
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only message key.
		$k = isset( $_GET['slguard_msg'] ) ? sanitize_key( wp_unslash( $_GET['slguard_msg'] ) ) : '';
		if ( isset( $map[ $k ] ) ) {
			printf( '<div class="notice notice-%s is-dismissible"><p>%s</p></div>', esc_attr( $map[ $k ][0] ), esc_html( $map[ $k ][1] ) );
		}
	}

	/**
	 * Open a settings form.
	 *
	 * @param string $tab Tab.
	 */
	private static function form_open( $tab ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="slguard_save"><input type="hidden" name="tab" value="' . esc_attr( $tab ) . '">';
		wp_nonce_field( 'slguard_save_' . $tab );
		echo '<table class="form-table" role="presentation">';
	}

	/** Close a settings form. */
	private static function form_close() {
		echo '</table>';
		submit_button();
		echo '</form>';
	}

	/**
	 * One settings row.
	 *
	 * @param string $label Label.
	 * @param string $html  Field HTML (built with esc_* helpers; filtered again here).
	 * @param string $desc  Description (may contain simple HTML).
	 */
	private static function row( $label, $html, $desc = '' ) {
		echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>';
		self::out( $html );
		if ( $desc ) {
			echo '<p class="description">' . wp_kses_post( $desc ) . '</p>';
		}
		echo '</td></tr>';
	}

	/**
	 * Checkbox.
	 *
	 * @param string $key   Option.
	 * @param string $label Label.
	 * @return string
	 */
	private static function checkbox( $key, $label ) {
		return '<label><input type="checkbox" name="slguard[' . esc_attr( $key ) . ']" value="1" ' . checked( SLGUARD_Options::get( $key ), 1, false ) . '> ' . esc_html( $label ) . '</label>';
	}

	/**
	 * Number input.
	 *
	 * @param string $key    Option.
	 * @param int    $min    Min.
	 * @param int    $max    Max.
	 * @param string $suffix Suffix.
	 * @param string $step   Step.
	 * @return string
	 */
	private static function number( $key, $min = 1, $max = 100000, $suffix = '', $step = '1' ) {
		return '<input type="number" class="small-text" name="slguard[' . esc_attr( $key ) . ']" value="' . esc_attr( SLGUARD_Options::get( $key ) ) . '" min="' . esc_attr( $min ) . '" max="' . esc_attr( $max ) . '" step="' . esc_attr( $step ) . '"> ' . esc_html( $suffix );
	}

	/**
	 * Text input.
	 *
	 * @param string $key   Option.
	 * @param string $class Class.
	 * @param string $type  Type.
	 * @return string
	 */
	private static function text( $key, $class = 'regular-text', $type = 'text' ) {
		return '<input type="' . esc_attr( $type ) . '" class="' . esc_attr( $class ) . '" name="slguard[' . esc_attr( $key ) . ']" value="' . esc_attr( SLGUARD_Options::get( $key ) ) . '" autocomplete="off">';
	}

	/**
	 * Select.
	 *
	 * @param string $key     Option.
	 * @param array  $choices value => label.
	 * @return string
	 */
	private static function select( $key, array $choices ) {
		$sel = '<select name="slguard[' . esc_attr( $key ) . ']">';
		foreach ( $choices as $k => $l ) {
			$sel .= '<option value="' . esc_attr( $k ) . '" ' . selected( (string) SLGUARD_Options::get( $key ), (string) $k, false ) . '>' . esc_html( $l ) . '</option>';
		}
		return $sel . '</select>';
	}

	/**
	 * Status pill (text is escaped here, pass plain text).
	 *
	 * @param bool   $on      State.
	 * @param string $txt_on  Text when on.
	 * @param string $txt_off Text when off.
	 * @return string
	 */
	private static function pill( $on, $txt_on = '', $txt_off = '' ) {
		$txt_on  = '' !== $txt_on ? $txt_on : __( 'On', 'site-login-guard' );
		$txt_off = '' !== $txt_off ? $txt_off : __( 'Off', 'site-login-guard' );
		return '<span class="slguard-pill ' . ( $on ? 'slguard-ok' : 'slguard-warn' ) . '">' . esc_html( $on ? $txt_on : $txt_off ) . '</span>';
	}

	/**
	 * Translated log event labels.
	 *
	 * @return array<string,string>
	 */
	public static function event_labels() {
		return array(
			''             => __( 'All events', 'site-login-guard' ),
			'success'      => __( 'Success', 'site-login-guard' ),
			'failed'       => __( 'Failed', 'site-login-guard' ),
			'lockout'      => __( 'Lockout', 'site-login-guard' ),
			'user_lock'    => __( 'Account locked', 'site-login-guard' ),
			'blocked'      => __( 'Blocked', 'site-login-guard' ),
			'captcha_fail' => __( 'CAPTCHA failed', 'site-login-guard' ),
			'2fa_fail'     => __( '2FA failed', 'site-login-guard' ),
			'backup_code'  => __( 'Backup code used', 'site-login-guard' ),
			'2fa_reset'    => __( '2FA reset', 'site-login-guard' ),
			'2fa_enrolled' => __( '2FA set up at login', 'site-login-guard' ),
			'challenge'    => __( '2FA challenge', 'site-login-guard' ),
			'email_fail'   => __( 'Email failed', 'site-login-guard' ),
			'captcha_error' => __( 'CAPTCHA error', 'site-login-guard' ),
		);
	}

	/* ---------------- tabs ---------------- */

	/** Dashboard tab. */
	private static function tab_dashboard() {
		global $wpdb;
		$log = SLGUARD_Install::table_log();
		$ips = SLGUARD_Install::table_ips();
		$day = time() - DAY_IN_SECONDS;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live figures from the plugin's own tables.
		$fail = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(SUM(hits),0) FROM %i WHERE event IN ('failed','2fa_fail') AND created > %d", $log, $day ) );
		$ok   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE event = 'success' AND created > %d", $log, $day ) );
		$lock = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE event = 'lockout' AND created > %d", $log, $day ) );
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE locked_until > %d ORDER BY locked_until DESC LIMIT 200', $ips, time() ) );
		$nlck = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE locked_until > %d', $ips, time() ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$o       = SLGUARD_Options::all();
		$me      = SLGUARD_IP::current();
		$peer    = SLGUARD_IP::peer();
		$methods = SLGUARD_IP::method_labels();
		$provs   = SLGUARD_Captcha::providers();
		?>
		<div class="slguard-cards">
			<div class="slguard-card"><b><?php echo (int) $fail; ?></b><?php esc_html_e( 'Failed logins (24h)', 'site-login-guard' ); ?></div>
			<div class="slguard-card"><b><?php echo (int) $ok; ?></b><?php esc_html_e( 'Successful logins (24h)', 'site-login-guard' ); ?></div>
			<div class="slguard-card"><b><?php echo (int) $lock; ?></b><?php esc_html_e( 'Lockouts (24h)', 'site-login-guard' ); ?></div>
			<div class="slguard-card"><b><?php echo (int) $nlck; ?></b><?php esc_html_e( 'IPs locked right now', 'site-login-guard' ); ?></div>
		</div>
		<table class="widefat striped slguard-narrow">
			<tbody>
				<tr><td><?php esc_html_e( 'Your IP', 'site-login-guard' ); ?></td><td><code><?php echo esc_html( $me ); ?></code>
					<?php
					if ( SLGUARD_IP::is_whitelisted( $me ) ) {
						echo ' <span class="slguard-pill slguard-ok">' . esc_html__( 'whitelisted', 'site-login-guard' ) . '</span>';
					}
					if ( SLGUARD_IP::misconfiguration() ) {
						echo ' <span class="slguard-pill slguard-warn">' . esc_html__( 'proxy IP, see warning above', 'site-login-guard' ) . '</span>';
					}
					/* translators: %s: IP detection method. */
					echo ' <span class="description">(' . esc_html( sprintf( __( 'detected via %s', 'site-login-guard' ), $methods[ $o['ip_method'] ] ?? $o['ip_method'] ) ) . ')</span>';
					if ( '' !== $peer && $peer !== $me ) {
						echo '<br><span class="description">' . esc_html__( 'Connection from', 'site-login-guard' ) . ' <code>' . esc_html( $peer ) . '</code> (REMOTE_ADDR' . ( SLGUARD_IP::in_list( $peer, SLGUARD_IP::cloudflare_ranges() ) ? ', Cloudflare' : '' ) . ')</span>';
					}
					?>
				</td></tr>
				<tr><td><?php esc_html_e( 'Brute-force protection', 'site-login-guard' ); ?></td><td>
					<?php
					self::out( self::pill( (bool) $o['bf_enabled'] ) );
					/* translators: 1: max retries, 2: lockout minutes, 3: lockouts before extended lockout, 4: extended lockout hours. */
					echo ' ' . esc_html( sprintf( __( '%1$d tries → %2$d min lockout; %3$d lockouts → %4$d h', 'site-login-guard' ), $o['max_retries'], $o['lockout_minutes'], $o['max_lockouts'], $o['extended_hours'] ) );
					?>
				</td></tr>
				<tr><td><?php esc_html_e( 'Per-account throttle', 'site-login-guard' ); ?></td><td>
					<?php
					self::out( self::pill( (bool) $o['user_lock_enabled'] ) );
					/* translators: 1: failures, 2: minutes. */
					echo ' ' . esc_html( sprintf( __( '%1$d failures from any IP within an hour → account locked %2$d min (not for known IPs)', 'site-login-guard' ), $o['user_max_fails'], $o['user_lock_minutes'] ) );
					?>
				</td></tr>
				<tr><td><?php esc_html_e( 'CAPTCHA', 'site-login-guard' ); ?></td><td><?php self::out( self::pill( SLGUARD_Captcha::active(), $provs[ $o['captcha_provider'] ] ?? '' ) ); ?></td></tr>
				<tr><td><?php esc_html_e( 'Two-factor', 'site-login-guard' ); ?></td><td>
					<?php
					self::out( self::pill( (bool) $o['tfa_enabled'] ) );
					if ( $o['tfa_force_roles'] ) {
						/* translators: %s: comma-separated role names. */
						echo ' ' . esc_html( sprintf( __( 'Required for: %s', 'site-login-guard' ), implode( ', ', (array) $o['tfa_force_roles'] ) ) );
					}
					?>
				</td></tr>
				<tr><td><?php esc_html_e( 'Daily cleanup', 'site-login-guard' ); ?></td><td>
					<?php
					$next = wp_next_scheduled( SLGUARD_Install::CRON_HOOK );
					/* translators: %s: date and time of the next run. */
					self::out( $next ? self::pill( true, sprintf( __( 'Next run %s', 'site-login-guard' ), wp_date( 'Y-m-d H:i', $next ) ) ) : self::pill( false, '', __( 'Not scheduled', 'site-login-guard' ) ) );
					if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
						echo ' <span class="description">' . esc_html__( 'WP-Cron is disabled: make sure the server runs wp-cron.php on a schedule.', 'site-login-guard' ) . '</span>';
					}
					echo ' ';
					self::out( self::action_form( 'prune', __( 'Run now', 'site-login-guard' ), array(), 'slguard-link-button' ) );
					?>
				</td></tr>
				<tr><td><?php esc_html_e( 'Emergency off switch', 'site-login-guard' ); ?></td><td><code>define( 'SLGUARD_DISABLE', true );</code> <?php esc_html_e( 'in wp-config.php', 'site-login-guard' ); ?></td></tr>
			</tbody>
		</table>

		<h2><?php esc_html_e( 'Currently locked IPs', 'site-login-guard' ); ?></h2>
		<?php if ( ! $rows ) : ?>
			<p><?php esc_html_e( 'No IP is locked out.', 'site-login-guard' ); ?></p>
		<?php else : ?>
			<p><?php self::out( self::action_form( 'unlockall', __( 'Unlock all', 'site-login-guard' ), array(), 'button', __( 'Unlock every IP that is locked out right now?', 'site-login-guard' ) ) ); ?></p>
			<table class="widefat striped">
				<thead><tr><th><?php esc_html_e( 'IP', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Last username', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Lockouts', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Unlocks in', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Actions', 'site-login-guard' ); ?></th></tr></thead>
				<tbody>
				<?php foreach ( $rows as $r ) : ?>
					<tr>
						<td><code><?php echo esc_html( $r->ip ); ?></code></td>
						<td><?php echo esc_html( $r->username ); ?></td>
						<td><?php echo (int) $r->lockouts; ?></td>
						<td><?php echo esc_html( human_time_diff( time(), (int) $r->locked_until ) ); ?></td>
						<td>
							<?php
							self::out( self::action_form( 'unlock', __( 'Unlock', 'site-login-guard' ), array( 'ip' => $r->ip ), 'slguard-link-button' ) );
							echo ' | ';
							/* translators: %s: IP address or network. */
							self::out( self::action_form( 'blacklist', __( 'Blacklist', 'site-login-guard' ), array( 'ip' => $r->ip ), 'slguard-link-button', sprintf( __( 'Add %s to the blacklist? It will not be able to open the login page.', 'site-login-guard' ), $r->ip ) ) );
							?>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<?php
		endif;
	}

	/** Brute-force tab. */
	private static function tab_bruteforce() {
		self::form_open( 'bruteforce' );
		self::row( __( 'Protection', 'site-login-guard' ), self::checkbox( 'bf_enabled', __( 'Enable brute-force lockout', 'site-login-guard' ) ), __( 'Counted per IPv4 address and per IPv6 /64 network.', 'site-login-guard' ) );
		self::row( __( 'Max retries', 'site-login-guard' ), self::number( 'max_retries', 1, 100, __( 'failed attempts before a lockout', 'site-login-guard' ) ) );
		self::row( __( 'Lockout time', 'site-login-guard' ), self::number( 'lockout_minutes', 1, 10080, __( 'minutes', 'site-login-guard' ) ) );
		self::row( __( 'Max lockouts', 'site-login-guard' ), self::number( 'max_lockouts', 1, 100, __( 'lockouts before the extended lockout', 'site-login-guard' ) ) );
		self::row( __( 'Extended lockout', 'site-login-guard' ), self::number( 'extended_hours', 1, 8760, __( 'hours', 'site-login-guard' ) ) );
		self::row( __( 'Reset retries after', 'site-login-guard' ), self::number( 'reset_hours', 1, 8760, __( 'hours without a failed attempt', 'site-login-guard' ) ), __( 'A successful login only clears the failures made against that same account, never the IP\'s other failures.', 'site-login-guard' ) );
		self::row(
			__( 'Per-account throttle', 'site-login-guard' ),
			self::checkbox( 'user_lock_enabled', __( 'Lock an account\'s password step after repeated failures from any IP', 'site-login-guard' ) ) . '<br><br>'
			. self::number( 'user_max_fails', 3, 1000, __( 'failures within one hour', 'site-login-guard' ) ) . '<br>'
			. self::number( 'user_lock_minutes', 1, 1440, __( 'minutes locked', 'site-login-guard' ) ),
			__( 'Stops a botnet guessing one account from many IPs. Whitelisted IPs and networks where the user logged in before are never affected, so the real owner is not locked out.', 'site-login-guard' )
		);
		self::row( __( 'Email notification', 'site-login-guard' ), self::checkbox( 'notify_admin', __( 'Email the site admin when an IP gets locked out', 'site-login-guard' ) ) . '<br><br>' . self::number( 'notify_after', 1, 100, __( 'only from this lockout count onward', 'site-login-guard' ) ) );
		$labels = SLGUARD_IP::method_labels();
		$sel    = '<select name="slguard[ip_method]">';
		foreach ( SLGUARD_IP::METHODS as $k ) {
			$v    = isset( $_SERVER[ $k ] ) ? ' — ' . sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) ) : ' — ' . __( '(empty)', 'site-login-guard' );
			$sel .= '<option value="' . esc_attr( $k ) . '" ' . selected( SLGUARD_Options::get( 'ip_method' ), $k, false ) . '>' . esc_html( $labels[ $k ] . $v ) . '</option>';
		}
		$sel .= '</select>';
		self::row( __( 'Detect IP from', 'site-login-guard' ), $sel, __( 'Only change this when the site is behind Cloudflare or a proxy. Headers are only believed when the request really comes from Cloudflare (CF-Connecting-IP) or from a trusted proxy below, so they cannot be faked by visitors.', 'site-login-guard' ) );
		$cf_saved = get_site_option( SLGUARD_IP::CF_OPTION );
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- URL shown as text in a description, nothing is loaded from it.
		$cf_desc  = __( 'Off: the Cloudflare ranges built into the plugin are used. On: once a week the plugin downloads https://www.cloudflare.com/ips-v4 and ips-v6 and only keeps them when every line is a valid range.', 'site-login-guard' );
		if ( is_array( $cf_saved ) && ! empty( $cf_saved['updated'] ) ) {
			/* translators: %s: date and time. */
			$cf_desc .= ' ' . sprintf( __( 'Last refreshed %s.', 'site-login-guard' ), wp_date( 'Y-m-d H:i', (int) $cf_saved['updated'] ) );
		}
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- hostname shown as text in a label, nothing is loaded from it.
		self::row( __( 'Cloudflare ranges', 'site-login-guard' ), self::checkbox( 'cf_refresh', __( 'Refresh Cloudflare IP ranges weekly from cloudflare.com', 'site-login-guard' ) ), esc_html( $cf_desc ) );
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '-';
		self::row( __( 'Trusted proxies', 'site-login-guard' ), '<textarea name="slguard[trusted_proxies]" rows="4" class="code" placeholder="10.0.0.0/8">' . esc_textarea( SLGUARD_Options::get( 'trusted_proxies' ) ) . '</textarea>', esc_html__( 'IPs / CIDR of your own load balancer or reverse proxy (one per line). Empty = private and loopback networks. Your server sees you as:', 'site-login-guard' ) . ' <code>' . esc_html( $remote ) . '</code>' );
		self::row( __( 'Keep logs for', 'site-login-guard' ), self::number( 'log_days', 1, 3650, __( 'days', 'site-login-guard' ) ) );
		self::row( __( 'Log size limit', 'site-login-guard' ), self::number( 'log_max_rows', 1000, 10000000, __( 'rows at most (oldest removed by the daily cleanup)', 'site-login-guard' ) ), __( 'Repeated failures from the same IP within a minute are stored as one row with a counter.', 'site-login-guard' ) );
		self::row( __( 'User enumeration', 'site-login-guard' ), self::checkbox( 'block_user_enum', __( 'Block the REST users list and ?author= scans for visitors who are not logged in', 'site-login-guard' ) ), __( 'Off by default. Leave off if a theme or app reads /wp-json/wp/v2/users without logging in.', 'site-login-guard' ) );
		self::form_close();
	}

	/** IP lists tab. */
	private static function tab_iplists() {
		self::form_open( 'iplists' );
		$help = __( 'One per line. Formats: <code>203.0.113.5</code>, range <code>203.0.113.1 - 203.0.113.50</code>, CIDR <code>203.0.113.0/24</code>, IPv6 <code>2001:db8::/32</code>. Text after <code>#</code> is a comment.', 'site-login-guard' );
		self::row( __( 'Whitelist', 'site-login-guard' ), '<textarea name="slguard[whitelist]" rows="8" class="code">' . esc_textarea( SLGUARD_Options::get( 'whitelist' ) ) . '</textarea>', esc_html__( 'Never locked out, never asked for CAPTCHA. Your IP:', 'site-login-guard' ) . ' <code>' . esc_html( SLGUARD_IP::current() ) . '</code><br>' . $help );
		self::row( __( 'Blacklist', 'site-login-guard' ), '<textarea name="slguard[blacklist]" rows="8" class="code">' . esc_textarea( SLGUARD_Options::get( 'blacklist' ) ) . '</textarea>', esc_html__( 'Cannot open the login page at all. Whitelist wins over blacklist.', 'site-login-guard' ) . '<br>' . $help );
		self::form_close();
	}

	/** Messages tab. */
	private static function tab_messages() {
		self::form_open( 'messages' );
		self::row( __( 'Hide account hints', 'site-login-guard' ), self::checkbox( 'msg_generic', __( 'Show one generic error instead of "unknown username" / "wrong password for user X" (stops username discovery)', 'site-login-guard' ) ) );
		self::row( __( 'Failed login', 'site-login-guard' ), self::text( 'msg_failed', 'large-text' ), __( 'Custom text for a wrong username/password. Empty = WordPress default (or the generic one above).', 'site-login-guard' ) );
		/* translators: %d is a literal placeholder shown to the admin, not replaced here. */
		self::row( __( 'Attempts left', 'site-login-guard' ), self::text( 'msg_attempts_left', 'large-text' ), __( '<code>%d</code> = attempts left. Empty = do not show.', 'site-login-guard' ) );
		/* translators: %s is a literal placeholder shown to the admin, not replaced here. */
		self::row( __( 'Locked out', 'site-login-guard' ), self::text( 'msg_locked', 'large-text' ), __( '<code>%s</code> = time remaining, e.g. "15 mins".', 'site-login-guard' ) );
		self::row( __( 'Blacklisted', 'site-login-guard' ), self::text( 'msg_blacklisted', 'large-text' ) );
		self::form_close();
	}

	/** CAPTCHA tab. */
	private static function tab_captcha() {
		self::form_open( 'captcha' );
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- links to the providers' key admin pages, nothing is loaded from them.
		self::row( __( 'Provider', 'site-login-guard' ), self::select( 'captcha_provider', SLGUARD_Captcha::providers() ), __( 'Keys: <a href="https://www.google.com/recaptcha/admin" target="_blank" rel="noopener">Google reCAPTCHA admin</a> (pick the matching v2 checkbox / v3 type) or <a href="https://dash.cloudflare.com/?to=/:account/turnstile" target="_blank" rel="noopener">Cloudflare Turnstile</a>. CAPTCHA stays off until both keys are filled.', 'site-login-guard' ) );
		self::row( __( 'Site key', 'site-login-guard' ), self::text( 'captcha_site_key' ) );
		self::row( __( 'Secret key', 'site-login-guard' ), self::text( 'captcha_secret_key', 'regular-text', 'password' ) );
		self::row( __( 'v3 minimum score', 'site-login-guard' ), self::number( 'captcha_v3_score', 0, 1, __( '0.0 (bot) – 1.0 (human); 0.5 recommended', 'site-login-guard' ), '0.1' ) );
		self::row( __( 'If the provider is down', 'site-login-guard' ), self::select( 'captcha_fail_open', SLGUARD_Captcha::fail_open_modes() ), __( 'Only applies when the provider cannot be reached (network error or server error). A missing, invalid or reused token is always refused. Brute-force lockout still applies either way.', 'site-login-guard' ) );
		self::row(
			__( 'Show on', 'site-login-guard' ),
			self::checkbox( 'captcha_login', __( 'Login form', 'site-login-guard' ) ) . '<br>' .
			self::checkbox( 'captcha_register', __( 'Registration form', 'site-login-guard' ) ) . '<br>' .
			self::checkbox( 'captcha_lostpass', __( 'Lost password form', 'site-login-guard' ) ) . '<br>' .
			self::checkbox( 'captcha_comments', __( 'Comment form (the provider script loads only when a visitor starts using the form)', 'site-login-guard' ) ) . '<br>' .
			self::checkbox( 'captcha_woocommerce', __( 'WooCommerce login, register, lost password and checkout login', 'site-login-guard' ) ) . '<br>' .
			self::checkbox( 'captcha_skip_logged_in', __( 'Skip comment CAPTCHA for logged-in users', 'site-login-guard' ) )
		);
		self::form_close();
		echo '<p class="description">' . esc_html__( 'Locked out by a bad key? Add your IP to the whitelist (skips CAPTCHA) or use the SLGUARD_DISABLE switch.', 'site-login-guard' ) . '</p>';
	}

	/** Two-factor tab. */
	private static function tab_twofactor() {
		self::form_open( 'twofactor' );
		self::row( __( 'Two-factor login', 'site-login-guard' ), self::checkbox( 'tfa_enabled', __( 'Enable two-factor authentication', 'site-login-guard' ) ), __( 'Each user sets up their method under <a href="profile.php#slguard-2fa">Users → Profile</a>.', 'site-login-guard' ) );
		$m  = (array) SLGUARD_Options::get( 'tfa_methods' );
		$cb = '<label><input type="checkbox" name="slguard[tfa_methods][]" value="totp" ' . checked( in_array( 'totp', $m, true ), true, false ) . '> ' . esc_html__( 'Authenticator app (Google Authenticator, Authy, Microsoft Authenticator…)', 'site-login-guard' ) . '</label><br>'
			. '<label><input type="checkbox" name="slguard[tfa_methods][]" value="email" ' . checked( in_array( 'email', $m, true ), true, false ) . '> ' . esc_html__( 'Email code', 'site-login-guard' ) . '</label>';
		self::row( __( 'Allowed methods', 'site-login-guard' ), $cb, __( 'Email code needs working site email (SMTP). Test it before forcing it on admins.', 'site-login-guard' ) );
		$roles = (array) SLGUARD_Options::get( 'tfa_force_roles' );
		$rc    = '';
		foreach ( wp_roles()->get_names() as $slug => $name ) {
			$rc .= '<label class="slguard-role"><input type="checkbox" name="slguard[tfa_force_roles][]" value="' . esc_attr( $slug ) . '" ' . checked( in_array( $slug, $roles, true ), true, false ) . '> ' . esc_html( translate_user_role( $name ) ) . '</label> ';
		}
		self::row( __( 'Require for roles', 'site-login-guard' ), $rc, __( 'Users in these roles cannot log in without a second factor. Without their own set-up they get an email code, or (when email is not allowed) must set up an authenticator app during login; the account email is told when that happens. On multisite, ticking Administrator also covers super admins.', 'site-login-guard' ) );
		self::row( __( 'Security emails', 'site-login-guard' ), self::checkbox( 'tfa_notify', __( 'Email users when their 2FA is turned on, off, changed or reset, and when a backup code is used', 'site-login-guard' ) ) );
		self::row( __( 'XML-RPC', 'site-login-guard' ), self::checkbox( 'tfa_xmlrpc_block', __( 'Block XML-RPC password logins for users with 2FA (recommended: XML-RPC cannot ask for a code)', 'site-login-guard' ) ), __( 'Application Passwords (Users → Profile) still work for apps and integrations.', 'site-login-guard' ) );
		self::form_close();

		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- join users with two meta keys; WP_User_Query cannot return the meta value in one query.
		$users = $wpdb->get_results( $wpdb->prepare( "SELECT u.ID, u.user_login, m.meta_value AS method FROM {$wpdb->users} u JOIN {$wpdb->usermeta} m ON m.user_id = u.ID AND m.meta_key = %s JOIN {$wpdb->usermeta} c ON c.user_id = u.ID AND c.meta_key = %s WHERE m.meta_value <> '' ORDER BY u.user_login LIMIT 500", SLGUARD_TwoFactor::M_METHOD, $wpdb->get_blog_prefix() . 'capabilities' ) );
		echo '<h2>' . esc_html__( 'Users with 2FA set up', 'site-login-guard' ) . '</h2>';
		if ( ! $users ) {
			echo '<p>' . esc_html__( 'None yet.', 'site-login-guard' ) . '</p>';
			return;
		}
		$names = SLGUARD_TwoFactor::method_names();
		echo '<table class="widefat striped slguard-narrow-sm"><thead><tr><th>' . esc_html__( 'User', 'site-login-guard' ) . '</th><th>' . esc_html__( 'Method', 'site-login-guard' ) . '</th><th>' . esc_html__( 'Actions', 'site-login-guard' ) . '</th></tr></thead><tbody>';
		foreach ( $users as $u ) {
			echo '<tr><td>' . esc_html( $u->user_login ) . '</td><td>' . esc_html( $names[ $u->method ] ?? $u->method ) . '</td><td><a href="' . esc_url( get_edit_user_link( $u->ID ) . '#slguard-2fa' ) . '">' . esc_html__( 'Manage / reset', 'site-login-guard' ) . '</a></td></tr>';
		}
		echo '</tbody></table>';
	}

	/** Logs tab. */
	private static function tab_logs() {
		global $wpdb;
		$t   = SLGUARD_Install::table_log();
		$per = 50;
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filters and paging.
		$paged = max( 1, isset( $_GET['paged'] ) ? absint( $_GET['paged'] ) : 1 );
		$ev    = isset( $_GET['event'] ) ? sanitize_key( wp_unslash( $_GET['event'] ) ) : '';
		$s     = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$like = '%' . $wpdb->esc_like( $s ) . '%';

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table, admin view.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE ( %s = '' OR event = %s ) AND ( %s = '' OR ip LIKE %s OR username LIKE %s )", $t, $ev, $ev, $s, $like, $like ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE ( %s = '' OR event = %s ) AND ( %s = '' OR ip LIKE %s OR username LIKE %s ) ORDER BY id DESC LIMIT %d OFFSET %d", $t, $ev, $ev, $s, $like, $like, $per, ( $paged - 1 ) * $per ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		$events = self::event_labels();
		$cls    = array(
			'success'       => 'slguard-ok',
			'failed'        => 'slguard-warn',
			'2fa_fail'      => 'slguard-warn',
			'captcha_fail'  => 'slguard-warn',
			'lockout'       => 'slguard-bad',
			'user_lock'     => 'slguard-bad',
			'blocked'       => 'slguard-bad',
			'email_fail'    => 'slguard-bad',
			'captcha_error' => 'slguard-bad',
		);
		?>
		<div class="slguard-filter">
			<form method="get" class="slguard-inline-form">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG ); ?>"><input type="hidden" name="tab" value="logs">
				<label for="slguard-log-event" class="screen-reader-text"><?php esc_html_e( 'Event', 'site-login-guard' ); ?></label>
				<select name="event" id="slguard-log-event">
					<?php foreach ( $events as $k => $l ) : ?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( $ev, $k ); ?>><?php echo esc_html( $l ); ?></option>
					<?php endforeach; ?>
				</select>
				<label for="slguard-log-s" class="screen-reader-text"><?php esc_html_e( 'IP or username', 'site-login-guard' ); ?></label>
				<input type="search" name="s" id="slguard-log-s" value="<?php echo esc_attr( $s ); ?>" placeholder="<?php esc_attr_e( 'IP / username', 'site-login-guard' ); ?>">
				<button class="button"><?php esc_html_e( 'Filter', 'site-login-guard' ); ?></button>
			</form>
			<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=slguard_export' ), 'slguard_export' ) ); ?>"><?php esc_html_e( 'Export CSV', 'site-login-guard' ); ?></a>
			<?php self::out( self::action_form( 'clearlogs', __( 'Clear logs', 'site-login-guard' ), array(), 'button slguard-danger', __( 'Delete every login log entry? This cannot be undone.', 'site-login-guard' ) ) ); ?>
		</div>
		<table class="widefat striped">
			<thead><tr><th><?php esc_html_e( 'Time', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'IP', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Username', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Event', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'Detail', 'site-login-guard' ); ?></th><th><?php esc_html_e( 'URL', 'site-login-guard' ); ?></th></tr></thead>
			<tbody>
			<?php if ( ! $rows ) : ?>
				<tr><td colspan="6"><?php esc_html_e( 'No log entries.', 'site-login-guard' ); ?></td></tr>
			<?php endif; ?>
			<?php foreach ( $rows as $r ) : ?>
				<tr>
					<td><?php echo esc_html( wp_date( 'Y-m-d H:i:s', (int) $r->created ) ); ?></td>
					<td><code><?php echo esc_html( $r->ip ); ?></code></td>
					<td><?php echo esc_html( $r->username ); ?></td>
					<td><span class="slguard-pill <?php echo esc_attr( $cls[ $r->event ] ?? '' ); ?>"><?php echo esc_html( $events[ $r->event ] ?? $r->event ); ?></span></td>
					<td>
						<?php
						echo esc_html( $r->detail );
						if ( (int) $r->hits > 1 ) {
							/* translators: %d: number of identical events collapsed into this row. */
							echo ' <span class="slguard-pill">' . esc_html( sprintf( __( '×%d in 1 min', 'site-login-guard' ), (int) $r->hits ) ) . '</span>';
						}
						?>
					</td>
					<td><small><?php echo esc_html( $r->url ); ?></small></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php
		$pages = (int) ceil( $total / $per );
		if ( $pages > 1 ) {
			echo '<div class="tablenav"><div class="tablenav-pages">' . wp_kses_post(
				paginate_links(
					array(
						'base'    => add_query_arg( 'paged', '%#%' ),
						'format'  => '',
						'current' => $paged,
						'total'   => $pages,
					)
				)
			) . '</div></div>';
		}
	}

	// @slguard-updater-start
	/** Updates tab (GitHub build only). */
	private static function tab_updates() {
		if ( ! class_exists( 'SLGUARD_Updater' ) ) {
			return;
		}
		$status = SLGUARD_Updater::status();
		$rel    = SLGUARD_Updater::latest_release();
		?>
		<table class="widefat striped slguard-narrow slguard-mt"><tbody>
			<tr><td><?php esc_html_e( 'Installed version', 'site-login-guard' ); ?></td><td><code><?php echo esc_html( SLGUARD_VERSION ); ?></code></td></tr>
			<tr><td><?php esc_html_e( 'Latest release on GitHub', 'site-login-guard' ); ?></td><td>
				<?php
				if ( $rel ) {
					echo '<code>' . esc_html( $rel['version'] ) . '</code> ';
					if ( SLGUARD_Updater::is_newer( $rel['version'] ) ) {
						echo '<a class="button button-primary" href="' . esc_url( admin_url( 'plugins.php' ) ) . '">' . esc_html__( 'Update available: go to Plugins', 'site-login-guard' ) . '</a>';
					} else {
						echo '<span class="slguard-pill slguard-ok">' . esc_html__( 'Up to date', 'site-login-guard' ) . '</span>';
					}
				} elseif ( ! empty( $status['error'] ) ) {
					echo '<span class="slguard-pill slguard-bad">' . esc_html( $status['error'] ) . '</span>';
				} else {
					esc_html_e( 'No published release yet.', 'site-login-guard' );
				}
				?>
			</td></tr>
			<tr><td><?php esc_html_e( 'Last checked', 'site-login-guard' ); ?></td><td><?php echo ! empty( $status['checked'] ) ? esc_html( wp_date( 'Y-m-d H:i', (int) $status['checked'] ) ) : '—'; ?>
				<?php self::out( self::action_form( 'checkupdate', __( 'Check now', 'site-login-guard' ) ) ); ?></td></tr>
		</tbody></table>
		<?php
		if ( SLGUARD_Updater::token_from_constant() ) {
			echo '<p>' . esc_html__( 'GitHub token is set by the SLGUARD_GITHUB_TOKEN constant in wp-config.php.', 'site-login-guard' ) . '</p>';
			return;
		}
		if ( is_multisite() && ! current_user_can( 'manage_network_options' ) ) {
			return;
		}
		self::form_open( 'updates' );
		$has = '' !== SLGUARD_Updater::token();
		self::row(
			__( 'GitHub token', 'site-login-guard' ),
			'<input type="password" class="regular-text" name="slguard[github_token]" value="" autocomplete="new-password" placeholder="' . esc_attr( $has ? __( '(saved: leave empty to keep)', 'site-login-guard' ) : 'github_pat_…' ) . '">'
			. ( $has ? '<br><label><input type="checkbox" name="slguard[github_token_clear]" value="1"> ' . esc_html__( 'Remove saved token', 'site-login-guard' ) . '</label>' : '' ),
			__( 'Optional. Not needed: the repository is public. Only add a token if the site hits GitHub\'s hourly API limit (many sites behind one IP) or you install from a private fork: a fine-grained token with <strong>Contents: Read-only</strong>. Or put <code>define( \'SLGUARD_GITHUB_TOKEN\', \'…\' );</code> in wp-config.php.', 'site-login-guard' )
		);
		self::form_close();
	}
	// @slguard-updater-end

	/* ---------------- handlers ---------------- */

	/** Save a settings tab. */
	public static function save() {
		$tab = isset( $_POST['tab'] ) ? sanitize_key( wp_unslash( $_POST['tab'] ) ) : '';
		if ( ! current_user_can( self::CAP ) || ! check_admin_referer( 'slguard_save_' . $tab ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'site-login-guard' ), 403 );
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- every field is sanitized individually below.
		$in  = isset( $_POST['slguard'] ) && is_array( $_POST['slguard'] ) ? wp_unslash( $_POST['slguard'] ) : array();
		$out = array();
		$int = function ( $k, $min, $max ) use ( $in, &$out ) {
			$out[ $k ] = min( $max, max( $min, (int) ( $in[ $k ] ?? $min ) ) );
		};
		$bool = function ( $k ) use ( $in, &$out ) {
			$out[ $k ] = empty( $in[ $k ] ) ? 0 : 1;
		};
		$str = function ( $k ) use ( $in ) {
			return isset( $in[ $k ] ) && is_string( $in[ $k ] ) ? $in[ $k ] : '';
		};
		$msg = 'saved';

		switch ( $tab ) {
			case 'bruteforce':
				$was_cf = (int) SLGUARD_Options::get( 'cf_refresh' );
				$bool( 'bf_enabled' );
				$bool( 'notify_admin' );
				$bool( 'user_lock_enabled' );
				$bool( 'cf_refresh' );
				$bool( 'block_user_enum' );
				$int( 'max_retries', 1, 100 );
				$int( 'lockout_minutes', 1, 10080 );
				$int( 'max_lockouts', 1, 100 );
				$int( 'extended_hours', 1, 8760 );
				$int( 'reset_hours', 1, 8760 );
				$int( 'notify_after', 1, 100 );
				$int( 'user_max_fails', 3, 1000 );
				$int( 'user_lock_minutes', 1, 1440 );
				$int( 'log_days', 1, 3650 );
				$int( 'log_max_rows', 1000, 10000000 );
				$method                 = sanitize_text_field( $str( 'ip_method' ) );
				$out['ip_method']       = SLGUARD_IP::is_method( $method ) ? $method : 'REMOTE_ADDR';
				$out['trusted_proxies'] = implode( "\n", SLGUARD_IP::parse_list( sanitize_textarea_field( $str( 'trusted_proxies' ) ) ) );
				if ( $out['cf_refresh'] && ! $was_cf ) {
					wp_schedule_single_event( time() + 5, SLGUARD_Install::WEEKLY_HOOK );
				}
				if ( ! $out['cf_refresh'] ) {
					delete_site_option( SLGUARD_IP::CF_OPTION );
				}
				break;
			case 'iplists':
				$out['whitelist'] = implode( "\n", SLGUARD_IP::parse_list( sanitize_textarea_field( $str( 'whitelist' ) ) ) );
				$out['blacklist'] = implode( "\n", SLGUARD_IP::parse_list( sanitize_textarea_field( $str( 'blacklist' ) ) ) );
				break;
			case 'messages':
				$bool( 'msg_generic' );
				foreach ( array( 'msg_failed', 'msg_attempts_left', 'msg_locked', 'msg_blacklisted' ) as $k ) {
					$out[ $k ] = sanitize_text_field( $str( $k ) );
				}
				break;
			case 'captcha':
				$prov                      = sanitize_key( $str( 'captcha_provider' ) );
				$fail                      = sanitize_key( $str( 'captcha_fail_open' ) );
				$out['captcha_provider']   = isset( SLGUARD_Captcha::providers()[ $prov ] ) ? $prov : 'none';
				$out['captcha_fail_open']  = isset( SLGUARD_Captcha::fail_open_modes()[ $fail ] ) ? $fail : 'admins';
				$out['captcha_site_key']   = sanitize_text_field( $str( 'captcha_site_key' ) );
				$out['captcha_secret_key'] = sanitize_text_field( $str( 'captcha_secret_key' ) );
				$out['captcha_v3_score']   = min( 1, max( 0, round( (float) sanitize_text_field( $str( 'captcha_v3_score' ) ), 1 ) ) );
				foreach ( array( 'captcha_login', 'captcha_register', 'captcha_lostpass', 'captcha_comments', 'captcha_woocommerce', 'captcha_skip_logged_in' ) as $k ) {
					$bool( $k );
				}
				break;
			case 'twofactor':
				$bool( 'tfa_enabled' );
				$bool( 'tfa_xmlrpc_block' );
				$bool( 'tfa_notify' );
				$methods            = isset( $in['tfa_methods'] ) ? array_map( 'sanitize_key', (array) $in['tfa_methods'] ) : array();
				$out['tfa_methods'] = array_values( array_intersect( array( 'totp', 'email' ), $methods ) );
				if ( ! $out['tfa_methods'] ) {
					$out['tfa_methods'] = array( 'totp', 'email' );
				}
				$roles                  = isset( $in['tfa_force_roles'] ) ? array_map( 'sanitize_key', (array) $in['tfa_force_roles'] ) : array();
				$out['tfa_force_roles'] = array_values( array_intersect( array_keys( wp_roles()->get_names() ), $roles ) );
				break;
			// @slguard-updater-start
			case 'updates':
				if ( ! class_exists( 'SLGUARD_Updater' ) || ( is_multisite() && ! current_user_can( 'manage_network_options' ) ) ) {
					wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'site-login-guard' ), 403 );
				}
				if ( ! empty( $in['github_token_clear'] ) ) {
					delete_site_option( 'slguard_github_token' );
				} elseif ( '' !== trim( $str( 'github_token' ) ) ) {
					update_site_option( 'slguard_github_token', preg_replace( '/[^A-Za-z0-9_]/', '', $str( 'github_token' ) ) );
				}
				SLGUARD_Updater::clear_cache();
				delete_site_transient( 'update_plugins' );
				wp_safe_redirect( self::url( 'updates', array( 'slguard_msg' => 'token' ) ) );
				exit;
			// @slguard-updater-end
			default:
				wp_die( esc_html__( 'Unknown tab.', 'site-login-guard' ), 400 );
		}
		SLGUARD_Options::update( $out );
		if ( 'iplists' === $tab && SLGUARD_IP::is_blacklisted() ) {
			$msg = 'selfblock';
		}
		wp_safe_redirect( self::url( $tab, array( 'slguard_msg' => $msg ) ) );
		exit;
	}

	/** One-click fix from the proxy warning: switch ip_method to the method it suggested. */
	public static function fix_ip() {
		if ( ! current_user_can( self::CAP ) || ! check_admin_referer( 'slguard_fix_ip' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'site-login-guard' ), 403 );
		}
		$want = isset( $_POST['method'] ) ? sanitize_text_field( wp_unslash( $_POST['method'] ) ) : '';
		$m    = SLGUARD_IP::misconfiguration();
		// Re-check on this very request: only apply the method the detector suggests right now.
		if ( ! $m || $m['method'] !== $want ) {
			wp_safe_redirect( self::url( 'bruteforce', array( 'slguard_msg' => 'ipnochange' ) ) );
			exit;
		}
		SLGUARD_Options::update( array( 'ip_method' => $m['method'] ) );
		$msg = SLGUARD_IP::is_blacklisted() ? 'selfblock' : 'ipfixed';
		wp_safe_redirect( self::url( 'dashboard', array( 'slguard_msg' => $msg ) ) );
		exit;
	}

	/** State-changing actions: POST only, nonce + capability. */
	public static function action() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
			wp_die( esc_html__( 'This action must be submitted from the Site Login Guard screen.', 'site-login-guard' ), 405 );
		}
		if ( ! current_user_can( self::CAP ) || ! check_admin_referer( 'slguard_action' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'site-login-guard' ), 403 );
		}
		global $wpdb;
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		switch ( $do ) {
			case 'unlock':
				if ( SLGUARD_IP::valid_key( $ip ) ) {
					SLGUARD_BruteForce::unlock( $ip );
				}
				$redirect = self::url( 'dashboard', array( 'slguard_msg' => 'unlocked' ) );
				break;
			case 'unlockall':
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own lockout table.
				$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', SLGUARD_Install::table_ips() ) );
				$redirect = self::url( 'dashboard', array( 'slguard_msg' => 'unlockall' ) );
				break;
			case 'blacklist':
				if ( SLGUARD_IP::valid_key( $ip ) && ! SLGUARD_IP::in_list( SLGUARD_IP::current(), $ip ) ) {
					$list = trim( SLGUARD_Options::get( 'blacklist' ) . "\n" . $ip );
					SLGUARD_Options::update( array( 'blacklist' => implode( "\n", SLGUARD_IP::parse_list( $list ) ) ) );
				}
				$redirect = self::url( 'dashboard', array( 'slguard_msg' => 'blacklisted' ) );
				break;
			case 'prune':
				SLGUARD_Install::prune_logs();
				$redirect = self::url( 'dashboard', array( 'slguard_msg' => 'pruned' ) );
				break;
			case 'repair':
				delete_transient( 'slguard_db_retry' );
				SLGUARD_Install::create_tables();
				$redirect = self::url( 'dashboard' );
				break;
			case 'clearlogs':
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- empties the plugin's own log table on the admin's request.
				$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', SLGUARD_Install::table_log() ) );
				$redirect = self::url( 'logs', array( 'slguard_msg' => 'cleared' ) );
				break;
			// @slguard-updater-start
			case 'checkupdate':
				if ( class_exists( 'SLGUARD_Updater' ) ) {
					SLGUARD_Updater::clear_cache();
					SLGUARD_Updater::latest_release( true );
					delete_site_transient( 'update_plugins' );
				}
				$redirect = self::url( 'updates', array( 'slguard_msg' => 'checked' ) );
				break;
			// @slguard-updater-end
			default:
				$redirect = self::url( 'dashboard' );
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Neutralise spreadsheet formulas: cells starting with = + - @ TAB or CR get a leading quote.
	 *
	 * @param string $v Cell.
	 * @return string
	 */
	public static function csv_cell( $v ) {
		$v = (string) $v;
		return preg_match( "/^[=+\\-@\t\r]/", $v ) ? "'" . $v : $v;
	}

	/** CSV export (read-only; nonce + capability). */
	public static function export() {
		if ( ! current_user_can( self::CAP ) || ! check_admin_referer( 'slguard_export' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'site-login-guard' ), 403 );
		}
		global $wpdb;
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=site-login-guard-log-' . gmdate( 'Ymd-His' ) . '.csv' );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming to php://output, not the filesystem.
		$fh = fopen( 'php://output', 'w' );
		fputcsv( $fh, array( 'time', 'ip', 'username', 'event', 'detail', 'url', 'hits' ), ',', '"', '' );
		$last = PHP_INT_MAX;
		do {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own log table, streamed export.
			$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE id < %d ORDER BY id DESC LIMIT 1000', SLGUARD_Install::table_log(), $last ) );
			foreach ( $rows as $r ) {
				$cells = array_map( array( __CLASS__, 'csv_cell' ), array( wp_date( 'Y-m-d H:i:s', (int) $r->created ), $r->ip, $r->username, $r->event, $r->detail, $r->url, (string) (int) $r->hits ) );
				fputcsv( $fh, $cells, ',', '"', '' );
				$last = (int) $r->id;
			}
		} while ( count( $rows ) === 1000 );
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes php://output.
		exit;
	}
}
