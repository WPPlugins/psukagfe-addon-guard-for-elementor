<?php
/**
 * Main plugin bootstrap.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

/**
 * Wires modules together. Each module is optional and lightweight:
 * nothing runs on the frontend except hardening checks on Elementor save/form hooks.
 */
final class Plugin {

	const OPTION_SETTINGS = 'psukagfe_settings';
	const CRON_HOOK       = 'psukagfe_daily_scan';

	/** @var Plugin|null */
	private static $instance = null;

	/** @var Addon_Inventory */
	public $inventory;

	/** @var Widget_Scanner */
	public $scanner;

	/** @var Vulnerability_Feed */
	public $vulns;

	/** @var Hardening */
	public $hardening;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		require_once PSUKAGFE_DIR . 'includes/class-addon-inventory.php';
		require_once PSUKAGFE_DIR . 'includes/class-widget-owners.php';
		require_once PSUKAGFE_DIR . 'includes/class-widget-scanner.php';
		require_once PSUKAGFE_DIR . 'includes/class-vulnerability-feed.php';
		require_once PSUKAGFE_DIR . 'includes/class-payload-detector.php';
		require_once PSUKAGFE_DIR . 'includes/class-save-guard.php';
		require_once PSUKAGFE_DIR . 'includes/class-hardening.php';
		require_once PSUKAGFE_DIR . 'includes/class-privacy.php';
		require_once PSUKAGFE_DIR . 'includes/class-site-health.php';
		require_once PSUKAGFE_DIR . 'includes/class-overview.php';

		$this->inventory = new Addon_Inventory();
		$this->scanner   = new Widget_Scanner();
		$this->vulns     = new Vulnerability_Feed();
		$this->hardening = new Hardening();

		$this->hardening->register();
		$this->vulns->register();
		( new Site_Health( $this ) )->register();
		( new Privacy( $this->hardening->save_guard() ) )->register();
		add_action( self::CRON_HOOK, array( $this->hardening->save_guard(), 'prune_log' ), 5 ); // Before the long scan.
		add_action( self::CRON_HOOK, array( $this->scanner, 'run_full_scan' ) );
		add_action( 'admin_init', array( __CLASS__, 'schedule_scan' ) );

		if ( is_admin() ) {
			require_once PSUKAGFE_DIR . 'includes/admin/class-admin-page.php';
			( new Admin\Admin_Page( $this ) )->register();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			require_once PSUKAGFE_DIR . 'includes/class-cli.php';
			\WP_CLI::add_command( 'psukagfe', new CLI( $this ) );
		}
	}

	public static function activate() {
		if ( false === get_option( self::OPTION_SETTINGS ) ) {
			add_option( self::OPTION_SETTINGS, Settings::defaults_raw(), '', false );
		}
		self::schedule_scan();
	}

	/**
	 * Also runs on admin_init: the activation hook fires only once per network and never on update,
	 * so other network sites and sites with a cleared cron would stay without the daily scan.
	 */
	public static function schedule_scan() {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	/**
	 * @param bool $network_wide Whether the plugin is deactivated for the whole network.
	 */
	public static function deactivate( $network_wide = false ) {
		if ( ! is_multisite() || ! $network_wide ) {
			self::clear_events();
			return;
		}
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site_id ) {
			switch_to_blog( $site_id );
			self::clear_events();
			restore_current_blog();
		}
	}

	private static function clear_events() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		wp_clear_scheduled_hook( 'psukagfe_vuln_refresh' );
		wp_clear_scheduled_hook( 'psukagfe_vuln_refresh_now' );
		wp_unschedule_hook( 'psukagfe_vuln_refresh_retry' );
	}
}
