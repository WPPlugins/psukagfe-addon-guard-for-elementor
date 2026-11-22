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
		require_once PSUKAGFE_DIR . 'includes/class-site-health.php';
		require_once PSUKAGFE_DIR . 'includes/class-overview.php';

		$this->inventory = new Addon_Inventory();
		$this->scanner   = new Widget_Scanner();
		$this->vulns     = new Vulnerability_Feed();
		$this->hardening = new Hardening();

		$this->hardening->register();
		$this->vulns->register();
		( new Site_Health( $this ) )->register();
		add_action( self::CRON_HOOK, array( $this->scanner, 'run_full_scan' ) );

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
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		wp_clear_scheduled_hook( 'psukagfe_vuln_refresh' );
		wp_clear_scheduled_hook( 'psukagfe_vuln_refresh_now' );
	}
}
