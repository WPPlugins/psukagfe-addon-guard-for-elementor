<?php
/**
 * Removes plugin data on uninstall.
 *
 * @package Psukagfe
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'psukagfe_settings' );
delete_option( 'psukagfe_widget_usage' );
delete_option( 'psukagfe_blocked_log' );
delete_option( 'psukagfe_blocked_daily' );
delete_option( 'psukagfe_wf_api_key' );
delete_option( 'psukagfe_vuln_records' );
delete_option( 'psukagfe_vuln_status' );
wp_clear_scheduled_hook( 'psukagfe_vuln_refresh' );
wp_clear_scheduled_hook( 'psukagfe_vuln_refresh_now' );
wp_clear_scheduled_hook( 'psukagfe_daily_scan' );
