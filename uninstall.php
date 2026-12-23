<?php
/**
 * Removes plugin data on uninstall.
 *
 * @package Psukagfe
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/** Removes the options and cron events of the current site. */
function psukagfe_uninstall_site() {
	delete_option( 'psukagfe_settings' );
	delete_option( 'psukagfe_widget_usage' );
	delete_option( 'psukagfe_blocked_log' );
	delete_option( 'psukagfe_blocked_daily' );
	delete_option( 'psukagfe_wf_api_key' );
	delete_option( 'psukagfe_vuln_records' );
	delete_option( 'psukagfe_vuln_status' );
	wp_clear_scheduled_hook( 'psukagfe_vuln_refresh' );
	wp_clear_scheduled_hook( 'psukagfe_vuln_refresh_now' );
	wp_unschedule_hook( 'psukagfe_vuln_refresh_retry' );
	wp_clear_scheduled_hook( 'psukagfe_daily_scan' );
}

if ( is_multisite() ) {
	// uninstall.php runs once for the whole network, but every site has its own options and cron.
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $psukagfe_site_id ) {
		switch_to_blog( $psukagfe_site_id );
		psukagfe_uninstall_site();
		restore_current_blog();
	}
} else {
	psukagfe_uninstall_site();
}
