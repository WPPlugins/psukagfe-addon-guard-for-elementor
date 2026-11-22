<?php
/**
 * Settings helper.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Settings {

	/**
	 * All hardening toggles are OFF by default: the plugin never changes site behaviour without consent.
	 */
	public static function defaults_raw() {
		return array(
			'restrict_risky_widgets' => 0, // HTML, Shortcode, Code Highlight etc. for non-admins.
			'block_unfiltered_save'  => 0, // Reject _elementor_data with scripts from users without unfiltered_html.
			'harden_form_uploads'    => 0, // Extension whitelist + real content check for Elementor Pro form uploads.
			'vuln_feed_enabled'      => 0, // External requests only after explicit opt-in (wp.org guideline).
		);
	}

	public static function get( $key ) {
		$settings = wp_parse_args( (array) get_option( Plugin::OPTION_SETTINGS, array() ), self::defaults_raw() );
		return isset( $settings[ $key ] ) ? $settings[ $key ] : null;
	}
}
