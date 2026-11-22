<?php
/**
 * Lists installed Elementor addons with version/update info.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Addon_Inventory {

	/**
	 * Returns plugins that depend on / extend Elementor.
	 *
	 * @return array<string, array{file:string,slug:string,name:string,version:string,active:bool,update:string}>
	 */
	public function get_addons() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$updates = get_site_transient( 'update_plugins' );
		$addons  = array();

		foreach ( get_plugins() as $file => $data ) {
			if ( ! $this->is_elementor_related( $file, $data ) ) {
				continue;
			}
			$slug            = dirname( $file );
			$addons[ $slug ] = array(
				'file'    => $file,
				'slug'    => $slug,
				'name'    => $data['Name'],
				'version' => $data['Version'],
				'active'  => is_plugin_active( $file ),
				'update'  => isset( $updates->response[ $file ]->new_version ) ? $updates->response[ $file ]->new_version : '',
			);
		}

		return $addons;
	}

	/** Core Elementor plugins: never suggest removing them. */
	const CORE_SLUGS = array( 'elementor', 'elementor-pro' );

	/**
	 * Builds a recommendation for one addon based on the last widget scan.
	 * Wording is deliberately cautious ("likely", "check") — no false alarms.
	 *
	 * @param array $addon   One item of get_addons().
	 * @param array $summary Output of Widget_Scanner::summarize_by_owner().
	 * @return array{level:string, usage:string, text:string} level: ok|info|warn.
	 */
	public function advise( array $addon, array $summary ) {

		if ( ! $addon['active'] ) {
			return array(
				'level' => 'warn',
				'usage' => '—',
				'text'  => __( 'Inactive. If you no longer need it, delete it: unused plugins still need updates.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}

		if ( empty( $summary ) ) {
			return array(
				'level' => 'info',
				'usage' => '—',
				'text'  => __( 'Run a widget scan to see usage.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}

		$data = isset( $summary['by_owner'][ $addon['slug'] ] ) ? $summary['by_owner'][ $addon['slug'] ] : null;

		if ( null === $data ) {
			return array(
				'level' => 'info',
				'usage' => __( 'No widgets', 'psukagfe-addon-guard-for-elementor' ),
				'text'  => __( 'Registers no widgets (extension, templates or forms). Check manually before removing.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}

		$instances = array_sum( $data['used_types'] );
		$pages = count( $data['posts'] );
		$usage = sprintf(
			/* translators: 1: used widget types, 2: registered widget types, 3: "N instances", 4: "N pages" */
			__( '%1$d of %2$d widgets used, %3$s on %4$s', 'psukagfe-addon-guard-for-elementor' ),
			count( $data['used_types'] ),
			$data['registered'],
			/* translators: %d: number of widget instances */
			sprintf( _n( '%d instance', '%d instances', $instances, 'psukagfe-addon-guard-for-elementor' ), $instances ),
			/* translators: %d: number of pages */
			sprintf( _n( '%d page', '%d pages', $pages, 'psukagfe-addon-guard-for-elementor' ), $pages )
		);

		if ( in_array( $addon['slug'], self::CORE_SLUGS, true ) ) {
			return array(
				'level' => 'ok',
				'usage' => $usage,
				'text'  => __( 'Core Elementor plugin.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}

		if ( 0 === $instances ) {
			return array(
				'level' => 'warn',
				'usage' => $usage,
				'text'  => __( 'None of its widgets are used. Likely safe to remove — check its extensions, theme builder templates and popups first.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}

		if ( count( $data['posts'] ) <= 2 ) {
			return array(
				'level' => 'info',
				'usage' => $usage,
				'text'  => __( 'In use on very few pages. Keep it updated; if those widgets are not essential, fewer addons mean a smaller attack surface.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}

		return array(
			'level' => 'ok',
			'usage' => $usage,
			'text'  => __( 'In use. Keep it updated.', 'psukagfe-addon-guard-for-elementor' ),
		);
	}

	private function is_elementor_related( $file, array $data ) {
		if ( plugin_basename( PSUKAGFE_FILE ) === $file ) {
			return false;
		}
		$requires = isset( $data['RequiresPlugins'] ) ? (string) $data['RequiresPlugins'] : '';
		$haystack = strtolower( $file . ' ' . $data['Name'] . ' ' . $requires );
		return false !== strpos( $haystack, 'elementor' );
	}
}
