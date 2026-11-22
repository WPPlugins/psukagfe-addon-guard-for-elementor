<?php
/**
 * Scans _elementor_data to build "widget type -> posts" usage map.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Widget_Scanner {

	const RESULT_OPTION = 'psukagfe_widget_usage';

	/**
	 * Widgets that core/Pro register only when another plugin is active.
	 * Used to explain "orphaned" widgets precisely instead of blaming a deleted addon.
	 */
	const CONDITIONAL_WIDGETS = array(
		'breadcrumbs'    => 'Yoast SEO / Rank Math (Elementor Pro Breadcrumbs)',
		'woocommerce-'   => 'WooCommerce',
		'wc-'            => 'WooCommerce',
		'search-filter-' => 'Search & Filter',
	);

	/**
	 * @return string Plugin a widget type depends on, or '' if unknown.
	 */
	public static function required_plugin_hint( $type ) {
		foreach ( self::CONDITIONAL_WIDGETS as $prefix => $plugin ) {
			if ( 0 === strpos( $type, $prefix ) ) {
				return $plugin;
			}
		}
		return '';
	}
	const BATCH_SIZE    = 50;

	/**
	 * Full scan in batches. Admin/cron/CLI only, never on frontend requests.
	 *
	 * @return array{widgets: array<string, array<int,int>>, scanned: int, time: int}
	 */
	public function run_full_scan() {
		global $wpdb;

		$usage   = array();
		$offset  = 0;
		$scanned = 0;

		do {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT pm.post_id, pm.meta_value FROM {$wpdb->postmeta} pm
					 INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id
					 WHERE pm.meta_key = '_elementor_data' AND p.post_status IN ('publish','draft','private','future')
					 ORDER BY pm.post_id LIMIT %d OFFSET %d",
					self::BATCH_SIZE,
					$offset
				)
			);

			foreach ( $rows as $row ) {
				$elements = json_decode( $row->meta_value, true );
				if ( is_array( $elements ) ) {
					$this->collect( $elements, (int) $row->post_id, $usage );
				}
				++$scanned;
			}
			$offset += self::BATCH_SIZE;
		} while ( count( $rows ) === self::BATCH_SIZE );

		ksort( $usage );

		$result = array(
			'widgets' => $usage,
			'owners'  => ( new Widget_Owners() )->get_map(),
			'scanned' => $scanned,
			'time'    => time(),
		);
		update_option( self::RESULT_OPTION, $result, false );

		return $result;
	}

	public function get_last_result() {
		return get_option( self::RESULT_OPTION, array() );
	}

	/**
	 * Groups the last scan by owning plugin.
	 *
	 * Widgets found in content but not registered right now are "orphaned"
	 * (usually left behind by a deactivated or deleted addon).
	 *
	 * @return array{by_owner: array<string, array{registered:int, used_types:array<string,int>, posts:array<int,int>}>, orphaned: array<string, array<int,int>>}|array{}
	 */
	public function summarize_by_owner() {
		$result = $this->get_last_result();
		if ( empty( $result['owners'] ) ) {
			return array();
		}

		$by_owner = array();
		foreach ( $result['owners'] as $type => $owner ) {
			if ( ! isset( $by_owner[ $owner ] ) ) {
				$by_owner[ $owner ] = array(
					'registered' => 0,
					'used_types' => array(),
					'posts'      => array(),
				);
			}
			++$by_owner[ $owner ]['registered'];

			if ( ! empty( $result['widgets'][ $type ] ) ) {
				$by_owner[ $owner ]['used_types'][ $type ] = array_sum( $result['widgets'][ $type ] );
				foreach ( array_keys( $result['widgets'][ $type ] ) as $post_id ) {
					$by_owner[ $owner ]['posts'][ $post_id ] = $post_id;
				}
			}
		}

		$orphaned = array_diff_key( (array) $result['widgets'], $result['owners'] );

		return array(
			'by_owner' => $by_owner,
			'orphaned' => $orphaned,
		);
	}

	/**
	 * Recursively walks Elementor element tree.
	 */
	private function collect( array $elements, $post_id, array &$usage ) {
		foreach ( $elements as $el ) {
			if ( ! is_array( $el ) ) {
				continue;
			}
			if ( isset( $el['elType'] ) && 'widget' === $el['elType'] && ! empty( $el['widgetType'] ) ) {
				$type = (string) $el['widgetType'];
				if ( ! isset( $usage[ $type ][ $post_id ] ) ) {
					$usage[ $type ][ $post_id ] = 0;
				}
				++$usage[ $type ][ $post_id ];
			}
			if ( ! empty( $el['elements'] ) && is_array( $el['elements'] ) ) {
				$this->collect( $el['elements'], $post_id, $usage );
			}
		}
	}
}
