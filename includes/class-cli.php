<?php
/**
 * WP-CLI commands: wp psukagfe addons | wp psukagfe scan
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class CLI {

	/** @var Plugin */
	private $plugin;

	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	/**
	 * List installed Elementor addons.
	 */
	public function addons() {
		\WP_CLI\Utils\format_items( 'table', array_values( $this->plugin->inventory->get_addons() ), array( 'slug', 'version', 'active', 'update' ) );
	}

	/**
	 * Scan _elementor_data and print widget usage.
	 */
	public function scan() {
		$result = $this->plugin->scanner->run_full_scan();
		$rows   = array();
		foreach ( $result['widgets'] as $type => $posts ) {
			$rows[] = array(
				'widget'    => $type,
				'instances' => array_sum( $posts ),
				'posts'     => implode( ',', array_keys( $posts ) ),
			);
		}
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'widget', 'instances', 'posts' ) );
		\WP_CLI::success( sprintf( 'Scanned %d documents.', $result['scanned'] ) );
	}
}
