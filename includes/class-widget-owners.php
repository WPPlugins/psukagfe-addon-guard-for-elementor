<?php
/**
 * Maps Elementor widget types to the plugin (or theme) that registers them.
 *
 * Uses class reflection on registered widget instances: the file a widget class lives in
 * tells us which plugin directory owns it. Runs only in admin/cron/CLI context.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Widget_Owners {

	const OWNER_THEME   = '__theme__';
	const OWNER_UNKNOWN = '__unknown__';

	/**
	 * @return array<string, string> widget type => owner slug (plugin dir, OWNER_THEME or OWNER_UNKNOWN).
	 */
	public function get_map() {
		if ( ! class_exists( '\Elementor\Plugin' ) || empty( \Elementor\Plugin::$instance->widgets_manager ) ) {
			return array();
		}

		$plugin_dir = $this->normalize( WP_PLUGIN_DIR );
		$theme_dirs = array_unique( array( $this->normalize( get_stylesheet_directory() ), $this->normalize( get_template_directory() ) ) );

		$map = array();
		foreach ( \Elementor\Plugin::$instance->widgets_manager->get_widget_types() as $type => $widget ) {
			$map[ $type ] = $this->owner_of( $widget, $plugin_dir, $theme_dirs );
		}

		return $map;
	}

	private function owner_of( $widget, $plugin_dir, array $theme_dirs ) {
		try {
			$file = ( new \ReflectionClass( $widget ) )->getFileName();
		} catch ( \ReflectionException $e ) {
			return self::OWNER_UNKNOWN;
		}
		if ( ! $file ) {
			return self::OWNER_UNKNOWN;
		}

		$file = $this->normalize( $file );

		if ( 0 === strpos( $file, $plugin_dir . '/' ) ) {
			$relative = substr( $file, strlen( $plugin_dir ) + 1 );
			return strtok( $relative, '/' );
		}

		foreach ( $theme_dirs as $dir ) {
			if ( 0 === strpos( $file, $dir . '/' ) ) {
				return self::OWNER_THEME;
			}
		}

		// Symlinked plugin (dev setups): match by realpath of each active plugin's directory.
		foreach ( (array) get_option( 'active_plugins', array() ) as $plugin_file ) {
			$real = $this->normalize( WP_PLUGIN_DIR . '/' . dirname( $plugin_file ) );
			if ( '.' !== dirname( $plugin_file ) && 0 === strpos( $file, $real . '/' ) ) {
				return dirname( $plugin_file );
			}
		}

		return self::OWNER_UNKNOWN;
	}

	private function normalize( $path ) {
		$real = realpath( $path );
		return untrailingslashit( wp_normalize_path( $real ? $real : $path ) );
	}
}
