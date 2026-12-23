<?php
/**
 * Plugin Name:       Addon Guard for Elementor
 * Description:       Audits Elementor addons and widget usage, flags known vulnerable versions and adds safe hardening for client sites.
 * Version:           1.0.1
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Requires Plugins:  elementor
 * Author:            Mykola Psuk
 * Author URI:        https://buymeacoffee.com/mykolapsuk
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       psukagfe-addon-guard-for-elementor
 * Domain Path:       /languages
 *
 * @package Psukagfe
 */

defined( 'ABSPATH' ) || exit;

define( 'PSUKAGFE_VERSION', '1.0.1' );
define( 'PSUKAGFE_FILE', __FILE__ );
define( 'PSUKAGFE_DIR', plugin_dir_path( __FILE__ ) );
define( 'PSUKAGFE_URL', plugin_dir_url( __FILE__ ) );

require_once PSUKAGFE_DIR . 'includes/class-settings.php';
require_once PSUKAGFE_DIR . 'includes/class-plugin.php';

register_activation_hook( __FILE__, array( 'Psukagfe\\Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'Psukagfe\\Plugin', 'deactivate' ) );

add_action( 'plugins_loaded', array( 'Psukagfe\\Plugin', 'instance' ) );
