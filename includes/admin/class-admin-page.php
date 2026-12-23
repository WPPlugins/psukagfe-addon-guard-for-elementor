<?php
/**
 * Tools → Addon Guard admin page.
 *
 * @package Psukagfe
 */

namespace Psukagfe\Admin;

use Psukagfe\Plugin;
use Psukagfe\Hardening;
use Psukagfe\Overview;
use Psukagfe\Settings;
use Psukagfe\Widget_Owners;
use Psukagfe\Vulnerability_Feed;

defined( 'ABSPATH' ) || exit;

final class Admin_Page {

	const SLUG = 'psukagfe';

	/** @var Plugin */
	private $plugin;

	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	public function register() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_post_psukagfe_scan', array( $this, 'handle_scan' ) );
		add_action( 'admin_post_psukagfe_vuln_refresh', array( $this, 'handle_vuln_refresh' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
	}

	public function menu() {
		add_management_page(
			__( 'Addon Guard for Elementor', 'psukagfe-addon-guard-for-elementor' ),
			__( 'Addon Guard', 'psukagfe-addon-guard-for-elementor' ),
			'manage_options',
			self::SLUG,
			array( $this, 'render' )
		);
	}

	public function assets( $hook ) {
		if ( 'tools_page_' . self::SLUG === $hook ) {
			// File mtime busts the browser cache whenever the stylesheet changes.
			wp_enqueue_style( 'psukagfe-admin', PSUKAGFE_URL . 'assets/admin/admin.css', array(), PSUKAGFE_VERSION . '.' . filemtime( PSUKAGFE_DIR . 'assets/admin/admin.css' ) );
		}
	}

	public function register_settings() {
		register_setting(
			'psukagfe',
			Plugin::OPTION_SETTINGS,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize' ),
				'default'           => Settings::defaults_raw(),
			)
		);
		register_setting(
			'psukagfe',
			Vulnerability_Feed::KEY_OPTION,
			array(
				'type'              => 'string',
				'sanitize_callback' => array( $this, 'sanitize_api_key' ),
				'default'           => '',
			)
		);
	}

	/**
	 * Empty input keeps the stored key (the field is never pre-filled); the "remove" box clears it.
	 */
	public function sanitize_api_key( $input ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- options.php verifies the nonce.
		if ( ! empty( $_POST['psukagfe_wf_api_key_remove'] ) ) {
			return '';
		}
		$input = trim( (string) $input );
		if ( '' === $input ) {
			return (string) get_option( Vulnerability_Feed::KEY_OPTION, '' );
		}
		return preg_replace( '/[^A-Za-z0-9._\-]/', '', $input );
	}

	public function handle_vuln_refresh() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Access denied.', 'psukagfe-addon-guard-for-elementor' ) );
		}
		check_admin_referer( 'psukagfe_vuln_refresh' );
		$this->plugin->vulns->queue_refresh();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
		$back = isset( $_POST['return_tab'] ) && 'hardening' === $_POST['return_tab'] ? 'hardening' : 'addons';
		wp_safe_redirect( admin_url( 'tools.php?page=' . self::SLUG . '&tab=' . $back ) );
		exit;
	}

	public function sanitize( $input ) {
		$clean = array();
		foreach ( array_keys( Settings::defaults_raw() ) as $key ) {
			$clean[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
		}
		return $clean;
	}

	public function handle_scan() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Access denied.', 'psukagfe-addon-guard-for-elementor' ) );
		}
		check_admin_referer( 'psukagfe_scan' );
		$this->plugin->scanner->run_full_scan();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
		$back = isset( $_POST['return_tab'] ) && 'overview' === $_POST['return_tab'] ? 'overview' : 'widgets';
		wp_safe_redirect( admin_url( 'tools.php?page=' . self::SLUG . '&tab=' . $back ) );
		exit;
	}

	public function render() {
		$tabs = array(
			'overview'  => __( 'Overview', 'psukagfe-addon-guard-for-elementor' ),
			'addons'    => __( 'Addons', 'psukagfe-addon-guard-for-elementor' ),
			'widgets'   => __( 'Widget usage', 'psukagfe-addon-guard-for-elementor' ),
			'hardening' => __( 'Hardening', 'psukagfe-addon-guard-for-elementor' ),
		);
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$tab = isset( $_GET['tab'] ) && is_string( $_GET['tab'] ) && isset( $tabs[ $_GET['tab'] ] ) ? sanitize_key( $_GET['tab'] ) : 'overview';

		echo '<div class="wrap psukagfe"><h1>' . esc_html__( 'Addon Guard for Elementor', 'psukagfe-addon-guard-for-elementor' ) . '</h1>';
		settings_errors(); // Tools pages do not print the "Settings saved" notice on their own.
		echo '<nav class="nav-tab-wrapper">';
		foreach ( $tabs as $key => $label ) {
			printf(
				'<a href="%s" class="nav-tab%s">%s</a>',
				esc_url( admin_url( 'tools.php?page=' . self::SLUG . '&tab=' . $key ) ),
				$tab === $key ? ' nav-tab-active' : '',
				esc_html( $label )
			);
		}
		echo '</nav>';

		call_user_func( array( $this, 'render_' . $tab ) );
		echo '</div>';
	}

	/**
	 * Horizontal "widgets used / registered" bar. Pure CSS, no JS.
	 *
	 * @param string $slug  Plugin slug.
	 * @param array  $usage Overview::usage_for().
	 * @return string Escaped HTML ('' when the addon registers no widgets).
	 */
	public static function usage_bar( $slug, array $usage ) {
		if ( $usage['registered'] < 1 ) {
			return '';
		}
		$pct = $usage['used'] > 0 ? max( 2, 100 * $usage['used'] / $usage['registered'] ) : 0;
		/* translators: 1: used widget types, 2: registered widget types */
		$label = sprintf( __( '%1$d of %2$d widgets used', 'psukagfe-addon-guard-for-elementor' ), $usage['used'], $usage['registered'] );
		return sprintf(
			'<div class="psukagfe-bar psukagfe-bar--%1$s" role="img" aria-label="%2$s"><span style="width:%3$s%%"></span></div>',
			esc_attr( Overview::usage_tone( $slug, $usage ) ),
			esc_attr( $label ),
			esc_attr( sprintf( '%.1F', min( 100, $pct ) ) )
		);
	}

	private function render_overview() {
		$overview = new Overview( $this->plugin );
		$d        = $overview->get_data();
		$actions  = $overview->get_actions( $d );
		$url      = admin_url( 'tools.php?page=' . self::SLUG );

		echo '<div class="psukagfe-cards">';

		// Known vulnerabilities.
		if ( ! $d['feed_on'] ) {
			$this->card( 'neutral', 'shield', __( 'Known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ), __( 'Off', 'psukagfe-addon-guard-for-elementor' ), '<a href="' . esc_url( $url . '&tab=hardening' ) . '">' . esc_html__( 'Set up the check', 'psukagfe-addon-guard-for-elementor' ) . '</a>' );
		} elseif ( empty( $d['feed_status']['time'] ) ) {
			$this->card( 'neutral', 'shield', __( 'Known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ), '—', esc_html__( 'Data not downloaded yet', 'psukagfe-addon-guard-for-elementor' ) );
		} else {
			$total  = array_sum( wp_list_pluck( $d['vulns'], 'count' ) );
			$active = array_filter( wp_list_pluck( $d['vulns'], 'active' ) );
			$tone   = $active ? 'critical' : ( $total ? 'warn' : 'ok' );
			/* translators: %s: time ago */
			$sub = sprintf( __( 'Data updated %s ago', 'psukagfe-addon-guard-for-elementor' ), human_time_diff( (int) $d['feed_status']['time'] ) );
			$this->card( $tone, $total ? 'warning' : 'shield-alt', __( 'Known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ), (string) $total, esc_html( $sub ) );
		}

		// Updates.
		$names = array();
		foreach ( $d['updates'] as $slug => $version ) {
			$names[] = $d['addons'][ $slug ]['name'] . ' ' . $version;
		}
		$this->card(
			$names ? 'warn' : 'ok',
			'update',
			__( 'Updates available', 'psukagfe-addon-guard-for-elementor' ),
			(string) count( $names ),
			$names ? esc_html( implode( ', ', array_slice( $names, 0, 2 ) ) . ( count( $names ) > 2 ? '…' : '' ) ) : esc_html__( 'All Elementor addons are up to date', 'psukagfe-addon-guard-for-elementor' )
		);

		// Addons.
		/* translators: 1: active count, 2: inactive count */
		$this->card( 'neutral', 'admin-plugins', __( 'Elementor addons', 'psukagfe-addon-guard-for-elementor' ), (string) count( $d['addons'] ), esc_html( sprintf( __( '%1$d active, %2$d inactive', 'psukagfe-addon-guard-for-elementor' ), $d['active'], $d['inactive'] ) ) );

		// Blocked saves: last 30 days (the log itself keeps only the latest entries).
		$value = (string) $d['blocked']['last30'];
		if ( $d['blocked']['last30'] && $d['blocked']['last'] ) {
			/* translators: %s: time ago */
			$sub = '<a href="' . esc_url( $url . '&tab=hardening#psukagfe-blocked' ) . '">' . esc_html( sprintf( __( 'Last 30 days · latest %s ago', 'psukagfe-addon-guard-for-elementor' ), human_time_diff( $d['blocked']['last'] ) ) ) . '</a>';
		} else {
			$sub = $d['hardening']['block_unfiltered_save']['on'] ? esc_html__( 'Nothing blocked in the last 30 days', 'psukagfe-addon-guard-for-elementor' ) : esc_html__( 'Script blocking is off', 'psukagfe-addon-guard-for-elementor' );
		}
		$this->card( 'neutral', 'dismiss', __( 'Blocked script saves', 'psukagfe-addon-guard-for-elementor' ), $value, $sub );
		echo '</div>';

		// What to do first.
		echo '<div class="psukagfe-panel psukagfe-todo"><h2>' . esc_html__( 'What to do first', 'psukagfe-addon-guard-for-elementor' ) . '</h2>';
		if ( ! $actions ) {
			echo '<p class="psukagfe-todo__empty"><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span> ' . esc_html__( 'Nothing urgent. Keep WordPress and your addons updated.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		} else {
			echo '<ol class="psukagfe-todo__list">';
			foreach ( $actions as $a ) {
				$button = '#psukagfe-scan' === $a['url']
					? $this->scan_button( $a['label'], 'overview' )
					: sprintf( '<a class="button" href="%s">%s</a>', esc_url( $a['url'] ), esc_html( $a['label'] ) );
				printf(
					'<li class="psukagfe-todo__item psukagfe-todo__item--%1$s"><span class="psukagfe-dot" aria-hidden="true"></span><span class="psukagfe-todo__text">%2$s</span>%3$s</li>',
					esc_attr( $a['level'] ),
					esc_html( $a['text'] ),
					$button // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				);
			}
			echo '</ol>';
		}
		echo '</div>';

		echo '<div class="psukagfe-columns">';
		$this->render_usage_panel( $d );
		$this->render_hardening_panel( $d );
		echo '</div>';
	}

	private function render_usage_panel( array $d ) {
		echo '<div class="psukagfe-panel"><h2>' . esc_html__( 'Widgets used vs. loaded', 'psukagfe-addon-guard-for-elementor' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'An active addon loads all of its widgets, even the ones you never use.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		if ( empty( $d['scan'] ) ) {
			echo '<p>' . esc_html__( 'No scan results yet.', 'psukagfe-addon-guard-for-elementor' ) . '</p>' . $this->scan_button( __( 'Scan now', 'psukagfe-addon-guard-for-elementor' ), 'overview' ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
			echo '</div>';
			return;
		}

		$order = array( 'warn' => 0, 'low' => 1, 'ok' => 2, 'neutral' => 3, 'none' => 4 );
		$rows  = array();
		foreach ( $d['addons'] as $slug => $a ) {
			$tone   = $a['active'] ? Overview::usage_tone( $slug, $d['usage'][ $slug ] ) : 'none';
			$rows[] = array( $a['active'] ? $order[ $tone ] : 5, $slug, $a );
		}
		usort(
			$rows,
			function ( $x, $y ) {
				return $x[0] - $y[0];
			}
		);

		echo '<ul class="psukagfe-usage">';
		foreach ( $rows as $row ) {
			list( , $slug, $a ) = $row;
			$u = $d['usage'][ $slug ];
			if ( ! $a['active'] ) {
				$meta = __( 'inactive', 'psukagfe-addon-guard-for-elementor' );
			} elseif ( $u['registered'] < 1 ) {
				$meta = __( 'no widgets', 'psukagfe-addon-guard-for-elementor' );
			} else {
				/* translators: 1: used, 2: registered */
				$meta = sprintf( __( '%1$d / %2$d', 'psukagfe-addon-guard-for-elementor' ), $u['used'], $u['registered'] );
			}
			printf(
				'<li class="psukagfe-usage__row%1$s"><span class="psukagfe-usage__name">%2$s</span><span class="psukagfe-usage__meta">%3$s</span>%4$s</li>',
				$a['active'] ? '' : ' psukagfe-usage__row--inactive',
				esc_html( $a['name'] ),
				esc_html( $meta ),
				$a['active'] ? self::usage_bar( $slug, $u ) : '<div class="psukagfe-bar psukagfe-bar--none"></div>' // phpcs:ignore WordPress.Security.EscapeOutput -- usage_bar() escapes.
			);
		}
		echo '</ul>';
		printf(
			'<div class="psukagfe-panel__foot">%s %s</div>',
			/* translators: 1: number of documents, 2: date */
			esc_html( sprintf( __( 'Last scan: %1$d documents, %2$s.', 'psukagfe-addon-guard-for-elementor' ), (int) $d['scan']['scanned'], wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $d['scan']['time'] ) ) ),
			$this->scan_button( __( 'Scan again', 'psukagfe-addon-guard-for-elementor' ), 'overview', 'link' ) // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
		);
		echo '</div>';
	}

	private function render_hardening_panel( array $d ) {
		$labels    = array(
			'vuln_feed_enabled'      => __( 'Vulnerability check', 'psukagfe-addon-guard-for-elementor' ),
			'block_unfiltered_save'  => __( 'Block scripts from non-admin users', 'psukagfe-addon-guard-for-elementor' ),
			'restrict_risky_widgets' => __( 'Hide risky widgets from non-admins', 'psukagfe-addon-guard-for-elementor' ),
			'harden_form_uploads'    => __( 'Safe form uploads', 'psukagfe-addon-guard-for-elementor' ),
		);
		$available = array_filter( wp_list_pluck( $d['hardening'], 'available' ) );
		$on        = 0;
		foreach ( $d['hardening'] as $key => $h ) {
			$on += ( $h['available'] && $h['on'] ) ? 1 : 0;
		}
		$pct = $available ? round( 100 * $on / count( $available ) ) : 0;

		echo '<div class="psukagfe-panel"><h2>' . esc_html__( 'Hardening', 'psukagfe-addon-guard-for-elementor' ) . '</h2>';
		/* translators: 1: enabled count, 2: available count */
		printf( '<p class="description">%s</p>', esc_html( sprintf( __( '%1$d of %2$d enabled', 'psukagfe-addon-guard-for-elementor' ), $on, count( $available ) ) ) );
		printf( '<div class="psukagfe-bar psukagfe-bar--accent" role="img" aria-hidden="true"><span style="width:%s%%"></span></div>', esc_attr( (string) $pct ) );
		echo '<ul class="psukagfe-checklist">';
		foreach ( $labels as $key => $label ) {
			$h = $d['hardening'][ $key ];
			if ( ! $h['available'] ) {
				$state = 'na';
				$icon  = 'minus';
				$label .= ' — ' . __( 'needs Elementor Pro', 'psukagfe-addon-guard-for-elementor' );
				$sr    = __( 'not available', 'psukagfe-addon-guard-for-elementor' );
			} elseif ( $h['on'] ) {
				$state = 'on';
				$icon  = 'yes-alt';
				$sr    = __( 'on', 'psukagfe-addon-guard-for-elementor' );
			} else {
				$state = 'off';
				$icon  = 'marker';
				$sr    = __( 'off', 'psukagfe-addon-guard-for-elementor' );
			}
			printf(
				'<li class="psukagfe-checklist__item psukagfe-checklist__item--%1$s"><span class="dashicons dashicons-%2$s" aria-hidden="true"></span> %3$s <span class="screen-reader-text">(%4$s)</span></li>',
				esc_attr( $state ),
				esc_attr( $icon ),
				esc_html( $label ),
				esc_html( $sr )
			);
		}
		echo '</ul>';
		printf( '<p class="psukagfe-panel__foot"><a href="%s">%s</a></p>', esc_url( admin_url( 'tools.php?page=' . self::SLUG . '&tab=hardening' ) ), esc_html__( 'Manage hardening', 'psukagfe-addon-guard-for-elementor' ) );
		echo '</div>';
	}

	/**
	 * @param string $tone  ok|warn|critical|neutral.
	 * @param string $icon  Dashicon name without prefix.
	 * @param string $label Card label (plain text).
	 * @param string $value Big number (plain text).
	 * @param string $sub   Escaped HTML.
	 */
	private function card( $tone, $icon, $label, $value, $sub ) {
		printf(
			'<div class="psukagfe-card psukagfe-card--%1$s"><div class="psukagfe-card__label"><span class="dashicons dashicons-%2$s" aria-hidden="true"></span> %3$s</div><div class="psukagfe-card__value">%4$s</div><div class="psukagfe-card__sub">%5$s</div></div>',
			esc_attr( $tone ),
			esc_attr( $icon ),
			esc_html( $label ),
			esc_html( $value ),
			$sub // phpcs:ignore WordPress.Security.EscapeOutput -- callers pass escaped HTML.
		);
	}

	/**
	 * @return string Escaped HTML form with a nonce.
	 */
	private function scan_button( $label, $return_tab, $style = 'button' ) {
		return sprintf(
			'<form method="post" action="%1$s" class="psukagfe-inline-form"><input type="hidden" name="action" value="psukagfe_scan"><input type="hidden" name="return_tab" value="%2$s">%3$s<button type="submit" class="%4$s">%5$s</button></form>',
			esc_url( admin_url( 'admin-post.php' ) ),
			esc_attr( $return_tab ),
			wp_nonce_field( 'psukagfe_scan', '_wpnonce', true, false ),
			'link' === $style ? 'button-link' : 'button',
			esc_html( $label )
		);
	}

	private function render_addons() {
		$addons  = $this->plugin->inventory->get_addons();
		$summary = $this->plugin->scanner->summarize_by_owner();
		$vulns   = $this->plugin->vulns->check( $addons );
		$feed_on = Settings::get( 'vuln_feed_enabled' ) && $this->plugin->vulns->has_key();

		$this->render_vuln_status( $feed_on );

		$rows = array();
		foreach ( $addons as $a ) {
			$list      = isset( $vulns[ $a['slug'] ] ) ? $vulns[ $a['slug'] ] : array();
			$advice    = $this->plugin->inventory->advise( $a, $summary );
			$attention = Overview::row_attention( $a, $list, $advice );
			$override  = Overview::vuln_advice( $a, $list );
			if ( $override ) {
				$advice = array_merge( $advice, $override ); // Keep the usage text, replace level and recommendation.
			}
			$rows[]    = array( $attention, $a, $list, $advice );
		}
		usort(
			$rows,
			function ( $x, $y ) {
				return array( $x[0]['rank'], $x[1]['name'] ) <=> array( $y[0]['rank'], $y[1]['name'] );
			}
		);

		$attention_count = count(
			array_filter(
				$rows,
				function ( $r ) {
					return '' !== $r[0]['tone'];
				}
			)
		);
		/* translators: %d: number of addons */
		$summary_text = sprintf( _n( '%d Elementor addon.', '%d Elementor addons.', count( $rows ), 'psukagfe-addon-guard-for-elementor' ), count( $rows ) ) . ' ' . ( $attention_count
			/* translators: %d: number of addons that need attention */
			? sprintf( _n( '%d needs attention.', '%d need attention.', $attention_count, 'psukagfe-addon-guard-for-elementor' ), $attention_count )
			: __( 'Nothing urgent.', 'psukagfe-addon-guard-for-elementor' ) );
		printf( '<p class="psukagfe-table-summary">%s</p>', esc_html( $summary_text ) );

		echo '<div class="psukagfe-table-wrap"><table class="widefat psukagfe-addons"><thead><tr>';
		$heads = array(
			'addon'  => __( 'Addon', 'psukagfe-addon-guard-for-elementor' ),
			'ver'    => __( 'Version', 'psukagfe-addon-guard-for-elementor' ),
			'status' => __( 'Status', 'psukagfe-addon-guard-for-elementor' ),
			'usage'  => __( 'Usage', 'psukagfe-addon-guard-for-elementor' ),
			'vulns'  => __( 'Known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ),
			'advice' => __( 'Recommendation', 'psukagfe-addon-guard-for-elementor' ),
		);
		foreach ( $heads as $key => $th ) {
			printf( '<th scope="col" class="psukagfe-col-%s">%s</th>', esc_attr( $key ), esc_html( $th ) );
		}
		echo '</tr></thead><tbody>';

		foreach ( $rows as $row ) {
			list( $attention, $a, $list, $advice ) = $row;
			$version = esc_html( $a['version'] );
			if ( '' !== $a['update'] ) {
				$version .= sprintf(
					'<br><a class="psukagfe-pill psukagfe-pill--warn" href="%s">%s</a>',
					esc_url( admin_url( 'update-core.php' ) ),
					/* translators: %s: new version */
					esc_html( sprintf( __( 'Update to %s', 'psukagfe-addon-guard-for-elementor' ), $a['update'] ) )
				);
			}
			printf(
				'<tr class="%1$s"><td><strong>%2$s</strong><br><code class="psukagfe-slug">%3$s</code></td><td>%4$s</td><td>%5$s</td><td>%6$s</td><td>%7$s</td><td><span class="psukagfe-level psukagfe-level--%8$s">%9$s</span></td></tr>',
				esc_attr( $attention['tone'] ? 'psukagfe-row psukagfe-row--' . $attention['tone'] : 'psukagfe-row' ),
				esc_html( $a['name'] ),
				esc_html( $a['slug'] ),
				$version, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				$a['active']
					? '<span class="psukagfe-pill psukagfe-pill--ok">' . esc_html__( 'Active', 'psukagfe-addon-guard-for-elementor' ) . '</span>'
					: '<span class="psukagfe-pill">' . esc_html__( 'Inactive', 'psukagfe-addon-guard-for-elementor' ) . '</span>',
				( $a['active'] && $summary ? self::usage_bar( $a['slug'], Overview::usage_for( $a['slug'], $summary ) ) : '' ) . '<span class="psukagfe-muted">' . esc_html( $advice['usage'] ) . '</span>', // phpcs:ignore WordPress.Security.EscapeOutput -- usage_bar() escapes.
				$this->vuln_cell( $feed_on, $list, $a['active'] ), // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
				esc_attr( $advice['level'] ),
				esc_html( $advice['text'] )
			);
		}
		echo '</tbody></table></div>';

		if ( $feed_on ) {
			printf(
				'<p class="description">%s <a href="%s" target="_blank" rel="noopener noreferrer">%s</a></p>',
				esc_html__( 'Vulnerability data: Copyright 2012-2026 Defiant Inc. (Wordfence Intelligence), used under the Defiant licence; CVE records Copyright The MITRE Corporation.', 'psukagfe-addon-guard-for-elementor' ),
				esc_url( Vulnerability_Feed::LICENSE_URL ),
				esc_html__( 'Licence terms', 'psukagfe-addon-guard-for-elementor' )
			);
		}

		if ( ! empty( $summary['orphaned'] ) ) {
			echo '<h2>' . esc_html__( 'Orphaned widgets', 'psukagfe-addon-guard-for-elementor' ) . '</h2><p>' . esc_html__( 'These widgets are saved in your content, but no active plugin registers them — a deactivated or deleted addon, or a widget that needs another plugin to be active. They render as empty on the frontend.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
			$this->render_usage_table( $summary['orphaned'], array() );
		}
	}

	private function render_vuln_status( $feed_on ) {
		if ( ! $feed_on ) {
			echo '<p class="description">' . esc_html__( 'Known-vulnerability check is off. Enable it and add your free Wordfence Intelligence API key on the Hardening tab.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
			return;
		}
		$status = $this->plugin->vulns->get_status();
		echo '<div class="psukagfe-feed-status"><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="psukagfe_vuln_refresh">';
		wp_nonce_field( 'psukagfe_vuln_refresh' );
		if ( $status ) {
			printf(
				'<span class="%s">%s</span> <small>(%s)</small> ',
				$status['ok'] ? '' : 'psukagfe-warn',
				esc_html( $status['message'] ),
				esc_html( wp_date( 'Y-m-d H:i', (int) $status['time'] ) )
			);
		} else {
			echo esc_html__( 'The vulnerability feed has not been downloaded yet.', 'psukagfe-addon-guard-for-elementor' ) . ' ';
		}
		submit_button( __( 'Update vulnerability data', 'psukagfe-addon-guard-for-elementor' ), 'secondary small', 'submit', false );
		echo '</form></div>';
	}

	/**
	 * @param bool  $feed_on Whether the check is enabled.
	 * @param array $list    Vulnerabilities for one addon.
	 * @param bool  $active  Whether the addon is active (active + vulnerable is critical).
	 * @return string Escaped HTML.
	 */
	private function vuln_cell( $feed_on, array $list, $active ) {
		if ( ! $feed_on ) {
			return '<span class="psukagfe-muted">—</span>';
		}
		if ( ! $list ) {
			return '<span class="psukagfe-level psukagfe-level--ok">' . esc_html__( 'None known', 'psukagfe-addon-guard-for-elementor' ) . '</span>';
		}
		$real  = 0;
		$items = array();
		foreach ( $list as $v ) {
			$real += empty( $v['informational'] ) ? 1 : 0;
			$fix   = $v['patched']
				/* translators: %s: version list */
				? sprintf( __( 'fixed in %s', 'psukagfe-addon-guard-for-elementor' ), implode( ', ', $v['patched'] ) )
				: __( 'no fix yet', 'psukagfe-addon-guard-for-elementor' );
			if ( ! empty( $v['informational'] ) ) {
				$fix .= ', ' . __( 'informational', 'psukagfe-addon-guard-for-elementor' );
			}
			$items[] = sprintf(
				'<li><a href="%s" target="_blank" rel="noopener noreferrer">%s</a> <small>(%s)</small></li>',
				esc_url( $v['link'] ),
				esc_html( $v['title'] ),
				esc_html( $fix )
			);
		}
		$level = ! $real ? 'info' : ( $active ? 'critical' : 'warn' );
		/* translators: %d: count */
		$label = sprintf( _n( '%d vulnerability', '%d vulnerabilities', count( $list ), 'psukagfe-addon-guard-for-elementor' ), count( $list ) );
		return sprintf(
			'<details class="psukagfe-vulns"><summary><span class="psukagfe-level psukagfe-level--%1$s">%2$s</span> <span class="psukagfe-vulns__toggle">%3$s</span></summary><ul>%4$s</ul></details>',
			esc_attr( $level ),
			esc_html( $label ),
			esc_html__( 'details', 'psukagfe-addon-guard-for-elementor' ),
			implode( '', $items )
		);
	}

	private function render_widgets() {
		$result = $this->plugin->scanner->get_last_result();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="psukagfe_scan">';
		wp_nonce_field( 'psukagfe_scan' );
		submit_button( __( 'Scan now', 'psukagfe-addon-guard-for-elementor' ), 'secondary' );
		echo '</form>';

		if ( empty( $result['widgets'] ) ) {
			echo '<p>' . esc_html__( 'No scan results yet.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
			return;
		}
		/* translators: 1: number of documents, 2: date */
		printf( '<p>' . esc_html__( 'Scanned %1$d documents on %2$s.', 'psukagfe-addon-guard-for-elementor' ) . '</p>', (int) $result['scanned'], esc_html( wp_date( 'Y-m-d H:i', $result['time'] ) ) );
		$this->render_usage_table( $result['widgets'], isset( $result['owners'] ) ? $result['owners'] : array() );
	}

	/**
	 * @param array<string, array<int,int>> $widgets widget type => [post_id => instances].
	 * @param array<string, string>         $owners  widget type => owner slug.
	 */
	private function render_usage_table( array $widgets, array $owners ) {
		echo '<table class="widefat striped"><thead><tr><th>Widget</th><th>' . esc_html__( 'Addon', 'psukagfe-addon-guard-for-elementor' ) . '</th><th>' . esc_html__( 'Instances', 'psukagfe-addon-guard-for-elementor' ) . '</th><th>' . esc_html__( 'Posts', 'psukagfe-addon-guard-for-elementor' ) . '</th></tr></thead><tbody>';
		foreach ( $widgets as $type => $posts ) {
			$links = array();
			foreach ( array_keys( $posts ) as $pid ) {
				$title   = get_the_title( $pid );
				$links[] = sprintf( '<a href="%s">%s</a>', esc_url( (string) get_edit_post_link( $pid ) ), esc_html( $title ? $title : '#' . $pid ) );
			}
			if ( ! isset( $owners[ $type ] ) ) {
				$owner = '<span class="psukagfe-warn">' . esc_html__( 'not registered', 'psukagfe-addon-guard-for-elementor' ) . '</span>';
				$hint  = \Psukagfe\Widget_Scanner::required_plugin_hint( $type );
				if ( $hint ) {
					/* translators: %s: plugin name */
					$owner .= '<br>' . esc_html( sprintf( __( 'needs %s', 'psukagfe-addon-guard-for-elementor' ), $hint ) );
				}
			} elseif ( Widget_Owners::OWNER_THEME === $owners[ $type ] ) {
				$owner = esc_html__( 'theme', 'psukagfe-addon-guard-for-elementor' );
			} elseif ( Widget_Owners::OWNER_UNKNOWN === $owners[ $type ] ) {
				$owner = esc_html__( 'unknown', 'psukagfe-addon-guard-for-elementor' );
			} else {
				$owner = '<code>' . esc_html( $owners[ $type ] ) . '</code>';
			}
			printf( '<tr><td><code>%s</code></td><td>%s</td><td>%d</td><td>%s</td></tr>', esc_html( $type ), $owner, (int) array_sum( $posts ), implode( ', ', $links ) ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
		}
		echo '</tbody></table>';
	}

	/** Read-only status of the Elementor Pro forms upload folder. Only shown when Elementor Pro is active. */
	private function render_upload_dir_status() {
		if ( ! defined( 'ELEMENTOR_PRO_VERSION' ) ) {
			return;
		}
		$s = Hardening::upload_dir_status();
		echo '<div class="psukagfe-hcard__extra"><strong>' . esc_html__( 'Form uploads folder', 'psukagfe-addon-guard-for-elementor' ) . '</strong>';
		printf( '<p><code>%s</code></p>', esc_html( $s['path'] ) );
		if ( ! $s['exists'] ) {
			echo '<p>' . esc_html__( 'The folder does not exist yet: Elementor Pro creates it, with protection files, on the first form upload.', 'psukagfe-addon-guard-for-elementor' ) . '</p></div>';
			return;
		}
		$rows = array(
			array( $s['index'], __( 'index.php (blocks directory listing)', 'psukagfe-addon-guard-for-elementor' ) ),
			array( $s['htaccess'], __( '.htaccess (forces download instead of opening files in the browser; Apache/LiteSpeed only)', 'psukagfe-addon-guard-for-elementor' ) ),
		);
		echo '<ul>';
		foreach ( $rows as $row ) {
			printf( '<li>%s %s</li>', $row[0] ? '&#10003;' : '&#9888;', esc_html( $row[1] ) );
		}
		echo '</ul>';
		if ( ! $s['apache'] ) {
			echo '<p class="description">' . esc_html__( 'This server may not be Apache: .htaccess rules may be ignored. Ask your host to deny script execution and set "Content-Disposition: attachment" for this folder.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		} elseif ( ! $s['index'] || ! $s['htaccess'] ) {
			echo '<p class="description">' . esc_html__( 'A protection file is missing. Elementor Pro recreates both files only when index.php is missing; this plugin never writes .htaccess for you.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		}
		echo '</div>';
	}

	/**
	 * Accessible on/off switch: a real checkbox styled as a toggle.
	 *
	 * @return string Escaped HTML.
	 */
	private function switch_html( $key, $on, $available ) {
		return sprintf(
			'<span class="psukagfe-switch"><input type="checkbox" role="switch" id="psukagfe-%1$s" name="%2$s[%1$s]" value="1"%3$s%4$s><span class="psukagfe-switch__track" aria-hidden="true"></span><span class="psukagfe-switch__state" aria-hidden="true"><span class="psukagfe-switch__on">%5$s</span><span class="psukagfe-switch__off">%6$s</span></span></span>',
			esc_attr( $key ),
			esc_attr( Plugin::OPTION_SETTINGS ),
			checked( $on && $available, true, false ),
			$available ? '' : ' disabled',
			esc_html__( 'On', 'psukagfe-addon-guard-for-elementor' ),
			esc_html__( 'Off', 'psukagfe-addon-guard-for-elementor' )
		);
	}

	/**
	 * @param string $key       Setting key.
	 * @param array  $card      title/what/affects (plain text).
	 * @param array  $hint      Overview::hardening_hints() item.
	 * @param bool   $available Whether the protection applies to this site.
	 * @param string $extra     Escaped HTML appended to the card.
	 */
	private function hardening_card( $key, array $card, array $hint, $available, $extra ) {
		$on      = (bool) Settings::get( $key ) && $available;
		$classes = 'psukagfe-hcard' . ( $on ? ' is-on' : '' ) . ( $available ? '' : ' is-na' );
		$badge   = '';
		if ( ! $on && $available && $hint['recommended'] ) {
			$badge = '<span class="psukagfe-pill psukagfe-pill--accent">' . esc_html__( 'Recommended', 'psukagfe-addon-guard-for-elementor' ) . '</span>';
		}
		printf(
			'<div class="%1$s"><div class="psukagfe-hcard__head"><label class="psukagfe-hcard__title" for="psukagfe-%2$s">%3$s</label>%4$s%5$s</div><p>%6$s</p><dl class="psukagfe-hcard__meta"><dt>%7$s</dt><dd>%8$s</dd><dt>%9$s</dt><dd>%10$s</dd></dl>%11$s</div>',
			esc_attr( $classes ),
			esc_attr( $key ),
			esc_html( $card['title'] ),
			$badge, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
			$this->switch_html( $key, $on, $available ), // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
			esc_html( $card['what'] ),
			esc_html__( 'Affects', 'psukagfe-addon-guard-for-elementor' ),
			esc_html( $card['affects'] ),
			esc_html__( 'On this site', 'psukagfe-addon-guard-for-elementor' ),
			esc_html( $hint['hint'] ),
			$extra // phpcs:ignore WordPress.Security.EscapeOutput -- built from escaped output.
		);
	}

	private function render_hardening() {
		$has_pro = defined( 'ELEMENTOR_PRO_VERSION' );
		$hints   = Overview::hardening_hints( (array) $this->plugin->scanner->get_last_result(), \Psukagfe\Site_Health::editors_without_unfiltered_html(), $has_pro );
		$cards   = array(
			'block_unfiltered_save'  => array(
				'title'   => __( 'Block scripts from non-admin users', 'psukagfe-addon-guard-for-elementor' ),
				'what'    => __( 'Rejects new JavaScript (script tags, event handlers, javascript: links) in Elementor data saved by users without the unfiltered_html capability. This stops the most common Elementor addon attack: stored XSS through widget settings. Every blocked attempt is logged below.', 'psukagfe-addon-guard-for-elementor' ),
				'affects' => __( 'Authors, contributors and custom roles without unfiltered HTML. Administrators are never blocked; existing content is not changed.', 'psukagfe-addon-guard-for-elementor' ),
			),
			'restrict_risky_widgets' => array(
				'title'   => __( 'Hide risky widgets from non-admins', 'psukagfe-addon-guard-for-elementor' ),
				'what'    => __( 'Hides the HTML, Shortcode and Code Highlight widgets in the Elementor widget panel for everyone except administrators. These widgets accept raw markup by design. Widgets already on your pages keep working.', 'psukagfe-addon-guard-for-elementor' ),
				'affects' => __( 'Editors, authors and other non-admin users of the Elementor editor.', 'psukagfe-addon-guard-for-elementor' ),
			),
			'harden_form_uploads'    => array(
				'title'   => __( 'Safe form uploads', 'psukagfe-addon-guard-for-elementor' ),
				/* translators: %s: list of file extensions */
				'what'    => sprintf( __( 'Accepts only %s in file fields of the classic Elementor Pro Form widget and checks that the file content matches its extension, so a script renamed to .jpg is rejected. Do not rely on it for atomic forms (Elementor 4).', 'psukagfe-addon-guard-for-elementor' ), implode( ', ', Hardening::SAFE_UPLOAD_EXT ) ),
				'affects' => __( 'Visitors who upload files through classic Elementor Pro forms.', 'psukagfe-addon-guard-for-elementor' ),
			),
		);

		// Same count as the Overview checklist: the three protections plus the vulnerability check.
		$on = 0;
		foreach ( array( 'block_unfiltered_save', 'restrict_risky_widgets', 'harden_form_uploads', 'vuln_feed_enabled' ) as $key ) {
			$on += ( Settings::get( $key ) && ( 'harden_form_uploads' !== $key || $has_pro ) ) ? 1 : 0;
		}
		$available = $has_pro ? 4 : 3;
		/* translators: 1: enabled count, 2: available count */
		printf( '<p class="psukagfe-hardening-head">%s</p>', esc_html( sprintf( __( '%1$d of %2$d enabled. Everything here is off by default and changes nothing until you turn it on.', 'psukagfe-addon-guard-for-elementor' ), $on, $available ) ) );

		echo '<form method="post" action="options.php" id="psukagfe-settings">';
		settings_fields( 'psukagfe' );
		echo '<h2>' . esc_html__( 'Protections', 'psukagfe-addon-guard-for-elementor' ) . '</h2><div class="psukagfe-hcards">';
		foreach ( $cards as $key => $card ) {
			$extra = '';
			if ( 'harden_form_uploads' === $key && $has_pro ) {
				ob_start();
				$this->render_upload_dir_status();
				$extra = (string) ob_get_clean();
			}
			$this->hardening_card( $key, $card, $hints[ $key ], 'harden_form_uploads' !== $key || $has_pro, $extra );
		}
		echo '</div>';

		// Vulnerability check: toggle, key and feed status in one place.
		$vulns   = $this->plugin->vulns;
		$feed_on = Settings::get( 'vuln_feed_enabled' );
		$status  = $vulns->get_status();
		echo '<h2>' . esc_html__( 'Vulnerability check', 'psukagfe-addon-guard-for-elementor' ) . '</h2>';
		printf( '<div class="psukagfe-hcard psukagfe-hcard--wide%s">', $feed_on ? ' is-on' : '' );
		echo '<div class="psukagfe-hcard__head"><label class="psukagfe-hcard__title" for="psukagfe-vuln_feed_enabled">' . esc_html__( 'Check addons against Wordfence Intelligence', 'psukagfe-addon-guard-for-elementor' ) . '</label>';
		echo $this->switch_html( 'vuln_feed_enabled', (bool) $feed_on, true ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
		echo '</div>';
		echo '<p>' . esc_html__( 'Once a week the plugin downloads the public Wordfence vulnerability feed and compares it with your installed Elementor addons on your server. No site data, plugin list or URLs are sent.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		printf(
			'<p class="psukagfe-key"><label for="psukagfe-wf-key">%1$s</label><br><input type="password" id="psukagfe-wf-key" name="%2$s" value="" autocomplete="off" class="regular-text" placeholder="%3$s"> %6$s</p><p class="description">%4$s <a href="https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/" target="_blank" rel="noopener noreferrer">%5$s</a></p>',
			esc_html__( 'Wordfence Intelligence API key', 'psukagfe-addon-guard-for-elementor' ),
			esc_attr( Vulnerability_Feed::KEY_OPTION ),
			esc_attr( $vulns->has_key() ? $vulns->masked_key() : '' ),
			esc_html__( 'Free key from your wordfence.com account (Account → Integrations). Leave empty to keep the saved key.', 'psukagfe-addon-guard-for-elementor' ),
			esc_html__( 'How to get a key', 'psukagfe-addon-guard-for-elementor' ),
			$vulns->has_key() ? '<label class="psukagfe-remove-key"><input type="checkbox" name="psukagfe_wf_api_key_remove" value="1"> ' . esc_html__( 'Remove saved key', 'psukagfe-addon-guard-for-elementor' ) . '</label>' : ''
		);
		if ( $feed_on && $vulns->has_key() ) {
			echo '<div class="psukagfe-feed-line">';
			if ( $status ) {
				printf(
					'<span class="dashicons dashicons-%1$s" aria-hidden="true"></span> <span class="%2$s">%3$s</span> <span class="psukagfe-muted">(%4$s)</span> ',
					$status['ok'] ? 'yes-alt' : 'warning',
					$status['ok'] ? '' : 'psukagfe-warn',
					esc_html( $status['message'] ),
					esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $status['time'] ) )
				);
			} else {
				echo esc_html__( 'The vulnerability feed has not been downloaded yet.', 'psukagfe-addon-guard-for-elementor' ) . ' ';
			}
			echo '<button type="submit" class="button button-small" form="psukagfe-refresh">' . esc_html__( 'Update now', 'psukagfe-addon-guard-for-elementor' ) . '</button></div>';
		}
		echo '<p class="psukagfe-muted">' . esc_html__( 'Vulnerability data: Copyright 2012-2026 Defiant Inc. (Wordfence Intelligence), used under the Defiant licence; CVE records Copyright The MITRE Corporation.', 'psukagfe-addon-guard-for-elementor' ) . ' <a href="' . esc_url( Vulnerability_Feed::LICENSE_URL ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Licence terms', 'psukagfe-addon-guard-for-elementor' ) . '</a></p>';
		echo '</div>';

		submit_button( __( 'Save changes', 'psukagfe-addon-guard-for-elementor' ) );
		echo '</form>';

		// Separate form for the feed refresh button above (forms cannot be nested).
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="psukagfe-refresh"><input type="hidden" name="action" value="psukagfe_vuln_refresh"><input type="hidden" name="return_tab" value="hardening">';
		wp_nonce_field( 'psukagfe_vuln_refresh' );
		echo '</form>';

		$this->render_blocked_log();
	}

	/**
	 * 30-day chart of blocked attempts. Inline SVG drawn on the server: no JS, no chart library.
	 *
	 * @param array<string, int> $daily 'Y-m-d' => count, oldest first.
	 * @return string Escaped SVG.
	 */
	public static function daily_chart( array $daily ) {
		$max   = max( 1, max( $daily ? $daily : array( 0 ) ) );
		$total = array_sum( $daily );
		$step  = 10;
		$h     = 60;
		$bars  = '';
		$i     = 0;
		foreach ( $daily as $day => $count ) {
			$bar_h = $count ? max( 3, (int) round( ( $h - 4 ) * $count / $max ) ) : 1;
			$label = wp_date( get_option( 'date_format' ), strtotime( $day . ' 12:00:00' ) );
			/* translators: 1: date, 2: number of blocked attempts */
			$title = sprintf( _n( '%1$s: %2$d blocked', '%1$s: %2$d blocked', $count, 'psukagfe-addon-guard-for-elementor' ), $label, $count );
			$bars .= sprintf(
				'<rect class="%1$s" x="%2$d" y="%3$d" width="%4$d" height="%5$d" rx="1"><title>%6$s</title></rect>',
				$count ? 'psukagfe-chart__bar' : 'psukagfe-chart__zero',
				$i * $step + 1,
				$h - $bar_h,
				$step - 2,
				$bar_h,
				esc_html( $title )
			);
			++$i;
		}
		/* translators: 1: total blocked attempts, 2: number of days */
		$summary = sprintf( _n( '%1$d blocked attempt in the last %2$d days', '%1$d blocked attempts in the last %2$d days', $total, 'psukagfe-addon-guard-for-elementor' ), $total, count( $daily ) );
		return sprintf(
			'<svg class="psukagfe-chart" viewBox="0 0 %1$d %2$d" preserveAspectRatio="none" role="img" aria-label="%3$s">%4$s</svg>',
			$i * $step,
			$h,
			esc_attr( $summary ),
			$bars
		);
	}

	private function render_blocked_log() {
		$guard = $this->plugin->hardening->save_guard();
		$log   = $guard->get_log();
		$daily = $guard->get_daily();
		$total = array_sum( $daily );
		$on    = (bool) Settings::get( 'block_unfiltered_save' );

		echo '<h2 id="psukagfe-blocked">' . esc_html__( 'Blocked save attempts', 'psukagfe-addon-guard-for-elementor' ) . '</h2>';
		echo '<div class="psukagfe-panel psukagfe-hcard--wide">';
		if ( $total ) {
			$peak_day = array_search( max( $daily ), $daily, true );
			printf(
				'<p><strong>%1$s</strong> %2$s</p>',
				/* translators: %d: number of blocked attempts */
				esc_html( sprintf( _n( '%d attempt blocked in the last 30 days.', '%d attempts blocked in the last 30 days.', $total, 'psukagfe-addon-guard-for-elementor' ), $total ) ),
				/* translators: 1: count, 2: date */
				esc_html( sprintf( __( 'Busiest day: %1$d on %2$s.', 'psukagfe-addon-guard-for-elementor' ), max( $daily ), wp_date( get_option( 'date_format' ), strtotime( $peak_day . ' 12:00:00' ) ) ) )
			);
		} else {
			echo '<p>' . esc_html__( 'Nothing blocked in the last 30 days.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		}
		if ( ! $on ) {
			echo '<p class="psukagfe-muted"><span class="dashicons dashicons-info-outline" aria-hidden="true"></span> ' . esc_html__( 'Script blocking is off, so new attempts are not blocked or counted.', 'psukagfe-addon-guard-for-elementor' ) . '</p>';
		}
		echo self::daily_chart( $daily ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped inside.
		$days = array_keys( $daily );
		printf(
			'<div class="psukagfe-chart__axis"><span>%s</span><span>%s</span></div>',
			esc_html( wp_date( get_option( 'date_format' ), strtotime( reset( $days ) . ' 12:00:00' ) ) ),
			esc_html__( 'Today', 'psukagfe-addon-guard-for-elementor' )
		);
		echo '</div>';

		if ( empty( $log ) ) {
			return;
		}
		/* translators: %d: number of entries kept */
		echo '<h3>' . esc_html( sprintf( __( 'Latest %d attempts', 'psukagfe-addon-guard-for-elementor' ), \Psukagfe\Save_Guard::LOG_MAX ) ) . '</h3>';
		/* translators: %d: number of days */
		echo '<p class="psukagfe-muted">' . esc_html( sprintf( __( 'Entries are deleted after %d days.', 'psukagfe-addon-guard-for-elementor' ), \Psukagfe\Save_Guard::LOG_DAYS ) ) . '</p>';
		echo '<div class="psukagfe-table-wrap"><table class="widefat striped psukagfe-log"><thead><tr>';
		foreach ( array( __( 'When', 'psukagfe-addon-guard-for-elementor' ), __( 'User', 'psukagfe-addon-guard-for-elementor' ), __( 'Page', 'psukagfe-addon-guard-for-elementor' ), __( 'What was blocked', 'psukagfe-addon-guard-for-elementor' ), __( 'Where in the data', 'psukagfe-addon-guard-for-elementor' ) ) as $th ) {
			echo '<th scope="col">' . esc_html( $th ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $log as $row ) {
			$user = get_userdata( (int) $row['user'] );
			$gone = (int) $row['user']
				/* translators: %d: user ID */
				? sprintf( __( 'Deleted user (#%d)', 'psukagfe-addon-guard-for-elementor' ), (int) $row['user'] )
				: __( 'Unknown or erased user', 'psukagfe-addon-guard-for-elementor' );
			$who  = $user
				? esc_html( $user->display_name ) . '<br><span class="psukagfe-muted">' . esc_html( $user->user_login . ' · ' . implode( ', ', $user->roles ) ) . '</span>'
				: '<span class="psukagfe-muted">' . esc_html( $gone ) . '</span>';
			$post = (int) $row['post'];
			if ( ! $post ) {
				$where = '—';
			} elseif ( get_post( $post ) ) {
				$where = '<a href="' . esc_url( (string) get_edit_post_link( $post ) ) . '">' . esc_html( get_the_title( $post ) ? get_the_title( $post ) : '#' . $post ) . '</a>';
			} else {
				/* translators: %d: post ID */
				$where = '<span class="psukagfe-muted">' . esc_html( sprintf( __( 'Deleted page (#%d)', 'psukagfe-addon-guard-for-elementor' ), $post ) ) . '</span>';
			}
			$via = 'editor' === $row['via'] ? __( 'Elementor editor', 'psukagfe-addon-guard-for-elementor' ) : __( 'direct data write', 'psukagfe-addon-guard-for-elementor' );
			printf(
				'<tr><td><span title="%1$s">%2$s</span></td><td>%3$s</td><td>%4$s</td><td>%5$s<br><span class="psukagfe-pill">%6$s</span></td><td><code>%7$s</code></td></tr>',
				esc_attr( wp_date( 'Y-m-d H:i:s', (int) $row['time'] ) ),
				/* translators: %s: time ago */
				esc_html( sprintf( __( '%s ago', 'psukagfe-addon-guard-for-elementor' ), human_time_diff( (int) $row['time'] ) ) ),
				$who, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				$where, // phpcs:ignore WordPress.Security.EscapeOutput -- escaped above.
				esc_html( ucfirst( (string) $row['reason'] ) ),
				esc_html( $via ),
				esc_html( $row['path'] )
			);
		}
		echo '</tbody></table></div>';
	}
}
