<?php
/**
 * Data for the Overview tab: status counters, per-addon usage and a short, prioritized to-do list.
 * Pure data (no HTML) so it can be tested; reads only what the plugin already stores.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Overview {

	/** How many actions the "What to do first" block shows. */
	const MAX_ACTIONS = 3;

	/** @var Plugin */
	private $plugin;

	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	/**
	 * @return array{
	 *   addons: array, active: int, inactive: int, updates: array, feed_on: bool, feed_status: array,
	 *   vulns: array<string, array{count:int, fixed:string, active:bool, name:string}>, scan: array,
	 *   usage: array<string, array{used:int, registered:int, instances:int, pages:int}>,
	 *   blocked: array{count:int, last:int, last30:int}, hardening: array<string, array{on:bool, available:bool}>
	 * }
	 */
	public function get_data() {
		$addons  = $this->plugin->inventory->get_addons();
		$summary = $this->plugin->scanner->summarize_by_owner();
		$feed_on = Settings::get( 'vuln_feed_enabled' ) && $this->plugin->vulns->has_key();

		$active  = 0;
		$updates = array();
		foreach ( $addons as $slug => $a ) {
			$active += $a['active'] ? 1 : 0;
			if ( '' !== $a['update'] ) {
				$updates[ $slug ] = $a['update'];
			}
		}

		$vulns = array();
		if ( $feed_on ) {
			foreach ( $this->plugin->vulns->check( $addons ) as $slug => $list ) {
				$real  = array_filter(
					$list,
					function ( $v ) {
						return empty( $v['informational'] );
					}
				);
				$fixed = array();
				foreach ( $real as $v ) {
					$fixed = array_merge( $fixed, (array) $v['patched'] );
				}
				usort( $fixed, 'version_compare' );
				if ( $real && isset( $addons[ $slug ] ) ) {
					$vulns[ $slug ] = array(
						'count'  => count( $real ),
						'fixed'  => $fixed ? (string) end( $fixed ) : '',
						'active' => (bool) $addons[ $slug ]['active'],
						'name'   => $addons[ $slug ]['name'],
					);
				}
			}
		}

		$usage = array();
		foreach ( $addons as $slug => $a ) {
			$usage[ $slug ] = self::usage_for( $slug, $summary );
		}

		$guard = $this->plugin->hardening->save_guard();
		$log   = $guard->get_log();
		$hardening = array(
			'vuln_feed_enabled'      => array( 'on' => $feed_on, 'available' => true ),
			'block_unfiltered_save'  => array( 'on' => (bool) Settings::get( 'block_unfiltered_save' ), 'available' => true ),
			'restrict_risky_widgets' => array( 'on' => (bool) Settings::get( 'restrict_risky_widgets' ), 'available' => true ),
			'harden_form_uploads'    => array( 'on' => (bool) Settings::get( 'harden_form_uploads' ), 'available' => defined( 'ELEMENTOR_PRO_VERSION' ) ),
		);

		return array(
			'addons'      => $addons,
			'active'      => $active,
			'inactive'    => count( $addons ) - $active,
			'updates'     => $updates,
			'feed_on'     => $feed_on,
			'feed_status' => $feed_on ? $this->plugin->vulns->get_status() : array(),
			'vulns'       => $vulns,
			'scan'        => $this->plugin->scanner->get_last_result(),
			'usage'       => $usage,
			'blocked'     => array(
				'count'  => count( $log ),
				'last'   => $log ? (int) $log[0]['time'] : 0,
				'last30' => array_sum( $guard->get_daily() ),
			),
			'hardening'   => $hardening,
		);
	}

	/**
	 * Widget usage of one addon from the last scan. registered = 0 means "no data / registers no widgets".
	 *
	 * @param string $slug    Plugin slug.
	 * @param array  $summary Widget_Scanner::summarize_by_owner().
	 * @return array{used:int, registered:int, instances:int, pages:int}
	 */
	public static function usage_for( $slug, array $summary ) {
		$d = isset( $summary['by_owner'][ $slug ] ) ? $summary['by_owner'][ $slug ] : null;
		if ( ! $d ) {
			return array( 'used' => 0, 'registered' => 0, 'instances' => 0, 'pages' => 0 );
		}
		return array(
			'used'       => count( $d['used_types'] ),
			'registered' => (int) $d['registered'],
			'instances'  => (int) array_sum( $d['used_types'] ),
			'pages'      => count( $d['posts'] ),
		);
	}

	/**
	 * Visual tone of a usage bar. Facts only: nothing used → warn; under 10% → low; core plugins stay neutral.
	 *
	 * @return string ok|low|warn|neutral|none
	 */
	public static function usage_tone( $slug, array $usage ) {
		if ( $usage['registered'] < 1 ) {
			return 'none';
		}
		if ( in_array( $slug, Addon_Inventory::CORE_SLUGS, true ) ) {
			return 'neutral';
		}
		if ( 0 === $usage['used'] ) {
			return 'warn';
		}
		return ( $usage['used'] / $usage['registered'] ) < 0.1 ? 'low' : 'ok';
	}

	/**
	 * Attention level of one addon row: what the Addons table sorts and highlights by.
	 *
	 * @param array $addon  Addon_Inventory::get_addons() item.
	 * @param array $vulns  Vulnerability_Feed::check() list for this addon.
	 * @param array $advice Addon_Inventory::advise() result.
	 * @return array{rank:int, tone:string} rank: lower = more urgent; tone: critical|warn|''.
	 */
	public static function row_attention( array $addon, array $vulns, array $advice ) {
		$real = array_filter(
			$vulns,
			function ( $v ) {
				return empty( $v['informational'] );
			}
		);
		if ( $real && $addon['active'] ) {
			return array( 'rank' => 0, 'tone' => 'critical' );
		}
		if ( $real ) {
			return array( 'rank' => 1, 'tone' => 'warn' );
		}
		if ( '' !== $addon['update'] ) {
			return array( 'rank' => 2, 'tone' => 'warn' );
		}
		$by_level = array( 'warn' => 3, 'info' => 4, 'ok' => 5 );
		return array( 'rank' => isset( $by_level[ $advice['level'] ] ) ? $by_level[ $advice['level'] ] : 4, 'tone' => '' );
	}

	/**
	 * Site-specific facts shown on each hardening card, and whether the protection is recommended here.
	 * Facts only: "recommended" means the risk it covers exists on this site, never a generic upsell.
	 *
	 * @param array $scan          Widget_Scanner::get_last_result().
	 * @param int   $users_at_risk Site_Health::editors_without_unfiltered_html().
	 * @param bool  $has_pro       Whether Elementor Pro is active.
	 * @return array<string, array{recommended:bool, hint:string}>
	 */
	public static function hardening_hints( array $scan, $users_at_risk, $has_pro ) {
		$count = function ( array $types ) use ( $scan ) {
			$instances = 0;
			$pages     = array();
			foreach ( $types as $type ) {
				foreach ( isset( $scan['widgets'][ $type ] ) ? (array) $scan['widgets'][ $type ] : array() as $post_id => $n ) {
					$instances        += (int) $n;
					$pages[ $post_id ] = true;
				}
			}
			return array( $instances, count( $pages ) );
		};
		$scanned = ! empty( $scan['time'] );

		$users_hint = $users_at_risk
			/* translators: %d: number of users */
			? sprintf( _n( '%d user on this site can edit content without unfiltered HTML.', '%d users on this site can edit content without unfiltered HTML.', $users_at_risk, 'psukagfe-addon-guard-for-elementor' ), $users_at_risk )
			: __( 'Right now only administrators and editors with unfiltered HTML can edit content.', 'psukagfe-addon-guard-for-elementor' );

		list( $risky, $risky_pages ) = $count( Hardening::RISKY_WIDGETS );
		$risky_hint = ! $scanned
			? __( 'Run a widget scan to see whether your content uses these widgets.', 'psukagfe-addon-guard-for-elementor' )
			: ( $risky
				/* translators: 1: instances, 2: pages */
				? sprintf( __( 'Your content uses these widgets %1$d times on %2$d pages. Existing widgets keep working; non-admins just do not see them in the widget panel.', 'psukagfe-addon-guard-for-elementor' ), $risky, $risky_pages )
				: __( 'Your content does not use these widgets.', 'psukagfe-addon-guard-for-elementor' ) );

		list( $forms ) = $count( array( 'form' ) );
		if ( ! $has_pro ) {
			$forms_hint = __( 'Needs Elementor Pro: its Form widget is the only one this protects.', 'psukagfe-addon-guard-for-elementor' );
		} elseif ( ! $scanned ) {
			$forms_hint = __( 'Run a widget scan to see whether your site uses Elementor Pro forms.', 'psukagfe-addon-guard-for-elementor' );
		} else {
			$forms_hint = $forms
				/* translators: %d: number of forms */
				? sprintf( _n( 'Your content has %d Elementor Pro form.', 'Your content has %d Elementor Pro forms.', $forms, 'psukagfe-addon-guard-for-elementor' ), $forms )
				: __( 'Your content has no classic Elementor Pro Form widgets. Atomic forms (Elementor 4) are not counted.', 'psukagfe-addon-guard-for-elementor' );
		}

		return array(
			'block_unfiltered_save'  => array( 'recommended' => $users_at_risk > 0, 'hint' => $users_hint ),
			'restrict_risky_widgets' => array( 'recommended' => $users_at_risk > 0, 'hint' => $risky_hint ),
			'harden_form_uploads'    => array( 'recommended' => $has_pro && $forms > 0, 'hint' => $forms_hint ),
		);
	}

	/**
	 * Recommendation that replaces the usage-based advice when an addon has real (non-informational) vulnerabilities.
	 *
	 * @param array $addon Addon_Inventory::get_addons() item.
	 * @param array $vulns Vulnerability_Feed::check() list for this addon.
	 * @return array{level:string, text:string}|null Null when there is nothing to override.
	 */
	public static function vuln_advice( array $addon, array $vulns ) {
		$fixed  = array();
		$no_fix = false;
		$real   = 0;
		foreach ( $vulns as $v ) {
			if ( ! empty( $v['informational'] ) ) {
				continue;
			}
			++$real;
			if ( $v['patched'] ) {
				$fixed = array_merge( $fixed, (array) $v['patched'] );
			} else {
				$no_fix = true;
			}
		}
		if ( ! $real ) {
			return null;
		}
		usort( $fixed, 'version_compare' );
		$target = $fixed ? end( $fixed ) : '';

		if ( ! $addon['active'] ) {
			return array(
				'level' => 'warn',
				'text'  => __( 'Inactive, but its files are still on the server and have known vulnerabilities. Delete it if you no longer need it, or update it.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}
		if ( $no_fix ) {
			return array(
				'level' => 'critical',
				'text'  => '' !== $target
					/* translators: %s: version */
					? sprintf( __( 'Update to %s or later now. Some reported issues have no fix yet: consider deactivating it until they are fixed.', 'psukagfe-addon-guard-for-elementor' ), $target )
					: __( 'No fix is available yet. Consider deactivating it until the developer releases one.', 'psukagfe-addon-guard-for-elementor' ),
			);
		}
		return array(
			'level' => 'critical',
			/* translators: %s: version */
			'text'  => sprintf( __( 'Update to %s or later now.', 'psukagfe-addon-guard-for-elementor' ), $target ),
		);
	}

	/**
	 * Prioritized to-do list, most important first, at most MAX_ACTIONS items.
	 *
	 * @param array $data get_data().
	 * @return array<int, array{level:string, text:string, url:string, label:string, priority:int}>
	 */
	public function get_actions( array $data ) {
		$plugins_url = admin_url( 'plugins.php' );
		$page_url    = admin_url( 'tools.php?page=psukagfe' );
		$actions     = array();
		$add         = function ( $priority, $level, $text, $url, $label ) use ( &$actions ) {
			$actions[] = compact( 'priority', 'level', 'text', 'url', 'label' );
		};

		foreach ( $data['vulns'] as $v ) {
			$fix = '' !== $v['fixed']
				/* translators: 1: addon name, 2: number of vulnerabilities, 3: version */
				? sprintf( _n( '%1$s has %2$d known vulnerability. Update to %3$s or later.', '%1$s has %2$d known vulnerabilities. Update to %3$s or later.', $v['count'], 'psukagfe-addon-guard-for-elementor' ), $v['name'], $v['count'], $v['fixed'] )
				/* translators: 1: addon name, 2: number of vulnerabilities */
				: sprintf( _n( '%1$s has %2$d known vulnerability with no fix yet. Consider deactivating it.', '%1$s has %2$d known vulnerabilities with no fix yet. Consider deactivating it.', $v['count'], 'psukagfe-addon-guard-for-elementor' ), $v['name'], $v['count'] );
			if ( $v['active'] ) {
				$add( 100, 'critical', $fix, $plugins_url, __( 'Go to Plugins', 'psukagfe-addon-guard-for-elementor' ) );
			} else {
				/* translators: %s: addon name */
				$add( 80, 'warn', sprintf( __( '%s is inactive but has known vulnerabilities. Delete it if you no longer need it.', 'psukagfe-addon-guard-for-elementor' ), $v['name'] ), $plugins_url, __( 'Go to Plugins', 'psukagfe-addon-guard-for-elementor' ) );
			}
		}

		foreach ( $data['updates'] as $slug => $version ) {
			if ( isset( $data['vulns'][ $slug ] ) ) {
				continue; // Already covered by the vulnerability action.
			}
			/* translators: 1: addon name, 2: version */
			$add( 60, 'warn', sprintf( __( 'Update %1$s to %2$s.', 'psukagfe-addon-guard-for-elementor' ), $data['addons'][ $slug ]['name'], $version ), admin_url( 'update-core.php' ), __( 'Go to Updates', 'psukagfe-addon-guard-for-elementor' ) );
		}

		if ( empty( $data['scan'] ) ) {
			$add( 55, 'info', __( 'Run the first widget scan to see which addons are actually used.', 'psukagfe-addon-guard-for-elementor' ), '#psukagfe-scan', __( 'Scan now', 'psukagfe-addon-guard-for-elementor' ) );
		} else {
			foreach ( $data['addons'] as $slug => $a ) {
				if ( $a['active'] && 'warn' === self::usage_tone( $slug, $data['usage'][ $slug ] ) ) {
					/* translators: %s: addon name */
					$add( 50, 'warn', sprintf( __( 'None of the widgets of %s are used. Check its other features, then consider removing it.', 'psukagfe-addon-guard-for-elementor' ), $a['name'] ), $page_url . '&tab=addons', __( 'Review addons', 'psukagfe-addon-guard-for-elementor' ) );
				}
			}
		}

		if ( ! $data['hardening']['block_unfiltered_save']['on'] && Site_Health::editors_without_unfiltered_html() > 0 ) {
			$add( 40, 'info', __( 'Some users can edit content without unfiltered HTML. Turn on script blocking to stop stored XSS through Elementor widgets.', 'psukagfe-addon-guard-for-elementor' ), $page_url . '&tab=hardening', __( 'Open Hardening', 'psukagfe-addon-guard-for-elementor' ) );
		}

		if ( ! $data['feed_on'] ) {
			$add( 30, 'info', __( 'Turn on the vulnerability check to compare your addon versions with Wordfence Intelligence data.', 'psukagfe-addon-guard-for-elementor' ), $page_url . '&tab=hardening', __( 'Set up', 'psukagfe-addon-guard-for-elementor' ) );
		}

		foreach ( $data['addons'] as $slug => $a ) {
			if ( ! $a['active'] && ! isset( $data['vulns'][ $slug ] ) ) {
				/* translators: %s: addon name */
				$add( 20, 'info', sprintf( __( '%s is inactive. Delete it if you no longer need it.', 'psukagfe-addon-guard-for-elementor' ), $a['name'] ), $plugins_url, __( 'Go to Plugins', 'psukagfe-addon-guard-for-elementor' ) );
			}
		}

		usort(
			$actions,
			function ( $a, $b ) {
				return $b['priority'] - $a['priority'];
			}
		);
		return array_slice( $actions, 0, self::MAX_ACTIONS );
	}
}
