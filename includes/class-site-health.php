<?php
/**
 * Site Health tests (Tools → Site Health).
 *
 * All tests are "direct": they only read data the plugin already stored (last widget scan,
 * cached vulnerability feed, settings, file presence). No external requests, no scanning here.
 * A test is added only when there is something to judge, so we never raise a vague alarm.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Site_Health {

	/** Vulnerability data older than this is reported as stale. */
	const FEED_MAX_AGE = 14 * DAY_IN_SECONDS;

	/** @var Plugin */
	private $plugin;

	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	public function register() {
		add_filter( 'site_status_tests', array( $this, 'add_tests' ) );
	}

	/**
	 * @param array $tests Core tests.
	 * @return array
	 */
	public function add_tests( $tests ) {
		$map = array(
			'psukagfe_vulnerable_addons' => array( __( 'Elementor addons with known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ), 'test_vulnerable_addons' ),
			'psukagfe_unused_addons'     => array( __( 'Unused Elementor addons', 'psukagfe-addon-guard-for-elementor' ), 'test_unused_addons' ),
			'psukagfe_save_guard'        => array( __( 'Scripts in Elementor content from non-admin users', 'psukagfe-addon-guard-for-elementor' ), 'test_save_guard' ),
			'psukagfe_form_uploads'      => array( __( 'Elementor Pro form uploads folder', 'psukagfe-addon-guard-for-elementor' ), 'test_form_uploads' ),
		);
		foreach ( $map as $id => $test ) {
			$result = $this->get_result( $test[1] );
			if ( null === $result ) {
				continue; // Nothing to judge: do not register (core expects an array from every direct test).
			}
			$tests['direct'][ $id ] = array(
				'label' => $test[0],
				'test'  => function () use ( $result ) {
					return $result;
				},
			);
		}
		return $tests;
	}

	/** @var array<string, array|null> */
	private $cache = array();

	/**
	 * Runs one test once per request.
	 *
	 * @param string $method Test method name.
	 * @return array|null
	 */
	public function get_result( $method ) {
		if ( ! array_key_exists( $method, $this->cache ) ) {
			$this->cache[ $method ] = $this->{$method}();
		}
		return $this->cache[ $method ];
	}

	/** @return array|null */
	public function test_vulnerable_addons() {
		$vulns = $this->plugin->vulns;
		if ( ! Settings::get( 'vuln_feed_enabled' ) || ! $vulns->has_key() ) {
			return null;
		}
		$status = $vulns->get_status();
		if ( empty( $status['time'] ) || empty( $status['ok'] ) ) {
			return null;
		}

		$addons = $this->plugin->inventory->get_addons();
		$found  = $vulns->check( $addons );
		$active = array();
		$idle   = array();
		foreach ( $found as $slug => $list ) {
			$real = array_filter(
				$list,
				function ( $v ) {
					return empty( $v['informational'] );
				}
			);
			if ( ! $real || ! isset( $addons[ $slug ] ) ) {
				continue;
			}
			$fixed = array();
			foreach ( $real as $v ) {
				$fixed = array_merge( $fixed, (array) $v['patched'] );
			}
			$line = sprintf(
				/* translators: 1: addon name, 2: installed version, 3: number of vulnerabilities */
				_n( '%1$s %2$s: %3$d known vulnerability', '%1$s %2$s: %3$d known vulnerabilities', count( $real ), 'psukagfe-addon-guard-for-elementor' ),
				$addons[ $slug ]['name'],
				$addons[ $slug ]['version'],
				count( $real )
			);
			if ( $fixed ) {
				usort( $fixed, 'version_compare' );
				/* translators: %s: version */
				$line .= ' — ' . sprintf( __( 'update to %s or later', 'psukagfe-addon-guard-for-elementor' ), end( $fixed ) );
			}
			if ( $addons[ $slug ]['active'] ) {
				$active[] = $line;
			} else {
				$idle[] = $line;
			}
		}

		$stale = ( time() - (int) $status['time'] ) > self::FEED_MAX_AGE;
		$note  = $stale ? '<p>' . esc_html__( 'The vulnerability data is more than two weeks old; update it on the Addon Guard page.', 'psukagfe-addon-guard-for-elementor' ) . '</p>' : '';
		$attr  = '<p><small>' . esc_html__( 'Vulnerability data: Wordfence Intelligence (Defiant Inc.); CVE records Copyright The MITRE Corporation.', 'psukagfe-addon-guard-for-elementor' ) . '</small></p>';

		if ( $active ) {
			return $this->result(
				'test_vulnerable_addons',
				'critical',
				__( 'Active Elementor addons have known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ),
				'<p>' . esc_html__( 'The installed versions of these active plugins match published vulnerability reports. Update them, or deactivate them until a fix is available.', 'psukagfe-addon-guard-for-elementor' ) . '</p>' . $this->ul( array_merge( $active, $idle ) ) . $note . $attr,
				'addons'
			);
		}
		if ( $idle ) {
			return $this->result(
				'test_vulnerable_addons',
				'recommended',
				__( 'Inactive Elementor addons have known vulnerabilities', 'psukagfe-addon-guard-for-elementor' ),
				'<p>' . esc_html__( 'These plugins are inactive, but their files are still on the server. Delete them if you no longer need them, or update them.', 'psukagfe-addon-guard-for-elementor' ) . '</p>' . $this->ul( $idle ) . $note . $attr,
				'addons'
			);
		}
		if ( $stale ) {
			return $this->result( 'test_vulnerable_addons', 'recommended', __( 'Elementor vulnerability data is out of date', 'psukagfe-addon-guard-for-elementor' ), $note . $attr, 'addons' );
		}
		return $this->result(
			'test_vulnerable_addons',
			'good',
			__( 'No known vulnerabilities in installed Elementor addons', 'psukagfe-addon-guard-for-elementor' ),
			'<p>' . esc_html__( 'Installed versions were checked against the cached vulnerability data.', 'psukagfe-addon-guard-for-elementor' ) . '</p>' . $attr
		);
	}

	/** @return array|null */
	public function test_unused_addons() {
		$summary = $this->plugin->scanner->summarize_by_owner();
		if ( empty( $summary ) ) {
			return null; // No scan yet: usage is unknown, so say nothing.
		}
		$lines = array();
		foreach ( $this->plugin->inventory->get_addons() as $addon ) {
			if ( ! $addon['active'] || in_array( $addon['slug'], Addon_Inventory::CORE_SLUGS, true ) ) {
				continue; // Inactive plugins are already covered by the core "remove inactive plugins" test.
			}
			$advice = $this->plugin->inventory->advise( $addon, $summary );
			if ( 'warn' === $advice['level'] ) {
				$lines[] = $addon['name'] . ' — ' . $advice['text'];
			}
		}
		if ( ! $lines ) {
			return $this->result(
				'test_unused_addons',
				'good',
				__( 'All active Elementor addons are in use', 'psukagfe-addon-guard-for-elementor' ),
				'<p>' . esc_html__( 'Based on the last widget scan.', 'psukagfe-addon-guard-for-elementor' ) . '</p>'
			);
		}
		return $this->result(
			'test_unused_addons',
			'recommended',
			__( 'Some Elementor addons look unused', 'psukagfe-addon-guard-for-elementor' ),
			'<p>' . esc_html__( 'Every installed plugin is code that must be kept up to date. Based on the last widget scan, these addons may not be needed:', 'psukagfe-addon-guard-for-elementor' ) . '</p>' . $this->ul( $lines ),
			'addons'
		);
	}

	/** @return array|null */
	public function test_save_guard() {
		$users = self::editors_without_unfiltered_html();
		if ( Settings::get( 'block_unfiltered_save' ) ) {
			return $this->result(
				'test_save_guard',
				'good',
				__( 'Scripts in Elementor content are blocked for non-admin users', 'psukagfe-addon-guard-for-elementor' ),
				'<p>' . esc_html__( 'Users without the unfiltered_html capability cannot save new scripts into Elementor data.', 'psukagfe-addon-guard-for-elementor' ) . '</p>'
			);
		}
		if ( 0 === $users ) {
			return null; // Nobody could exploit it: no reason to recommend anything.
		}
		return $this->result(
			'test_save_guard',
			'recommended',
			__( 'Non-admin users can save scripts into Elementor content', 'psukagfe-addon-guard-for-elementor' ),
			'<p>' . esc_html(
				sprintf(
					/* translators: %d: number of users */
					_n(
						'%d user can edit content but is not trusted with unfiltered HTML. Many Elementor addon vulnerabilities let such users store scripts in widget settings (stored XSS). Addon Guard can block new script payloads in Elementor data saved by these users.',
						'%d users can edit content but are not trusted with unfiltered HTML. Many Elementor addon vulnerabilities let such users store scripts in widget settings (stored XSS). Addon Guard can block new script payloads in Elementor data saved by these users.',
						$users,
						'psukagfe-addon-guard-for-elementor'
					),
					$users
				)
			) . '</p>',
			'hardening'
		);
	}

	/** @return array|null */
	public function test_form_uploads() {
		if ( ! defined( 'ELEMENTOR_PRO_VERSION' ) ) {
			return null;
		}
		$s = Hardening::upload_dir_status();
		if ( ! $s['exists'] || ! $s['apache'] ) {
			return null; // Not created yet, or a server where .htaccess does not apply: we cannot judge.
		}
		$missing = array();
		if ( ! $s['index'] ) {
			$missing[] = 'index.php';
		}
		if ( ! $s['htaccess'] ) {
			$missing[] = '.htaccess';
		}
		if ( ! $missing ) {
			return $this->result(
				'test_form_uploads',
				'good',
				__( 'Elementor Pro form uploads folder is protected', 'psukagfe-addon-guard-for-elementor' ),
				'<p>' . esc_html__( 'index.php and .htaccess are in place.', 'psukagfe-addon-guard-for-elementor' ) . '</p>'
			);
		}
		return $this->result(
			'test_form_uploads',
			'recommended',
			__( 'Elementor Pro form uploads folder is missing protection files', 'psukagfe-addon-guard-for-elementor' ),
			'<p>' . esc_html(
				sprintf(
					/* translators: 1: file names, 2: folder path */
					__( 'Missing: %1$s in %2$s. Files uploaded through forms may be listed or opened directly in the browser. Elementor Pro creates these files only when index.php is missing; restore them from a backup or ask your host.', 'psukagfe-addon-guard-for-elementor' ),
					implode( ', ', $missing ),
					$s['path']
				)
			) . '</p>',
			'hardening'
		);
	}

	/**
	 * Users who can edit posts but lack unfiltered_html (authors, contributors; editors on multisite).
	 * Capped query: we only need to know whether such users exist, and roughly how many.
	 */
	public static function editors_without_unfiltered_html() {
		$ids   = get_users(
			array(
				'capability' => 'edit_posts',
				'fields'     => 'ID',
				'number'     => 500,
			)
		);
		$count = 0;
		foreach ( $ids as $id ) {
			if ( ! user_can( (int) $id, 'unfiltered_html' ) ) {
				++$count;
			}
		}
		return $count;
	}

	private function result( $test, $status, $label, $description, $tab = '' ) {
		$out = array(
			'label'       => $label,
			'status'      => $status,
			'badge'       => array(
				'label' => __( 'Security', 'psukagfe-addon-guard-for-elementor' ),
				'color' => 'critical' === $status ? 'red' : 'blue',
			),
			'description' => $description,
			'actions'     => '',
			'test'        => 'psukagfe_' . substr( $test, 5 ),
		);
		if ( $tab ) {
			$out['actions'] = sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'tools.php?page=psukagfe&tab=' . $tab ) ),
				esc_html__( 'Open Addon Guard', 'psukagfe-addon-guard-for-elementor' )
			);
		}
		return $out;
	}

	private function ul( array $lines ) {
		return '<ul>' . implode( '', array_map( function ( $l ) { return '<li>' . esc_html( $l ) . '</li>'; }, $lines ) ) . '</ul>';
	}
}
