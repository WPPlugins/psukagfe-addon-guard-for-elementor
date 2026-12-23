<?php
/**
 * Connects the blocked-attempts log to the WordPress privacy tools: export, erase, policy text.
 *
 * The log is the only personal data the plugin stores: it links a user ID to a page and a time.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Privacy {

	const ID = 'psukagfe-blocked-log';

	/** @var Save_Guard */
	private $guard;

	public function __construct( Save_Guard $guard ) {
		$this->guard = $guard;
	}

	public function register() {
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'add_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'add_eraser' ) );
		add_action( 'admin_init', array( $this, 'add_policy_text' ) );
	}

	public function add_exporter( $exporters ) {
		$exporters[ self::ID ] = array(
			'exporter_friendly_name' => __( 'Addon Guard: blocked save attempts', 'psukagfe-addon-guard-for-elementor' ),
			'callback'               => array( $this, 'export' ),
		);
		return $exporters;
	}

	public function add_eraser( $erasers ) {
		$erasers[ self::ID ] = array(
			'eraser_friendly_name' => __( 'Addon Guard: blocked save attempts', 'psukagfe-addon-guard-for-elementor' ),
			'callback'             => array( $this, 'erase' ),
		);
		return $erasers;
	}

	/**
	 * The log holds at most Save_Guard::LOG_MAX entries, so one page is always enough.
	 *
	 * @param string $email Email address of the request.
	 * @return array{data: array, done: bool}
	 */
	public function export( $email ) {
		$user  = get_user_by( 'email', $email );
		$items = array();
		foreach ( $user ? $this->guard->get_log() : array() as $i => $row ) {
			if ( (int) $row['user'] !== (int) $user->ID ) {
				continue;
			}
			$items[] = array(
				'group_id'    => self::ID,
				'group_label' => __( 'Blocked save attempts', 'psukagfe-addon-guard-for-elementor' ),
				'item_id'     => self::ID . '-' . $i,
				'data'        => array(
					array(
						'name'  => __( 'When', 'psukagfe-addon-guard-for-elementor' ),
						'value' => wp_date( 'Y-m-d H:i:s', (int) $row['time'] ),
					),
					array(
						'name'  => __( 'Page ID', 'psukagfe-addon-guard-for-elementor' ),
						'value' => (string) (int) $row['post'],
					),
					array(
						'name'  => __( 'What was blocked', 'psukagfe-addon-guard-for-elementor' ),
						'value' => (string) $row['reason'],
					),
					array(
						'name'  => __( 'Where in the data', 'psukagfe-addon-guard-for-elementor' ),
						'value' => (string) $row['path'],
					),
				),
			);
		}
		return array(
			'data' => $items,
			'done' => true,
		);
	}

	/**
	 * Keeps the security event, forgets the person.
	 *
	 * @param string $email Email address of the request.
	 * @return array{items_removed: bool, items_retained: bool, messages: string[], done: bool}
	 */
	public function erase( $email ) {
		$user = get_user_by( 'email', $email );
		return array(
			'items_removed'  => $user && $this->guard->forget_user( (int) $user->ID ),
			'items_retained' => false,
			'messages'       => array(),
			'done'           => true,
		);
	}

	public function add_policy_text() {
		$text = '<p>' . sprintf(
			/* translators: 1: maximum number of entries, 2: number of days */
			esc_html__( 'When a logged-in user tries to save a script in Elementor content and it is blocked, we record the user ID, the page, the time and what was blocked. We keep the latest %1$d attempts for up to %2$d days. This data stays on this site.', 'psukagfe-addon-guard-for-elementor' ),
			Save_Guard::LOG_MAX,
			Save_Guard::LOG_DAYS
		) . '</p>';
		wp_add_privacy_policy_content( 'Addon Guard for Elementor', wp_kses_post( $text ) );
	}
}
