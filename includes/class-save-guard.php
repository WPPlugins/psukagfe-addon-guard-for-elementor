<?php
/**
 * Blocks script payloads in Elementor data saved by users without `unfiltered_html`.
 *
 * Two layers:
 *  1. `elementor/document/save/data` — editor save; throws so the editor shows a clear error.
 *  2. `update_post_metadata` / `add_post_metadata` for `_elementor_data` — any other write path
 *     (addon AJAX endpoints, REST, imports).
 *
 * Applies only to logged-in users lacking `unfiltered_html`. System writes (cron, Elementor DB
 * upgrades, WP-CLI with no user) are never blocked, to avoid breaking legitimate admin content.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Save_Guard {

	const META_KEY   = '_elementor_data';
	const LOG_OPTION = 'psukagfe_blocked_log';
	const LOG_MAX    = 20;

	/** Per-day counters (site timezone) for the 30-day chart: [ 'Y-m-d' => count ]. */
	const DAILY_OPTION = 'psukagfe_blocked_daily';
	const DAILY_DAYS   = 30;

	/** @var Payload_Detector */
	private $detector;

	public function __construct( Payload_Detector $detector ) {
		$this->detector = $detector;
	}

	public function register() {
		add_filter( 'elementor/document/save/data', array( $this, 'guard_editor_save' ), 5, 2 );
		add_filter( 'update_post_metadata', array( $this, 'guard_meta_write' ), 5, 4 );
		add_filter( 'add_post_metadata', array( $this, 'guard_meta_write' ), 5, 4 );
	}

	/**
	 * Whether the guard applies to the current request/user.
	 */
	public function applies() {
		$applies = is_user_logged_in() && ! current_user_can( 'unfiltered_html' );

		/**
		 * Filters whether the save guard checks the current user.
		 *
		 * @param bool $applies Default: logged in and lacks unfiltered_html.
		 */
		return (bool) apply_filters( 'psukagfe_save_guard_applies', $applies );
	}

	/**
	 * @param array                          $data     Document data (elements, settings).
	 * @param \Elementor\Core\Base\Document $document Document.
	 * @return array
	 * @throws \Exception When a payload is found (Elementor's AJAX layer turns it into an editor error).
	 */
	public function guard_editor_save( $data, $document ) {
		if ( ! $this->applies() ) {
			return $data;
		}

		$post_id = is_object( $document ) && method_exists( $document, 'get_main_id' ) ? (int) $document->get_main_id() : 0;
		$self_id = is_object( $document ) && method_exists( $document, 'get_post' ) && $document->get_post() ? (int) $document->get_post()->ID : 0;

		$findings = $this->detector->find_new( $data, $this->stored_data( array( $self_id, $post_id ) ) );
		if ( $findings ) {
			$finding = reset( $findings );
			$this->log( $post_id, 'editor', $finding );
			throw new \Exception(
				esc_html__( 'Addon Guard: this content contains code that your user role is not allowed to save (scripts or event handlers). Remove it or ask an administrator.', 'psukagfe-addon-guard-for-elementor' )
			);
		}

		return $data;
	}

	/**
	 * Short-circuits meta writes of _elementor_data that contain payloads.
	 *
	 * @param null|bool $check      Null to continue.
	 * @param int       $object_id  Post ID.
	 * @param string    $meta_key   Meta key.
	 * @param mixed     $meta_value Unslashed meta value (JSON string or array).
	 * @return null|bool
	 */
	public function guard_meta_write( $check, $object_id, $meta_key, $meta_value ) {
		if ( null !== $check || self::META_KEY !== $meta_key || ! $this->applies() ) {
			return $check;
		}

		$data = is_string( $meta_value ) ? json_decode( $meta_value, true ) : $meta_value;
		if ( null === $data && is_string( $meta_value ) ) {
			$data = $meta_value; // Not JSON — inspect raw string.
		}

		$findings = $this->detector->find_new( $data, $this->stored_data( array( (int) $object_id, (int) wp_get_post_parent_id( (int) $object_id ) ) ) );
		if ( $findings ) {
			$finding = reset( $findings );
			$this->log( (int) $object_id, 'meta', $finding );
			return false;
		}

		return $check;
	}

	/**
	 * Already stored Elementor data + page settings of the given posts. Payloads that exist there
	 * were saved earlier (typically by an admin) and must not block someone else's edit.
	 *
	 * @param int[] $post_ids Post IDs (document, main post, revision parent). Zeros are ignored.
	 * @return array|null Null when nothing is stored yet.
	 */
	private function stored_data( array $post_ids ) {
		$stored = array();
		foreach ( array_unique( array_filter( $post_ids ) ) as $id ) {
			$raw = get_post_meta( $id, self::META_KEY, true );
			if ( is_string( $raw ) && '' !== $raw ) {
				$stored[] = json_decode( $raw, true );
			} elseif ( is_array( $raw ) ) {
				$stored[] = $raw;
			}
			$settings = get_post_meta( $id, '_elementor_page_settings', true );
			if ( $settings ) {
				$stored[] = $settings;
			}
		}
		return $stored ? $stored : null;
	}

	/**
	 * @return array<int, array{time:int,user:int,post:int,via:string,path:string,reason:string}>
	 */
	public function get_log() {
		return (array) get_option( self::LOG_OPTION, array() );
	}

	private function log( $post_id, $via, array $finding ) {
		$log = $this->get_log();
		array_unshift(
			$log,
			array(
				'time'   => time(),
				'user'   => get_current_user_id(),
				'post'   => $post_id,
				'via'    => $via,
				'path'   => substr( $finding['path'], 0, 200 ),
				'reason' => $finding['reason'],
			)
		);
		update_option( self::LOG_OPTION, array_slice( $log, 0, self::LOG_MAX ), false );
		$this->record_daily( time() );
	}

	/**
	 * Adds one blocked attempt to the day of $time and drops days older than DAILY_DAYS.
	 *
	 * @param int $time Unix timestamp.
	 */
	public function record_daily( $time ) {
		$daily = (array) get_option( self::DAILY_OPTION, array() );
		$day   = wp_date( 'Y-m-d', (int) $time );
		$daily[ $day ] = ( isset( $daily[ $day ] ) ? (int) $daily[ $day ] : 0 ) + 1;
		$cutoff = self::day_offset( (int) $time, self::DAILY_DAYS - 1 );
		foreach ( array_keys( $daily ) as $d ) {
			if ( $d < $cutoff ) {
				unset( $daily[ $d ] );
			}
		}
		update_option( self::DAILY_OPTION, $daily, false );
	}

	/**
	 * Site-timezone date $days_back calendar days before $time (DST-safe, unlike subtracting 86400s).
	 *
	 * @return string Y-m-d.
	 */
	public static function day_offset( $time, $days_back ) {
		$day = ( new \DateTimeImmutable( '@' . (int) $time ) )->setTimezone( wp_timezone() )->setTime( 12, 0 );
		return $day->modify( '-' . (int) $days_back . ' days' )->format( 'Y-m-d' );
	}

	/**
	 * Counts for the last $days days, oldest first, zeros included.
	 * Falls back to the recent-attempts log when no daily counters exist yet (data from older versions).
	 *
	 * @param int $days Number of days.
	 * @param int $now  Unix timestamp of "today".
	 * @return array<string, int> 'Y-m-d' => count.
	 */
	public function get_daily( $days = self::DAILY_DAYS, $now = 0 ) {
		$now   = $now ? (int) $now : time();
		$daily = get_option( self::DAILY_OPTION, null );
		if ( ! is_array( $daily ) ) {
			$daily = array();
			foreach ( $this->get_log() as $row ) {
				$d           = wp_date( 'Y-m-d', (int) $row['time'] );
				$daily[ $d ] = ( isset( $daily[ $d ] ) ? $daily[ $d ] : 0 ) + 1;
			}
		}
		$out = array();
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$d         = self::day_offset( $now, $i );
			$out[ $d ] = isset( $daily[ $d ] ) ? (int) $daily[ $d ] : 0;
		}
		return $out;
	}
}
