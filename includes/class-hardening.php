<?php
/**
 * Opt-in hardening for Elementor sites. Every rule is off by default.
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Hardening {

	/** Widgets that let non-admins inject arbitrary markup/JS. */
	const RISKY_WIDGETS = array( 'html', 'shortcode', 'code-highlight' );

	/** Extensions allowed in Elementor Pro form uploads when hardening is on. */
	const SAFE_UPLOAD_EXT = array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'pdf', 'doc', 'docx', 'txt' );

	public function register() {
		if ( Settings::get( 'restrict_risky_widgets' ) ) {
			add_filter( 'elementor/document/config', array( $this, 'hide_risky_widgets' ), 999 );
		}
		if ( Settings::get( 'harden_form_uploads' ) ) {
			// Per-field hook runs after Elementor Pro's own upload validation (priority 10), when $_FILES is normalized.
			add_action( 'elementor_pro/forms/validation/upload', array( $this, 'validate_upload_field' ), 20, 3 );
		}
		if ( Settings::get( 'block_unfiltered_save' ) ) {
			$this->save_guard()->register();
		}
	}

	/** @var Save_Guard|null */
	private $save_guard = null;

	public function save_guard() {
		if ( null === $this->save_guard ) {
			$this->save_guard = new Save_Guard( new Payload_Detector() );
		}
		return $this->save_guard;
	}

	/**
	 * Hides risky widgets from the editor panel for non-admins.
	 *
	 * The widgets must stay registered: Elementor does not render unregistered widgets for visitors
	 * and drops them from `_elementor_data` when the document is saved.
	 *
	 * @param array $config Additional document config, merged over Elementor's own.
	 * @return array
	 */
	public function hide_risky_widgets( $config ) {
		if ( current_user_can( 'manage_options' ) ) {
			return $config;
		}
		$config = is_array( $config ) ? $config : array();
		foreach ( self::RISKY_WIDGETS as $name ) {
			$config['panel']['widgets_settings'][ $name ]['show_in_panel'] = false;
		}
		return $config;
	}

	/**
	 * @param array                                            $field
	 * @param \ElementorPro\Modules\Forms\Classes\Form_Record  $record
	 * @param \ElementorPro\Modules\Forms\Classes\Ajax_Handler $ajax_handler
	 */
	public function validate_upload_field( $field, $record, $ajax_handler ) {
		$id = isset( $field['id'] ) ? (string) $field['id'] : '';
		if ( '' === $id || ! empty( $ajax_handler->errors[ $id ] ) ) {
			return; // Keep Elementor Pro's own message when it already rejected the field.
		}
		foreach ( self::collect_files( $id ) as $file ) {
			$error = self::check_file( $file );
			if ( '' !== $error ) {
				$ajax_handler->add_error( $id, $error );
				return;
			}
		}
	}

	/**
	 * Files of one form field. Supports both the normalized layout Elementor Pro creates
	 * ([id][index][key]) and the raw PHP layout ([key][id] or [key][id][index]).
	 *
	 * @param string $id Field id.
	 * @return array[] List of name/tmp_name/error arrays.
	 */
	public static function collect_files( $id ) {
		// phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- Elementor Pro verifies the request; values are only inspected, never output.
		$all = isset( $_FILES['form_fields'] ) && is_array( $_FILES['form_fields'] ) ? $_FILES['form_fields'] : array();
		$out = array();
		if ( isset( $all[ $id ] ) && is_array( $all[ $id ] ) ) {
			foreach ( $all[ $id ] as $file ) {
				if ( is_array( $file ) && isset( $file['name'] ) ) {
					$out[] = $file;
				}
			}
			return $out;
		}
		if ( ! isset( $all['name'][ $id ] ) ) {
			return $out;
		}
		foreach ( (array) $all['name'][ $id ] as $i => $name ) {
			$pick  = function ( $key ) use ( $all, $id, $i ) {
				$v = isset( $all[ $key ][ $id ] ) ? $all[ $key ][ $id ] : null;
				return is_array( $v ) ? ( isset( $v[ $i ] ) ? $v[ $i ] : null ) : $v;
			};
			$out[] = array(
				'name'     => $name,
				'tmp_name' => $pick( 'tmp_name' ),
				'error'    => $pick( 'error' ),
			);
		}
		return $out;
	}

	/**
	 * Checks one uploaded file: extension whitelist plus real content type.
	 *
	 * @param array $file name/tmp_name/error.
	 * @return string Error message or '' when the file is fine (or not ours to judge).
	 */
	public static function check_file( $file ) {
		if ( ! isset( $file['error'] ) || UPLOAD_ERR_OK !== (int) $file['error'] ) {
			return ''; // Missing/failed uploads are reported by Elementor Pro itself.
		}
		$name = sanitize_file_name( (string) $file['name'] );
		$ext  = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( ! in_array( $ext, self::SAFE_UPLOAD_EXT, true ) ) {
			return esc_html__( 'This file type is not allowed.', 'psukagfe-addon-guard-for-elementor' );
		}
		$tmp = isset( $file['tmp_name'] ) ? (string) $file['tmp_name'] : '';
		if ( '' === $tmp || ! is_file( $tmp ) ) {
			return esc_html__( 'The file could not be checked.', 'psukagfe-addon-guard-for-elementor' );
		}
		$check = wp_check_filetype_and_ext( $tmp, $name, self::safe_mimes() );
		if ( empty( $check['ext'] ) || empty( $check['type'] ) ) {
			return esc_html__( 'The file content does not match its type.', 'psukagfe-addon-guard-for-elementor' );
		}
		return '';
	}

	/** Subset of core MIME types limited to SAFE_UPLOAD_EXT. */
	public static function safe_mimes() {
		$mimes = array();
		foreach ( wp_get_mime_types() as $exts => $mime ) {
			if ( array_intersect( explode( '|', $exts ), self::SAFE_UPLOAD_EXT ) ) {
				$mimes[ $exts ] = $mime;
			}
		}
		return $mimes;
	}

	/**
	 * Read-only status of the Elementor Pro forms upload folder (never writes files).
	 *
	 * @return array{path:string,exists:bool,index:bool,htaccess:bool,apache:bool}
	 */
	public static function upload_dir_status() {
		$base = wp_upload_dir( null, false );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Elementor Pro's own filter, read to locate the same folder.
		$path = apply_filters( 'elementor_pro/forms/upload_path', $base['basedir'] . '/elementor/forms' );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared only.
		$soft = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( (string) $_SERVER['SERVER_SOFTWARE'] ) : '';
		return array(
			'path'     => (string) $path,
			'exists'   => is_dir( $path ),
			'index'    => is_file( trailingslashit( $path ) . 'index.php' ),
			'htaccess' => is_file( trailingslashit( $path ) . '.htaccess' ),
			'apache'   => ( false !== strpos( $soft, 'apache' ) || false !== strpos( $soft, 'litespeed' ) ),
		);
	}
}
