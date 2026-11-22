<?php
/**
 * Detects script-injection payloads in Elementor element data.
 *
 * Targets what Elementor's own kses_post_deep() does NOT catch: attribute break-outs in plain
 * text settings (`x" onmouseover="...`), javascript: URLs in link settings, event-handler
 * custom attributes — plus classic tags for data written outside the editor.
 *
 * Patterns are intentionally narrow to avoid false positives on normal content
 * (e.g. a heading "JavaScript: The Good Parts" is NOT flagged).
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Payload_Detector {

	/** Max depth of nested arrays to walk (Elementor trees are rarely deeper than ~20). */
	const MAX_DEPTH = 64;

	/** Real DOM event handler names (prefix match), so "onboarding" or "online" are not flagged. */
	const EVENT = 'on(?:abort|after|animation|aux|before|begin|blur|can|change|click|close|context|copy|cut|dbl|drag|drop|end|error|focus|hash|input|invalid|key|load|message|mouse|page|paste|pause|play|pointer|pop|progress|rate|reset|resize|scroll|search|seek|select|show|stalled|storage|submit|suspend|time|toggle|touch|transition|unload|volume|waiting|wheel)[a-z]*';

	/**
	 * @param mixed $data Decoded Elementor data (elements tree and/or settings).
	 * @return array{path:string, reason:string, hash:string}|null First finding or null when clean.
	 */
	public function find( $data ) {
		$all = $this->find_all( $data );
		return $all ? reset( $all ) : null;
	}

	/**
	 * All findings, keyed by a hash of the offending value (not its path), so a payload that
	 * already existed before an edit can be recognised even if the element moved.
	 *
	 * @param mixed $data Decoded Elementor data.
	 * @return array<string, array{path:string, reason:string, hash:string}>
	 */
	public function find_all( $data ) {
		$found = array();
		$this->walk( $data, '', 0, $found );
		return $found;
	}

	/**
	 * Findings present in $new but not in $old — i.e. payloads introduced by this edit.
	 *
	 * @param mixed $new New data.
	 * @param mixed $old Previously stored data (null when none).
	 * @return array<string, array{path:string, reason:string, hash:string}>
	 */
	public function find_new( $new, $old ) {
		$new_findings = $this->find_all( $new );
		if ( ! $new_findings || null === $old ) {
			return $new_findings;
		}
		return array_diff_key( $new_findings, $this->find_all( $old ) );
	}

	private function walk( $node, $path, $depth, array &$found ) {
		if ( $depth > self::MAX_DEPTH ) {
			return;
		}

		if ( is_string( $node ) ) {
			$this->add( $found, $this->check_string( $node, $path ), $node );
			return;
		}

		if ( ! is_array( $node ) && ! is_object( $node ) ) {
			return;
		}

		foreach ( (array) $node as $key => $value ) {
			$key       = (string) $key;
			$item_path = '' === $path ? $key : $path . '.' . $key;

			if ( is_string( $value ) ) {
				// Custom attributes ("name|value" per line) — Elementor Pro `_attributes` and similar addon controls.
				if ( preg_match( '/(^|_)attributes$/', $key ) ) {
					$this->add( $found, $this->check_custom_attributes( $value, $item_path ), $value );
				}
				// URL-like settings: Elementor link controls are arrays with a `url` key.
				if ( preg_match( '/^(url|href|link)$|_(url|link|href)$/', $key ) ) {
					$this->add( $found, $this->check_url( $value, $item_path ), $value );
				}
			}

			$this->walk( $value, $item_path, $depth + 1, $found );
		}
	}

	private function add( array &$found, $finding, $value ) {
		if ( ! $finding ) {
			return;
		}
		$finding['hash'] = md5( $finding['reason'] . '|' . $value );
		if ( ! isset( $found[ $finding['hash'] ] ) ) {
			$found[ $finding['hash'] ] = $finding;
		}
	}

	private function check_string( $value, $path ) {
		// Cheap pre-check: most strings have none of these characters.
		if ( false === strpbrk( $value, '<"\'`&=' ) ) {
			return null;
		}

		foreach ( array_unique( array( $value, html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) ) as $candidate ) {
			if ( preg_match( '/<\s*(script|iframe|object|embed|base|meta)\b/i', $candidate ) ) {
				return $this->finding( $path, 'dangerous HTML tag' );
			}
			if ( preg_match( '/<[^>]*[\s\/]' . self::EVENT . '\s*=/i', $candidate ) ) {
				return $this->finding( $path, 'event handler attribute in HTML' );
			}
			if ( preg_match( '/["\'`][^"\'`<>]*?[\s\/]' . self::EVENT . '\s*=/i', $candidate ) ) {
				return $this->finding( $path, 'attribute break-out with event handler' );
			}
			if ( preg_match( '/\b(href|src|action|formaction)\s*=\s*["\'`]?\s*(javascript|vbscript)\s*:/i', $candidate ) ) {
				return $this->finding( $path, 'javascript: URL in HTML' );
			}
		}

		return null;
	}

	private function check_url( $value, $path ) {
		// Strip control chars and whitespace browsers ignore inside schemes ("java\tscript:").
		$normalized = strtolower( preg_replace( '/[\x00-\x20]+/', '', html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) );
		if ( preg_match( '/^(javascript|vbscript):|^data:text\/html/', $normalized ) ) {
			return $this->finding( $path, 'script URL in link setting' );
		}
		return null;
	}

	private function check_custom_attributes( $value, $path ) {
		foreach ( preg_split( '/\r\n|\r|\n/', $value ) as $line ) {
			$name = strtolower( trim( strtok( $line, '|' ) ) );
			if ( '' !== $name && preg_match( '/^' . self::EVENT . '$/', $name ) ) {
				return $this->finding( $path, 'event handler in custom attributes' );
			}
		}
		return null;
	}

	private function finding( $path, $reason ) {
		return array(
			'path'   => $path,
			'reason' => $reason,
		);
	}
}
