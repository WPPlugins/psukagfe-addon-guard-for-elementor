<?php
/**
 * Detects script-injection payloads in Elementor element data.
 *
 * Targets what Elementor's own kses_post_deep() does NOT catch: attribute break-outs in plain
 * text settings (`x" onmouseover="...`), javascript: URLs in link settings, event-handler
 * custom attributes — plus classic tags for data written outside the editor.
 *
 * Elementor 4 (atomic) wraps every value as `{ "$$type": "...", "value": ... }`. The type is not
 * trusted: a direct meta write can use any type, so settings are recognised by name and shape.
 *
 * Patterns are intentionally narrow to avoid false positives on normal content
 * (e.g. a heading "JavaScript: The Good Parts" is NOT flagged).
 *
 * @package Psukagfe
 */

namespace Psukagfe;

defined( 'ABSPATH' ) || exit;

final class Payload_Detector {

	/** Max depth of nested arrays to walk: same as json_decode(), so nothing decodable is skipped. */
	const MAX_DEPTH = 512;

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

	/**
	 * @param mixed  $node  Current value.
	 * @param string $path  Path for the log.
	 * @param int    $depth Current depth.
	 * @param array  $found Findings, by reference.
	 * @param string $name  Setting name of $node (atomic wrappers pass their own name to `value`).
	 */
	private function walk( $node, $path, $depth, array &$found, $name = '' ) {
		if ( $depth > self::MAX_DEPTH ) {
			return;
		}

		if ( is_string( $node ) ) {
			// Custom attributes ("name|value" per line) — Elementor Pro `_attributes` and similar addon controls.
			if ( preg_match( '/(^|_)attributes$/', $name ) ) {
				$this->add( $found, $this->check_custom_attributes( $node, $path, 'attributes' === $name ), $node );
			}
			// URL-like settings: Elementor link controls are arrays with a `url` key, atomic links have `destination`.
			if ( preg_match( '/^(url|href|link|destination)$|_(url|link|href)$/', $name ) ) {
				$this->add( $found, $this->check_url( $node, $path ), $node );
			}
			$this->add( $found, $this->check_string( $node, $path ), $node );
			return;
		}

		if ( ! is_array( $node ) && ! is_object( $node ) ) {
			return;
		}

		$node     = (array) $node;
		$is_typed = isset( $node['$$type'] );
		if ( $is_typed && 'url' === $node['$$type'] ) {
			$name = 'url';
		}

		// Atomic custom attribute: { "key": ..., "value": ... }, both usually typed strings.
		if ( isset( $node['key'], $node['value'] ) ) {
			$attr_name  = $this->unwrap( $node['key'] );
			$attr_value = $this->unwrap( $node['value'] );
			$this->add( $found, $this->check_attribute_pair( $attr_name, $attr_value, $path ), $attr_name . '|' . $attr_value );
		}

		foreach ( $node as $key => $value ) {
			$key = (string) $key;
			$this->walk(
				$value,
				'' === $path ? $key : $path . '.' . $key,
				$depth + 1,
				$found,
				$is_typed && 'value' === $key ? $name : $key
			);
		}
	}

	/**
	 * Scalar inside an Elementor 4 typed value, however many wrappers it has. '' when there is none.
	 *
	 * @param mixed $prop Typed value or plain scalar.
	 * @return string
	 */
	private function unwrap( $prop ) {
		while ( is_array( $prop ) || is_object( $prop ) ) {
			$prop = (array) $prop;
			$prop = isset( $prop['$$type'], $prop['value'] ) ? $prop['value'] : null;
		}
		return is_scalar( $prop ) ? (string) $prop : '';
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

	/**
	 * @param string $value  "name|value" lines, or ready markup when $is_raw.
	 * @param string $path   Path for the log.
	 * @param bool   $is_raw Setting is named exactly `attributes`: atomic templates print a string there as is.
	 */
	private function check_custom_attributes( $value, $path, $is_raw ) {
		foreach ( preg_split( '/\r\n|\r|\n/', $value ) as $line ) {
			$name = strtolower( trim( strtok( $line, '|' ) ) );
			if ( '' !== $name && preg_match( '/^' . self::EVENT . '$/', $name ) ) {
				return $this->finding( $path, 'event handler in custom attributes' );
			}
		}
		if ( $is_raw && preg_match( '/(?:^|[\s\/"\'])' . self::EVENT . '\s*=/i', $value ) ) {
			return $this->finding( $path, 'event handler in custom attributes' );
		}
		return null;
	}

	/**
	 * Elementor Pro prints atomic attributes as `key="value"` without escaping, so a name such as
	 * `x onclick` creates a second attribute. Every part of the name is checked.
	 */
	private function check_attribute_pair( $name, $value, $path ) {
		foreach ( preg_split( '/[\s\/"\'<>=]+/', strtolower( $name ), -1, PREG_SPLIT_NO_EMPTY ) as $part ) {
			if ( preg_match( '/^' . self::EVENT . '$/', $part ) ) {
				return $this->finding( $path, 'event handler in custom attributes' );
			}
			if ( preg_match( '/^(?:href|xlink:href|src|action|formaction|data)$/', $part ) && $this->check_url( $value, $path ) ) {
				return $this->finding( $path, 'script URL in custom attributes' );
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
