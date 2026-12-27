<?php
/**
 * Minimal, strict CBOR decoder (RFC 8949) for WebAuthn payloads.
 *
 * Supports only what WebAuthn needs: integers, byte/text strings, arrays,
 * maps, tags, simple values and floats. Indefinite lengths are rejected
 * (CTAP2 canonical encoding forbids them). Nesting depth and sizes are capped.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

class ZPIT_CBOR_Exception extends Exception {}

final class ZPIT_CBOR {

	const MAX_DEPTH = 16;
	const MAX_ITEMS = 4096;

	/** @var string */
	private $data;
	/** @var int */
	private $pos;
	/** @var int */
	private $len;

	private function __construct( $data, $offset ) {
		$this->data = $data;
		$this->pos  = $offset;
		$this->len  = strlen( $data );
	}

	/**
	 * Decode one CBOR item.
	 *
	 * @param string $data   Binary data.
	 * @param int    $offset Start offset.
	 * @param int    $end    Receives the offset right after the decoded item.
	 * @return mixed
	 * @throws ZPIT_CBOR_Exception On malformed input.
	 */
	public static function decode( $data, $offset = 0, &$end = null ) {
		$d     = new self( (string) $data, (int) $offset );
		$value = $d->item( 0 );
		$end   = $d->pos;
		return $value;
	}

	/**
	 * Decode and require that the whole buffer is consumed.
	 */
	public static function decode_all( $data ) {
		$end   = 0;
		$value = self::decode( $data, 0, $end );
		if ( strlen( $data ) !== $end ) {
			throw new ZPIT_CBOR_Exception( 'Trailing bytes after CBOR item.' );
		}
		return $value;
	}

	private function read( $n ) {
		if ( $n < 0 || $n > $this->len - $this->pos ) {
			throw new ZPIT_CBOR_Exception( 'Unexpected end of CBOR data.' );
		}
		$out        = substr( $this->data, $this->pos, $n );
		$this->pos += $n;
		return $out;
	}

	private function length( $info ) {
		if ( $info < 24 ) {
			return $info;
		}
		switch ( $info ) {
			case 24:
				return ord( $this->read( 1 ) );
			case 25:
				return unpack( 'n', $this->read( 2 ) )[1];
			case 26:
				return unpack( 'N', $this->read( 4 ) )[1];
			case 27:
				$p = unpack( 'N2', $this->read( 8 ) );
				if ( $p[1] > 0x7FFFFFFF ) {
					throw new ZPIT_CBOR_Exception( 'CBOR integer too large.' );
				}
				return ( $p[1] << 32 ) | $p[2];
		}
		throw new ZPIT_CBOR_Exception( 'Unsupported CBOR length encoding.' );
	}

	private function item( $depth ) {
		if ( $depth > self::MAX_DEPTH ) {
			throw new ZPIT_CBOR_Exception( 'CBOR nesting too deep.' );
		}
		$byte  = ord( $this->read( 1 ) );
		$major = $byte >> 5;
		$info  = $byte & 0x1F;

		if ( 7 === $major ) {
			return $this->simple( $info );
		}

		$val = $this->length( $info );

		switch ( $major ) {
			case 0:
				return $val;
			case 1:
				return -1 - $val;
			case 2:
			case 3:
				return $this->read( $val );
			case 4:
				if ( $val > self::MAX_ITEMS ) {
					throw new ZPIT_CBOR_Exception( 'CBOR array too large.' );
				}
				$out = array();
				for ( $i = 0; $i < $val; $i++ ) {
					$out[] = $this->item( $depth + 1 );
				}
				return $out;
			case 5:
				if ( $val > self::MAX_ITEMS ) {
					throw new ZPIT_CBOR_Exception( 'CBOR map too large.' );
				}
				$out = array();
				for ( $i = 0; $i < $val; $i++ ) {
					$k = $this->item( $depth + 1 );
					if ( ! is_int( $k ) && ! is_string( $k ) ) {
						throw new ZPIT_CBOR_Exception( 'Unsupported CBOR map key.' );
					}
					if ( array_key_exists( $k, $out ) ) {
						throw new ZPIT_CBOR_Exception( 'Duplicate CBOR map key.' );
					}
					$out[ $k ] = $this->item( $depth + 1 );
				}
				return $out;
			case 6:
				return $this->item( $depth + 1 ); // Ignore tag, return tagged value.
		}
		throw new ZPIT_CBOR_Exception( 'Invalid CBOR major type.' );
	}

	private function simple( $info ) {
		switch ( $info ) {
			case 20:
				return false;
			case 21:
				return true;
			case 22:
			case 23:
				return null;
			case 25:
				$h   = unpack( 'n', $this->read( 2 ) )[1];
				$exp = ( $h >> 10 ) & 0x1F;
				$man = $h & 0x3FF;
				if ( 0 === $exp ) {
					$v = $man * pow( 2, -24 );
				} elseif ( 31 === $exp ) {
					$v = $man ? NAN : INF;
				} else {
					$v = ( $man + 1024 ) * pow( 2, $exp - 25 );
				}
				return ( $h & 0x8000 ) ? -$v : $v;
			case 26:
				return unpack( 'G', $this->read( 4 ) )[1];
			case 27:
				return unpack( 'E', $this->read( 8 ) )[1];
		}
		throw new ZPIT_CBOR_Exception( 'Unsupported CBOR simple value.' );
	}
}
