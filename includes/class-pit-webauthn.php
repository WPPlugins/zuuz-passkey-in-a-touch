<?php
/**
 * WebAuthn (FIDO2) relying-party verification.
 *
 * Implements the registration and authentication ceremonies of
 * W3C Web Authentication Level 2/3, sections 7.1 and 7.2, with:
 *  - "none" attestation (no device tracking, standard for passkeys);
 *  - user verification REQUIRED (biometric / device PIN);
 *  - ES256, RS256 and (when libsodium is present) EdDSA keys.
 *
 * This class is free of WordPress calls so it can be unit tested.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

class ZPIT_WebAuthn_Exception extends Exception {}

final class ZPIT_WebAuthn {

	const FLAG_UP = 0x01; // User present.
	const FLAG_UV = 0x04; // User verified.
	const FLAG_BE = 0x08; // Backup eligible (synced passkey possible).
	const FLAG_BS = 0x10; // Backed up.
	const FLAG_AT = 0x40; // Attested credential data included.
	const FLAG_ED = 0x80; // Extension data included.

	const ALG_ES256 = -7;
	const ALG_EDDSA = -8;
	const ALG_RS256 = -257;

	/** @var string */
	private $rp_id;
	/** @var string[] */
	private $origins;

	/**
	 * @param string   $rp_id   Relying party ID (a registrable domain).
	 * @param string[] $origins Exact origins allowed, e.g. https://example.com.
	 */
	public function __construct( $rp_id, array $origins ) {
		$this->rp_id   = strtolower( $rp_id );
		$this->origins = array_values( array_unique( array_map( 'strtolower', $origins ) ) );
	}

	/** Algorithms we can verify, in order of preference. */
	public static function supported_algorithms() {
		$algs = array();
		if ( function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			$algs[] = self::ALG_EDDSA;
		}
		$algs[] = self::ALG_ES256;
		$algs[] = self::ALG_RS256;
		return $algs;
	}

	public static function b64u_encode( $bin ) {
		return rtrim( strtr( base64_encode( $bin ), '+/', '-_' ), '=' );
	}

	public static function b64u_decode( $str ) {
		if ( ! is_string( $str ) || ! preg_match( '/^[A-Za-z0-9_-]*$/', $str ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Invalid base64url data.' );
		}
		$out = base64_decode( strtr( $str, '-_', '+/' ), true );
		if ( false === $out ) {
			throw new ZPIT_WebAuthn_Exception( 'Invalid base64url data.' );
		}
		return $out;
	}

	/**
	 * Verify a registration response.
	 *
	 * @param string $client_data_json  Raw clientDataJSON bytes.
	 * @param string $attestation_obj   Raw attestationObject bytes.
	 * @param string $challenge         Raw challenge bytes issued by the server.
	 * @return array{credential_id:string,public_key:string,alg:int,sign_count:int,aaguid:string,backup_eligible:bool,backed_up:bool}
	 * @throws ZPIT_WebAuthn_Exception On any verification failure.
	 */
	public function verify_registration( $client_data_json, $attestation_obj, $challenge ) {
		$this->check_client_data( $client_data_json, 'webauthn.create', $challenge );

		try {
			$att = ZPIT_CBOR::decode_all( $attestation_obj );
		} catch ( ZPIT_CBOR_Exception $e ) {
			throw new ZPIT_WebAuthn_Exception( 'Malformed attestation object.' );
		}
		if ( ! is_array( $att ) || ! isset( $att['authData'], $att['fmt'] ) || ! is_string( $att['authData'] ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Malformed attestation object.' );
		}

		$auth = $this->parse_auth_data( $att['authData'] );
		if ( ! ( $auth['flags'] & self::FLAG_AT ) || null === $auth['credential_id'] ) {
			throw new ZPIT_WebAuthn_Exception( 'No credential data in response.' );
		}

		$cose = $auth['cose'];
		$alg  = isset( $cose[3] ) ? $cose[3] : null;
		if ( ! in_array( $alg, self::supported_algorithms(), true ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Unsupported key algorithm.' );
		}
		// Validate the key now so a broken key can never be stored.
		$this->cose_to_verifier( $cose );

		return array(
			'credential_id'   => $auth['credential_id'],
			'public_key'      => $auth['cose_raw'],
			'alg'             => $alg,
			'sign_count'      => $auth['sign_count'],
			'aaguid'          => $auth['aaguid'],
			'backup_eligible' => (bool) ( $auth['flags'] & self::FLAG_BE ),
			'backed_up'       => (bool) ( $auth['flags'] & self::FLAG_BS ),
		);
	}

	/**
	 * Verify an authentication (assertion) response.
	 *
	 * @param string $client_data_json Raw clientDataJSON bytes.
	 * @param string $auth_data        Raw authenticatorData bytes.
	 * @param string $signature        Raw signature bytes.
	 * @param string $challenge        Raw challenge bytes issued by the server.
	 * @param string $cose_public_key  Stored COSE public key bytes.
	 * @param int    $stored_count     Stored signature counter.
	 * @return array{sign_count:int,backed_up:bool}
	 * @throws ZPIT_WebAuthn_Exception On any verification failure.
	 */
	public function verify_assertion( $client_data_json, $auth_data, $signature, $challenge, $cose_public_key, $stored_count ) {
		$this->check_client_data( $client_data_json, 'webauthn.get', $challenge );
		$auth = $this->parse_auth_data( $auth_data );

		try {
			$cose = ZPIT_CBOR::decode_all( $cose_public_key );
		} catch ( ZPIT_CBOR_Exception $e ) {
			throw new ZPIT_WebAuthn_Exception( 'Stored key is corrupt.' );
		}

		$signed = $auth_data . hash( 'sha256', $client_data_json, true );
		$verify = $this->cose_to_verifier( $cose );
		if ( ! $verify( $signed, $signature ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Invalid signature.' );
		}

		// Signature counter: detects cloned authenticators. Synced passkeys
		// report 0 forever, in which case the check does not apply.
		$new = $auth['sign_count'];
		if ( ( $new > 0 || $stored_count > 0 ) && $new <= $stored_count ) {
			throw new ZPIT_WebAuthn_Exception( 'Signature counter did not increase: possible cloned authenticator.' );
		}

		return array(
			'sign_count' => $new,
			'backed_up'  => (bool) ( $auth['flags'] & self::FLAG_BS ),
		);
	}

	private function check_client_data( $json, $type, $challenge ) {
		$cd = json_decode( $json, true );
		if ( ! is_array( $cd ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Malformed client data.' );
		}
		if ( ! isset( $cd['type'] ) || $type !== $cd['type'] ) {
			throw new ZPIT_WebAuthn_Exception( 'Wrong ceremony type.' );
		}
		if ( ! isset( $cd['challenge'] ) || ! is_string( $cd['challenge'] ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Missing challenge.' );
		}
		if ( ! hash_equals( self::b64u_encode( $challenge ), $cd['challenge'] ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Challenge mismatch.' );
		}
		if ( ! isset( $cd['origin'] ) || ! is_string( $cd['origin'] ) || ! in_array( strtolower( $cd['origin'] ), $this->origins, true ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Origin not allowed.' );
		}
		if ( ! empty( $cd['crossOrigin'] ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Cross-origin requests are not allowed.' );
		}
	}

	private function parse_auth_data( $ad ) {
		if ( ! is_string( $ad ) || strlen( $ad ) < 37 ) {
			throw new ZPIT_WebAuthn_Exception( 'Authenticator data too short.' );
		}
		if ( ! hash_equals( hash( 'sha256', $this->rp_id, true ), substr( $ad, 0, 32 ) ) ) {
			throw new ZPIT_WebAuthn_Exception( 'RP ID mismatch.' );
		}
		$flags = ord( $ad[32] );
		if ( ! ( $flags & self::FLAG_UP ) ) {
			throw new ZPIT_WebAuthn_Exception( 'User presence is required.' );
		}
		if ( ! ( $flags & self::FLAG_UV ) ) {
			throw new ZPIT_WebAuthn_Exception( 'User verification is required.' );
		}
		if ( ( $flags & self::FLAG_BS ) && ! ( $flags & self::FLAG_BE ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Invalid backup flags.' );
		}

		$out = array(
			'flags'         => $flags,
			'sign_count'    => unpack( 'N', substr( $ad, 33, 4 ) )[1],
			'aaguid'        => '',
			'credential_id' => null,
			'cose'          => null,
			'cose_raw'      => null,
		);
		$pos = 37;

		if ( $flags & self::FLAG_AT ) {
			if ( strlen( $ad ) < $pos + 18 ) {
				throw new ZPIT_WebAuthn_Exception( 'Truncated credential data.' );
			}
			$aaguid        = bin2hex( substr( $ad, $pos, 16 ) );
			$out['aaguid'] = vsprintf( '%s-%s-%s-%s-%s', array( substr( $aaguid, 0, 8 ), substr( $aaguid, 8, 4 ), substr( $aaguid, 12, 4 ), substr( $aaguid, 16, 4 ), substr( $aaguid, 20 ) ) );
			$pos          += 16;
			$id_len        = unpack( 'n', substr( $ad, $pos, 2 ) )[1];
			$pos          += 2;
			if ( $id_len < 16 || $id_len > 1023 || strlen( $ad ) < $pos + $id_len ) {
				throw new ZPIT_WebAuthn_Exception( 'Invalid credential ID.' );
			}
			$out['credential_id'] = substr( $ad, $pos, $id_len );
			$pos                 += $id_len;
			try {
				$end         = 0;
				$out['cose'] = ZPIT_CBOR::decode( $ad, $pos, $end );
			} catch ( ZPIT_CBOR_Exception $e ) {
				throw new ZPIT_WebAuthn_Exception( 'Malformed public key.' );
			}
			if ( ! is_array( $out['cose'] ) ) {
				throw new ZPIT_WebAuthn_Exception( 'Malformed public key.' );
			}
			$out['cose_raw'] = substr( $ad, $pos, $end - $pos );
			$pos             = $end;
		}

		if ( $flags & self::FLAG_ED ) {
			try {
				$end = 0;
				ZPIT_CBOR::decode( $ad, $pos, $end );
				$pos = $end;
			} catch ( ZPIT_CBOR_Exception $e ) {
				throw new ZPIT_WebAuthn_Exception( 'Malformed extension data.' );
			}
		}

		if ( strlen( $ad ) !== $pos ) {
			throw new ZPIT_WebAuthn_Exception( 'Unexpected trailing authenticator data.' );
		}
		return $out;
	}

	/**
	 * Build a verifier closure for a COSE key: function( $data, $sig ): bool.
	 */
	private function cose_to_verifier( $cose ) {
		if ( ! is_array( $cose ) || ! isset( $cose[1], $cose[3] ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Malformed public key.' );
		}
		$kty = $cose[1];
		$alg = $cose[3];

		if ( 2 === $kty && self::ALG_ES256 === $alg ) {
			$x = isset( $cose[-2] ) ? $cose[-2] : '';
			$y = isset( $cose[-3] ) ? $cose[-3] : '';
			if ( ! isset( $cose[-1] ) || 1 !== $cose[-1] || ! is_string( $x ) || ! is_string( $y ) || 32 !== strlen( $x ) || 32 !== strlen( $y ) ) {
				throw new ZPIT_WebAuthn_Exception( 'Invalid P-256 key.' );
			}
			$der = hex2bin( '3059301306072a8648ce3d020106082a8648ce3d030107034200' ) . "\x04" . $x . $y;
			$key = $this->load_key( $der );
			return static function ( $data, $sig ) use ( $key ) {
				return 1 === openssl_verify( $data, $sig, $key, OPENSSL_ALGO_SHA256 );
			};
		}

		if ( 3 === $kty && self::ALG_RS256 === $alg ) {
			$n = isset( $cose[-1] ) ? $cose[-1] : '';
			$e = isset( $cose[-2] ) ? $cose[-2] : '';
			if ( ! is_string( $n ) || ! is_string( $e ) || strlen( $n ) < 256 || '' === $e ) {
				throw new ZPIT_WebAuthn_Exception( 'Invalid RSA key (minimum 2048 bit).' );
			}
			$rsa = self::der( 0x30, self::der_int( $n ) . self::der_int( $e ) );
			$der = self::der(
				0x30,
				self::der( 0x30, self::der( 0x06, hex2bin( '2a864886f70d010101' ) ) . "\x05\x00" )
				. self::der( 0x03, "\x00" . $rsa )
			);
			$key = $this->load_key( $der );
			return static function ( $data, $sig ) use ( $key ) {
				return 1 === openssl_verify( $data, $sig, $key, OPENSSL_ALGO_SHA256 );
			};
		}

		if ( 1 === $kty && self::ALG_EDDSA === $alg && function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			$x = isset( $cose[-2] ) ? $cose[-2] : '';
			if ( ! isset( $cose[-1] ) || 6 !== $cose[-1] || ! is_string( $x ) || 32 !== strlen( $x ) ) {
				throw new ZPIT_WebAuthn_Exception( 'Invalid Ed25519 key.' );
			}
			return static function ( $data, $sig ) use ( $x ) {
				if ( ! is_string( $sig ) || 64 !== strlen( $sig ) ) {
					return false;
				}
				try {
					return sodium_crypto_sign_verify_detached( $sig, $data, $x );
				} catch ( Exception $e ) {
					return false;
				}
			};
		}

		throw new ZPIT_WebAuthn_Exception( 'Unsupported key type.' );
	}

	private function load_key( $der ) {
		$pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $der ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
		$key = openssl_pkey_get_public( $pem );
		if ( false === $key ) {
			throw new ZPIT_WebAuthn_Exception( 'Public key rejected by OpenSSL.' );
		}
		return $key;
	}

	private static function der( $tag, $content ) {
		$len = strlen( $content );
		if ( $len < 0x80 ) {
			$l = chr( $len );
		} else {
			$bytes = ltrim( pack( 'N', $len ), "\x00" );
			$l     = chr( 0x80 | strlen( $bytes ) ) . $bytes;
		}
		return chr( $tag ) . $l . $content;
	}

	private static function der_int( $bin ) {
		$bin = ltrim( $bin, "\x00" );
		if ( '' === $bin || ord( $bin[0] ) & 0x80 ) {
			$bin = "\x00" . $bin;
		}
		return self::der( 0x02, $bin );
	}
}
