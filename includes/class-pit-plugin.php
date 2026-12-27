<?php
/**
 * WordPress integration: login button, profile management, AJAX endpoints.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

final class ZPIT_Plugin {

	const CHALLENGE_TTL = 300;  // Seconds a challenge stays valid.
	const TIMEOUT_MS    = 120000;
	const RATE_WINDOW   = 600;  // Window for the failed-login limit, in seconds.
	const META_HANDLE   = 'zpit_user_handle';

	public static function init() {
		add_action( 'admin_init', array( 'ZPIT_Store', 'maybe_install' ) );

		// Login screen.
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'login_assets' ) );
		add_action( 'login_form', array( __CLASS__, 'login_button' ) );

		// Profile screen.
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'profile_assets' ) );
		add_action( 'show_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'profile_section' ) );

		// AJAX. Login endpoints are open to anonymous visitors by design.
		foreach ( array( 'login_options', 'login_verify' ) as $a ) {
			add_action( 'wp_ajax_nopriv_zpit_' . $a, array( __CLASS__, 'ajax_' . $a ) );
			add_action( 'wp_ajax_zpit_' . $a, array( __CLASS__, 'ajax_' . $a ) );
		}
		foreach ( array( 'register_options', 'register_verify', 'rename', 'delete' ) as $a ) {
			add_action( 'wp_ajax_zpit_' . $a, array( __CLASS__, 'ajax_' . $a ) );
		}

		// Clean up when a user is deleted.
		if ( is_multisite() ) {
			add_action( 'wpmu_delete_user', array( 'ZPIT_Store', 'delete_for_user' ) );
		} else {
			add_action( 'deleted_user', array( 'ZPIT_Store', 'delete_for_user' ) );
		}
	}

	/* ------------------------------------------------------------------ */
	/* Relying party: zero configuration, derived from the site URL.      */
	/* ------------------------------------------------------------------ */

	public static function rp_id() {
		$host = strtolower( (string) wp_parse_url( site_url(), PHP_URL_HOST ) );
		// "www.example.com" -> "example.com" so passkeys work with and without www.
		if ( 0 === strpos( $host, 'www.' ) && substr_count( $host, '.' ) >= 2 ) {
			$host = substr( $host, 4 );
		}
		/** Filter the WebAuthn relying party ID. Must be the site host or a parent domain of it. */
		return apply_filters( 'zpit_rp_id', $host );
	}

	public static function origins() {
		$origins = array();
		foreach ( array( site_url(), home_url() ) as $url ) {
			$p = wp_parse_url( $url );
			if ( empty( $p['scheme'] ) || empty( $p['host'] ) ) {
				continue;
			}
			$o = strtolower( $p['scheme'] . '://' . $p['host'] );
			if ( ! empty( $p['port'] ) && ! ( ( 'https' === $p['scheme'] && 443 === (int) $p['port'] ) || ( 'http' === $p['scheme'] && 80 === (int) $p['port'] ) ) ) {
				$o .= ':' . (int) $p['port'];
			}
			$origins[] = $o;
		}
		/** Filter the exact origins accepted in WebAuthn responses. */
		return apply_filters( 'zpit_allowed_origins', array_values( array_unique( $origins ) ) );
	}

	public static function webauthn() {
		return new ZPIT_WebAuthn( self::rp_id(), self::origins() );
	}

	/** WebAuthn only works over HTTPS (or on localhost during development). */
	public static function available() {
		$host = (string) wp_parse_url( site_url(), PHP_URL_HOST );
		return is_ssl() || 'localhost' === $host || '127.0.0.1' === $host || '.localhost' === substr( $host, -10 );
	}

	/* ------------------------------------------------------------------ */
	/* Challenges: random, single use, short lived, bound to a ceremony.  */
	/* ------------------------------------------------------------------ */

	/** Cookie that ties a sign-in challenge to the browser that asked for it. */
	const BIND_COOKIE = 'zpit_bind';

	public static function new_challenge( $type, $user_id = 0, $bind_browser = false ) {
		$id        = ZPIT_WebAuthn::b64u_encode( random_bytes( 16 ) );
		$challenge = random_bytes( 32 );
		$data      = array(
			'c'       => ZPIT_WebAuthn::b64u_encode( $challenge ),
			'type'    => $type,
			'user'    => (int) $user_id,
			'expires' => time() + self::CHALLENGE_TTL,
		);
		if ( $bind_browser ) {
			// A random secret kept in an HttpOnly, SameSite=Strict cookie: only the
			// browser that asked for the challenge can complete the sign-in, so a
			// cross-site request cannot sign a visitor into another account.
			$secret    = ZPIT_WebAuthn::b64u_encode( random_bytes( 32 ) );
			$data['b'] = hash( 'sha256', $secret );
			if ( ! headers_sent() ) {
				setcookie(
					self::BIND_COOKIE,
					$secret,
					array(
						'expires'  => time() + self::CHALLENGE_TTL,
						'path'     => SITECOOKIEPATH ? SITECOOKIEPATH : '/',
						'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
						'secure'   => is_ssl(),
						'httponly' => true,
						'samesite' => 'Strict',
					)
				);
			}
		}
		set_transient( 'zpit_c_' . $id, $data, self::CHALLENGE_TTL );
		return array( $id, $challenge );
	}

	private static function browser_secret() {
		$v = isset( $_COOKIE[ self::BIND_COOKIE ] ) && is_string( $_COOKIE[ self::BIND_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::BIND_COOKIE ] ) ) : '';
		return preg_match( '/^[A-Za-z0-9_-]{43}$/', $v ) ? $v : '';
	}

	public static function take_challenge( $id, $type, $user_id = 0 ) {
		if ( ! is_string( $id ) || ! preg_match( '/^[A-Za-z0-9_-]{22}$/', $id ) ) {
			return false;
		}
		$data = get_transient( 'zpit_c_' . $id );
		delete_transient( 'zpit_c_' . $id ); // Single use, whatever happens next.
		if ( ! is_array( $data ) || $data['type'] !== $type || (int) $data['user'] !== (int) $user_id || $data['expires'] < time() ) {
			return false;
		}
		if ( isset( $data['b'] ) ) {
			$secret = self::browser_secret();
			if ( '' === $secret || ! hash_equals( $data['b'], hash( 'sha256', $secret ) ) ) {
				return false;
			}
		}
		return ZPIT_WebAuthn::b64u_decode( $data['c'] );
	}

	public static function user_handle( $user_id ) {
		$h = get_user_meta( $user_id, self::META_HANDLE, true );
		if ( ! is_string( $h ) || '' === $h ) {
			$h = ZPIT_WebAuthn::b64u_encode( random_bytes( 32 ) );
			update_user_meta( $user_id, self::META_HANDLE, $h );
		}
		return $h;
	}

	/* ------------------------------------------------------------------ */
	/* Helpers.                                                           */
	/* ------------------------------------------------------------------ */

	public static function post( $key ) {
		// Every value the plugin reads is plain text: ids, numbers, a passkey name,
		// a URL (validated again by the caller) or JSON made of base64url strings.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- every caller runs check_ajax_referer() (or check_admin_referer()) first.
		return isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
	}

	public static function credential_from_post() {
		$json = self::post( 'credential' );
		$cred = is_string( $json ) && strlen( $json ) < 65536 ? json_decode( $json, true ) : null;
		if ( ! is_array( $cred ) || empty( $cred['rawId'] ) || empty( $cred['response'] ) || ! is_array( $cred['response'] ) ) {
			throw new ZPIT_WebAuthn_Exception( 'Malformed credential.' );
		}
		if ( isset( $cred['type'] ) && 'public-key' !== $cred['type'] ) {
			throw new ZPIT_WebAuthn_Exception( 'Wrong credential type.' );
		}
		return $cred;
	}

	public static function clean_name( $name ) {
		$name = trim( sanitize_text_field( (string) $name ) );
		if ( function_exists( 'mb_substr' ) ) {
			$name = mb_substr( $name, 0, 60 );
		} else {
			$name = substr( $name, 0, 60 );
		}
		return '' === $name ? __( 'Passkey', 'zuuz-passkey-in-a-touch' ) : $name;
	}

	private static function client_ip_key() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$ip = filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
		return 'zpit_rl_' . md5( $ip . wp_salt( 'nonce' ) );
	}

	public static function rate_limited() {
		return (int) get_transient( self::client_ip_key() ) >= (int) ZPIT_Settings::get( 'rate_limit' );
	}

	public static function record_failure() {
		$key = self::client_ip_key();
		set_transient( $key, (int) get_transient( $key ) + 1, self::RATE_WINDOW );
	}

	public static function generic_login_error() {
		return __( 'Passkey not recognized. Try again or sign in with your password.', 'zuuz-passkey-in-a-touch' );
	}

	/* ------------------------------------------------------------------ */
	/* AJAX: login.                                                       */
	/* ------------------------------------------------------------------ */

	public static function ajax_login_options() {
		check_ajax_referer( 'zpit_login' );
		if ( self::rate_limited() ) {
			wp_send_json_error( array( 'message' => __( 'Too many attempts. Please wait a few minutes.', 'zuuz-passkey-in-a-touch' ) ), 429 );
		}
		list( $id, $challenge ) = self::new_challenge( 'get', 0, true );
		wp_send_json_success(
			array(
				'challengeId' => $id,
				'publicKey'   => array(
					'challenge'        => ZPIT_WebAuthn::b64u_encode( $challenge ),
					'rpId'             => self::rp_id(),
					'timeout'          => self::TIMEOUT_MS,
					'userVerification' => 'required',
					'allowCredentials' => array(), // Discoverable credentials: no username needed.
				),
			)
		);
	}

	public static function ajax_login_verify() {
		check_ajax_referer( 'zpit_login' );
		if ( self::rate_limited() ) {
			wp_send_json_error( array( 'message' => __( 'Too many attempts. Please wait a few minutes.', 'zuuz-passkey-in-a-touch' ) ), 429 );
		}

		$row = null;
		try {
			$challenge = self::take_challenge( self::post( 'challengeId' ), 'get' );
			if ( false === $challenge ) {
				throw new ZPIT_WebAuthn_Exception( 'Challenge expired.' );
			}
			$cred   = self::credential_from_post();
			$raw_id = ZPIT_WebAuthn::b64u_decode( $cred['rawId'] );
			$row    = ZPIT_Store::find_by_credential( $raw_id );
			if ( ! $row ) {
				throw new ZPIT_WebAuthn_Exception( 'Unknown credential.' );
			}
			$user = get_userdata( (int) $row->user_id );
			if ( ! $user ) {
				throw new ZPIT_WebAuthn_Exception( 'User not found.' );
			}

			$r = $cred['response'];
			foreach ( array( 'clientDataJSON', 'authenticatorData', 'signature' ) as $k ) {
				if ( empty( $r[ $k ] ) || ! is_string( $r[ $k ] ) ) {
					throw new ZPIT_WebAuthn_Exception( 'Malformed assertion.' );
				}
			}
			// The authenticator's user handle, when sent, must match the account.
			if ( ! empty( $r['userHandle'] ) && ! hash_equals( self::user_handle( $user->ID ), (string) $r['userHandle'] ) ) {
				throw new ZPIT_WebAuthn_Exception( 'User handle mismatch.' );
			}

			$result = self::webauthn()->verify_assertion(
				ZPIT_WebAuthn::b64u_decode( $r['clientDataJSON'] ),
				ZPIT_WebAuthn::b64u_decode( $r['authenticatorData'] ),
				ZPIT_WebAuthn::b64u_decode( $r['signature'] ),
				$challenge,
				base64_decode( $row->public_key ),
				(int) $row->sign_count
			);
		} catch ( Exception $e ) {
			self::record_failure();
			do_action( 'zpit_login_failed', $row ? (int) $row->user_id : 0, $e->getMessage() );
			wp_send_json_error( array( 'message' => self::generic_login_error() ), 403 );
		}

		if ( ! ZPIT_Settings::user_allowed( $user ) ) {
			wp_send_json_error( array( 'message' => __( 'Passkey sign-in is not enabled for your account. Please use your password.', 'zuuz-passkey-in-a-touch' ) ), 403 );
		}

		if ( is_multisite() && ! is_user_member_of_blog( $user->ID ) && ! is_super_admin( $user->ID ) ) {
			wp_send_json_error( array( 'message' => __( 'Your account does not have access to this site.', 'zuuz-passkey-in-a-touch' ) ), 403 );
		}

		/**
		 * Allow other plugins to block a passkey login.
		 * Return a WP_Error to refuse it.
		 */
		$check = apply_filters( 'zpit_allow_login', true, $user );
		if ( is_wp_error( $check ) || true !== $check ) {
			$msg = is_wp_error( $check ) ? $check->get_error_message() : self::generic_login_error();
			wp_send_json_error( array( 'message' => wp_strip_all_tags( $msg ) ), 403 );
		}

		ZPIT_Store::touch( $row->id, $result['sign_count'], $result['backed_up'] );

		$remember = '1' === self::post( 'remember' );
		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID, $remember, is_ssl() );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook, fired like a normal sign-in.
		do_action( 'zpit_login', $user, (int) $row->id );

		wp_send_json_success( array( 'redirect' => self::login_redirect( $user ) ) );
	}

	public static function login_redirect( $user ) {
		$requested = esc_url_raw( self::post( 'redirect_to' ) );
		$redirect  = wp_validate_redirect( $requested, admin_url() );
		if ( '' === $requested || admin_url() === $redirect ) {
			if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
				$redirect = user_admin_url();
			} elseif ( ! $user->has_cap( 'edit_posts' ) ) {
				$redirect = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
			}
		}
		$redirect = apply_filters( 'login_redirect', $redirect, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter, applied like a normal sign-in.
		return wp_validate_redirect( $redirect, admin_url() );
	}

	/* ------------------------------------------------------------------ */
	/* AJAX: registration and management (logged-in users only).          */
	/* ------------------------------------------------------------------ */

	public static function ajax_register_options() {
		check_ajax_referer( 'zpit_manage' );
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			wp_send_json_error( array(), 403 );
		}

		$deny = self::registration_denied( $user );
		if ( $deny ) {
			wp_send_json_error( array( 'message' => $deny ), 403 );
		}

		list( $id, $challenge ) = self::new_challenge( 'create', $user->ID );

		$exclude = array();
		foreach ( ZPIT_Store::for_user( $user->ID ) as $row ) {
			$exclude[] = array(
				'type' => 'public-key',
				'id'   => $row->credential_id,
			);
		}
		$params = array();
		foreach ( ZPIT_WebAuthn::supported_algorithms() as $alg ) {
			$params[] = array(
				'type' => 'public-key',
				'alg'  => $alg,
			);
		}

		wp_send_json_success(
			array(
				'challengeId' => $id,
				'publicKey'   => array(
					'challenge'              => ZPIT_WebAuthn::b64u_encode( $challenge ),
					'rp'                     => array(
						'id'   => self::rp_id(),
						'name' => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
					),
					'user'                   => array(
						'id'          => self::user_handle( $user->ID ),
						'name'        => $user->user_login,
						'displayName' => $user->display_name ? $user->display_name : $user->user_login,
					),
					'pubKeyCredParams'       => $params,
					'timeout'                => self::TIMEOUT_MS,
					'attestation'            => 'none',
					'authenticatorSelection' => array(
						'residentKey'        => 'required',
						'requireResidentKey' => true,
						'userVerification'   => 'required',
					),
					'excludeCredentials'     => $exclude,
				),
			)
		);
	}

	public static function ajax_register_verify() {
		check_ajax_referer( 'zpit_manage' );
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			wp_send_json_error( array(), 403 );
		}

		$deny = self::registration_denied( $user );
		if ( $deny ) {
			wp_send_json_error( array( 'message' => $deny ), 403 );
		}

		try {
			$challenge = self::take_challenge( self::post( 'challengeId' ), 'create', $user->ID );
			if ( false === $challenge ) {
				throw new ZPIT_WebAuthn_Exception( __( 'The request expired, please try again.', 'zuuz-passkey-in-a-touch' ) );
			}
			$cred = self::credential_from_post();
			$r    = $cred['response'];
			if ( empty( $r['clientDataJSON'] ) || empty( $r['attestationObject'] ) || ! is_string( $r['clientDataJSON'] ) || ! is_string( $r['attestationObject'] ) ) {
				throw new ZPIT_WebAuthn_Exception( 'Malformed registration.' );
			}
			$result = self::webauthn()->verify_registration(
				ZPIT_WebAuthn::b64u_decode( $r['clientDataJSON'] ),
				ZPIT_WebAuthn::b64u_decode( $r['attestationObject'] ),
				$challenge
			);
			if ( ! hash_equals( $result['credential_id'], ZPIT_WebAuthn::b64u_decode( $cred['rawId'] ) ) ) {
				throw new ZPIT_WebAuthn_Exception( 'Credential ID mismatch.' );
			}
			if ( ZPIT_Store::find_by_credential( $result['credential_id'] ) ) {
				throw new ZPIT_WebAuthn_Exception( __( 'This passkey is already registered.', 'zuuz-passkey-in-a-touch' ) );
			}
		} catch ( Exception $e ) {
			wp_send_json_error( array( 'message' => sprintf( /* translators: %s: technical reason */ __( 'Could not add the passkey: %s', 'zuuz-passkey-in-a-touch' ), $e->getMessage() ) ), 400 );
		}

		$name = self::clean_name( self::post( 'name' ) );
		$id   = ZPIT_Store::add( $user->ID, $result, $name );
		if ( ! $id ) {
			wp_send_json_error( array( 'message' => __( 'Could not save the passkey.', 'zuuz-passkey-in-a-touch' ) ), 500 );
		}

		self::notify_added( $user, $name );
		do_action( 'zpit_passkey_added', $user, $id );

		wp_send_json_success( array( 'html' => self::rows_html( $user->ID ) ) );
	}

	/** Returns an error message when the user may not add another passkey, or ''. */
	private static function registration_denied( $user ) {
		if ( ! ZPIT_Settings::user_allowed( $user ) ) {
			return __( 'Passkeys are not enabled for your account.', 'zuuz-passkey-in-a-touch' );
		}
		$max = (int) ZPIT_Settings::get( 'max_per_user' );
		if ( $max > 0 && ZPIT_Store::count_for_user( $user->ID ) >= $max ) {
			/* translators: %d: maximum number of passkeys */
			return sprintf( _n( 'You can have at most %d passkey. Remove one to add another.', 'You can have at most %d passkeys. Remove one to add another.', $max, 'zuuz-passkey-in-a-touch' ), $max );
		}
		return '';
	}

	private static function target_user_or_die() {
		check_ajax_referer( 'zpit_manage' );
		$user_id = (int) self::post( 'user' );
		if ( ! $user_id || ! current_user_can( 'edit_user', $user_id ) ) {
			wp_send_json_error( array( 'message' => __( 'Not allowed.', 'zuuz-passkey-in-a-touch' ) ), 403 );
		}
		return $user_id;
	}

	public static function ajax_rename() {
		$user_id = self::target_user_or_die();
		$id      = (int) self::post( 'id' );
		if ( ! ZPIT_Store::get( $id, $user_id ) ) {
			wp_send_json_error( array(), 404 );
		}
		ZPIT_Store::rename( $id, $user_id, self::clean_name( self::post( 'name' ) ) );
		wp_send_json_success( array( 'html' => self::rows_html( $user_id ) ) );
	}

	public static function ajax_delete() {
		$user_id = self::target_user_or_die();
		$id      = (int) self::post( 'id' );
		if ( ! ZPIT_Store::delete( $id, $user_id ) ) {
			wp_send_json_error( array(), 404 );
		}
		do_action( 'zpit_passkey_removed', $user_id, $id );
		wp_send_json_success( array( 'html' => self::rows_html( $user_id ) ) );
	}

	private static function notify_added( $user, $name ) {
		if ( ! apply_filters( 'zpit_send_added_email', (bool) ZPIT_Settings::get( 'email_on_add' ), $user ) || ! is_email( $user->user_email ) ) {
			return;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] A new passkey was added to your account', 'zuuz-passkey-in-a-touch' ), $site );
		/* translators: 1: user display name, 2: passkey name, 3: site name, 4: profile URL */
		$body = sprintf( __( "Hi %1\$s,\n\na new passkey (\"%2\$s\") was just added to your account on %3\$s.\n\nIf it was you, there is nothing to do.\nIf it was not you, remove it right away from your profile and change your password:\n%4\$s\n", 'zuuz-passkey-in-a-touch' ), $user->display_name, $name, $site, admin_url( 'profile.php#pit-passkeys' ) );
		wp_mail( $user->user_email, $subject, $body );
	}

	/* ------------------------------------------------------------------ */
	/* UI: login screen.                                                  */
	/* ------------------------------------------------------------------ */

	public static function script_data( $extra = array() ) {
		return array_merge(
			array(
				'ajax'       => admin_url( 'admin-ajax.php' ),
				'loginNonce' => wp_create_nonce( 'zpit_login' ),
				'i18n' => array(
					'unsupported' => __( 'This browser does not support passkeys.', 'zuuz-passkey-in-a-touch' ),
					'cancelled'   => __( 'Operation cancelled.', 'zuuz-passkey-in-a-touch' ),
					'error'       => __( 'Something went wrong. Please try again.', 'zuuz-passkey-in-a-touch' ),
					'working'     => __( 'Waiting for your device…', 'zuuz-passkey-in-a-touch' ),
					'rename'      => __( 'New name for this passkey:', 'zuuz-passkey-in-a-touch' ),
					'confirmDel'  => __( 'Remove this passkey? You will no longer be able to sign in with it.', 'zuuz-passkey-in-a-touch' ),
					'exists'      => __( 'This device already has a passkey for your account.', 'zuuz-passkey-in-a-touch' ),
					'added'       => __( 'Passkey added. From now on you can sign in with one touch.', 'zuuz-passkey-in-a-touch' ),
				),
			),
			$extra
		);
	}

	public static function login_enabled() {
		return self::available() && ( ZPIT_Settings::get( 'login_button' ) || ZPIT_Settings::get( 'autofill' ) );
	}

	/** Load the passkey script on a front-end page (used by login buttons placed anywhere). */
	public static function enqueue_front() {
		if ( ! self::available() || wp_script_is( 'zpit', 'enqueued' ) ) {
			return;
		}
		wp_enqueue_style( 'zpit', plugins_url( 'assets/pit.css', ZPIT_FILE ), array(), ZPIT_VERSION );
		wp_enqueue_script( 'zpit', plugins_url( 'assets/pit.js', ZPIT_FILE ), array(), ZPIT_VERSION, true );
		$extra = array( 'mode' => 'front' );
		if ( is_user_logged_in() ) {
			$extra['nonce'] = wp_create_nonce( 'zpit_manage' );
		}
		wp_localize_script( 'zpit', 'ZPIT', self::script_data( $extra ) );
	}

	/** Markup of a passkey sign-in button for use outside wp-login.php. */
	public static function front_button_html( $redirect = '', $label = '' ) {
		if ( is_user_logged_in() || ! self::available() ) {
			return '';
		}
		self::enqueue_front();
		$label = '' !== $label ? $label : __( 'Sign in with a passkey', 'zuuz-passkey-in-a-touch' );
		return '<div class="pit-front" hidden>'
			. '<button type="button" class="button pit-login-button" data-pit-login data-redirect="' . esc_attr( $redirect ) . '">'
			. '<span class="pit-icon" aria-hidden="true"></span>' . esc_html( $label ) . '</button>'
			. '<p class="pit-message" role="alert" aria-live="polite"></p></div>';
	}

	public static function login_assets() {
		if ( ! self::login_enabled() ) {
			return;
		}
		wp_enqueue_style( 'zpit', plugins_url( 'assets/pit.css', ZPIT_FILE ), array(), ZPIT_VERSION );
		wp_enqueue_script( 'zpit', plugins_url( 'assets/pit.js', ZPIT_FILE ), array(), ZPIT_VERSION, true );
		wp_localize_script( 'zpit', 'ZPIT', self::script_data(
				array(
					'mode'     => 'login',
					'button'   => (bool) ZPIT_Settings::get( 'login_button' ),
					'autofill' => (bool) ZPIT_Settings::get( 'autofill' ),
				)
			) );
	}

	public static function login_button() {
		if ( ! self::login_enabled() ) {
			return;
		}
		echo '<div id="pit-login" class="pit-login" hidden>'
			. '<button type="button" class="button button-large pit-login-button" id="pit-login-button">'
			. '<span class="pit-icon" aria-hidden="true"></span>'
			. esc_html__( 'Sign in with a passkey', 'zuuz-passkey-in-a-touch' )
			. '</button>'
			. '<p class="pit-or"><span>' . esc_html__( 'or with your password', 'zuuz-passkey-in-a-touch' ) . '</span></p>'
			. '<p class="pit-message" id="pit-login-message" role="alert" aria-live="polite"></p>'
			. '</div>';
	}

	/* ------------------------------------------------------------------ */
	/* UI: profile screen.                                                */
	/* ------------------------------------------------------------------ */

	public static function profile_assets( $hook ) {
		if ( 'settings_page_zuuz-passkey-in-a-touch' === $hook ) {
			wp_enqueue_style( 'zpit', plugins_url( 'assets/pit.css', ZPIT_FILE ), array(), ZPIT_VERSION );
			// "Copy email" button on the Copyright and privacy tab.
			wp_register_script( 'zpit-about', false, array(), ZPIT_VERSION, true );
			wp_enqueue_script( 'zpit-about' );
			wp_add_inline_script(
				'zpit-about',
				"( function () { var b = document.getElementById( 'pit-copy-email' ); if ( ! b || ! navigator.clipboard ) { return; } b.addEventListener( 'click', function () { navigator.clipboard.writeText( b.getAttribute( 'data-email' ) ).then( function () { b.textContent = b.getAttribute( 'data-done' ); } ); } ); }() );"
			);
			return;
		}
		if ( 'profile.php' !== $hook && 'user-edit.php' !== $hook ) {
			return;
		}
		wp_enqueue_style( 'zpit', plugins_url( 'assets/pit.css', ZPIT_FILE ), array(), ZPIT_VERSION );
		wp_enqueue_script( 'zpit', plugins_url( 'assets/pit.js', ZPIT_FILE ), array(), ZPIT_VERSION, true );
		wp_localize_script(
			'zpit',
			'ZPIT',
			self::script_data(
				array(
					'mode'  => 'profile',
					'nonce' => wp_create_nonce( 'zpit_manage' ),
				)
			)
		);
	}

	public static function profile_section( $user ) {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		$own     = get_current_user_id() === (int) $user->ID;
		$allowed = ZPIT_Settings::user_allowed( $user );
		if ( ! $allowed && ! ZPIT_Store::count_for_user( $user->ID ) ) {
			return; // Role not enabled and nothing to manage.
		}
		?>
		<h2 id="pit-passkeys"><?php esc_html_e( 'Passkeys', 'zuuz-passkey-in-a-touch' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Sign in with one touch', 'zuuz-passkey-in-a-touch' ); ?></th>
				<td>
					<div class="pit-profile pit-profile-card" id="pit-profile" data-user="<?php echo (int) $user->ID; ?>">
						<?php if ( $own && $allowed ) : ?>
							<p class="description"><?php esc_html_e( 'A passkey lets you sign in with your fingerprint, face or device PIN instead of typing your password. Your password keeps working as before.', 'zuuz-passkey-in-a-touch' ); ?></p>
							<?php if ( self::available() ) : ?>
								<p class="pit-add-row">
									<label for="pit-name"><?php esc_html_e( 'Passkey name', 'zuuz-passkey-in-a-touch' ); ?></label><br>
									<input type="text" id="pit-name" class="regular-text" maxlength="60" autocomplete="off" placeholder="<?php esc_attr_e( 'e.g. My iPhone, Office laptop', 'zuuz-passkey-in-a-touch' ); ?>">
									<button type="button" class="button button-primary" id="pit-add"><?php esc_html_e( 'Add a passkey', 'zuuz-passkey-in-a-touch' ); ?></button>
								</p>
								<p class="description"><?php esc_html_e( 'Choose a name that helps you recognize the device, then confirm with your fingerprint, face or PIN.', 'zuuz-passkey-in-a-touch' ); ?></p>
							<?php else : ?>
								<p class="description"><strong><?php esc_html_e( 'Passkeys require the site to be served over HTTPS.', 'zuuz-passkey-in-a-touch' ); ?></strong></p>
							<?php endif; ?>
						<?php endif; ?>
						<p class="pit-message" id="pit-profile-message" role="status" aria-live="polite"></p>
						<div id="pit-list"><?php echo self::rows_html( $user->ID ); // phpcs:ignore WordPress.Security.EscapeOutput ?></div>
						<?php do_action( 'zpit_profile_after', $user, $own ); ?>
					</div>
				</td>
			</tr>
		</table>
		<?php
	}

	public static function rows_html( $user_id ) {
		$rows = ZPIT_Store::for_user( $user_id );
		if ( ! $rows ) {
			return '<p class="pit-empty">' . esc_html__( 'No passkeys yet.', 'zuuz-passkey-in-a-touch' ) . '</p>';
		}
		$fmt  = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$html = '<table class="widefat striped pit-table"><thead><tr>'
			. '<th>' . esc_html__( 'Name', 'zuuz-passkey-in-a-touch' ) . '</th>'
			. '<th>' . esc_html__( 'Added', 'zuuz-passkey-in-a-touch' ) . '</th>'
			. '<th>' . esc_html__( 'Last used', 'zuuz-passkey-in-a-touch' ) . '</th>'
			. '<th></th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$synced = $r->backup_eligible ? ' <span class="pit-badge">' . esc_html__( 'synced', 'zuuz-passkey-in-a-touch' ) . '</span>' : '';
			$html  .= '<tr data-id="' . (int) $r->id . '">'
				. '<td><strong>' . esc_html( $r->name ) . '</strong>' . $synced . '</td>'
				. '<td>' . esc_html( get_date_from_gmt( $r->created_at, $fmt ) ) . '</td>'
				. '<td>' . ( $r->last_used_at ? esc_html( get_date_from_gmt( $r->last_used_at, $fmt ) ) : '&mdash;' ) . '</td>'
				. '<td class="pit-actions">'
				. '<button type="button" class="button-link pit-rename" data-name="' . esc_attr( $r->name ) . '">' . esc_html__( 'Rename', 'zuuz-passkey-in-a-touch' ) . '</button> | '
				. '<button type="button" class="button-link button-link-delete pit-delete">' . esc_html__( 'Remove', 'zuuz-passkey-in-a-touch' ) . '</button>'
				. '</td></tr>';
		}
		return $html . '</tbody></table>';
	}
}
