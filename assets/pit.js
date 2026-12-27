/* Passkey in a Touch - login and profile UI. No dependencies. */
( function () {
	'use strict';

	var cfg = window.ZPIT;
	if ( ! cfg ) {
		return;
	}
	var t = cfg.i18n;
	var supported = !! ( window.PublicKeyCredential && window.isSecureContext && navigator.credentials );

	function b64uToBuf( s ) {
		s = s.replace( /-/g, '+' ).replace( /_/g, '/' );
		while ( s.length % 4 ) {
			s += '=';
		}
		var bin = atob( s );
		var out = new Uint8Array( bin.length );
		for ( var i = 0; i < bin.length; i++ ) {
			out[ i ] = bin.charCodeAt( i );
		}
		return out.buffer;
	}

	function bufToB64u( buf ) {
		var bytes = new Uint8Array( buf );
		var bin = '';
		for ( var i = 0; i < bytes.length; i++ ) {
			bin += String.fromCharCode( bytes[ i ] );
		}
		return btoa( bin ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
	}

	function post( action, data ) {
		var body = new FormData();
		body.append( 'action', 'zpit_' + action );
		var nonce = 0 === action.indexOf( 'login_' ) ? cfg.loginNonce : cfg.nonce;
		if ( nonce ) {
			body.append( '_ajax_nonce', nonce );
		}
		Object.keys( data || {} ).forEach( function ( k ) {
			body.append( k, data[ k ] );
		} );
		return fetch( cfg.ajax, { method: 'POST', body: body, credentials: 'same-origin' } )
			.then( function ( r ) {
				return r.json().catch( function () {
					return { success: false };
				} );
			} )
			.then( function ( j ) {
				if ( ! j || ! j.success ) {
					var err = new Error( ( j && j.data && j.data.message ) || t.error );
					err.server = true;
					throw err;
				}
				return j.data;
			} );
	}

	function errorText( e ) {
		if ( e && e.server ) {
			return e.message;
		}
		if ( e && ( e.name === 'NotAllowedError' || e.name === 'AbortError' ) ) {
			return t.cancelled;
		}
		if ( e && e.name === 'InvalidStateError' ) {
			return t.exists;
		}
		return t.error;
	}

	function serialize( cred ) {
		var r = cred.response;
		var out = {
			id: cred.id,
			rawId: bufToB64u( cred.rawId ),
			type: cred.type,
			response: { clientDataJSON: bufToB64u( r.clientDataJSON ) }
		};
		if ( r.attestationObject ) {
			out.response.attestationObject = bufToB64u( r.attestationObject );
		}
		if ( r.authenticatorData ) {
			out.response.authenticatorData = bufToB64u( r.authenticatorData );
			out.response.signature = bufToB64u( r.signature );
			out.response.userHandle = r.userHandle ? bufToB64u( r.userHandle ) : '';
		}
		return JSON.stringify( out );
	}

	// wp_localize_script turns booleans into '1' and ''.
	function on( v ) {
		return v === true || v === 1 || v === '1';
	}

	function setMsg( el, text, ok ) {
		if ( ! el ) {
			return;
		}
		el.textContent = text || '';
		el.classList.toggle( 'pit-ok', !! ok );
	}

	/**
	 * Full passkey sign-in: options, device prompt, server check.
	 * Resolves with the URL to go to.
	 */
	function passkeyLogin( signal, conditional, extra, onCredential, ceremony ) {
		var challengeId;
		ceremony = ceremony || { options: 'login_options', verify: 'login_verify', params: {} };
		return post( ceremony.options, ceremony.params )
			.then( function ( data ) {
				challengeId = data.challengeId;
				var pk = data.publicKey;
				pk.challenge = b64uToBuf( pk.challenge );
				pk.allowCredentials = ( pk.allowCredentials || [] ).map( function ( c ) {
					return { type: c.type, id: b64uToBuf( c.id ) };
				} );
				var opts = { publicKey: pk };
				if ( signal ) {
					opts.signal = signal;
				}
				if ( conditional ) {
					opts.mediation = 'conditional';
				}
				return navigator.credentials.get( opts );
			} )
			.then( function ( cred ) {
				if ( onCredential ) {
					onCredential();
				}
				var data = extra ? extra() : {};
				Object.keys( ceremony.params ).forEach( function ( k ) {
					data[ k ] = ceremony.params[ k ];
				} );
				data.challengeId = challengeId;
				data.credential = serialize( cred );
				return post( ceremony.verify, data );
			} )
			.then( function ( data ) {
				return data.redirect;
			} );
	}

	/* ---------------------------------------------------------------- */
	/* Passkey buttons outside wp-login.php (shortcode, block, shops)   */
	/* ---------------------------------------------------------------- */

	function initButtons() {
		var buttons = document.querySelectorAll( '[data-pit-login]' );
		Array.prototype.forEach.call( buttons, function ( btn ) {
			var wrap = btn.closest( '.pit-front' ) || btn.parentNode;
			var msg = wrap.querySelector( '.pit-message' );
			if ( ! supported ) {
				wrap.hidden = true;
				return;
			}
			wrap.hidden = false;
			btn.addEventListener( 'click', function ( ev ) {
				ev.preventDefault();
				if ( btn.disabled ) {
					return;
				}
				btn.disabled = true;
				setMsg( msg, '' );
				passkeyLogin( null, false, function () {
					var form = btn.closest( 'form' );
					var remember = form ? form.querySelector( '[name="rememberme"]' ) : null;
					return {
						remember: remember && remember.checked ? '1' : '0',
						redirect_to: btn.getAttribute( 'data-redirect' ) || window.location.href
					};
				}, function () {
					setMsg( msg, t.working, true );
				} ).then( function ( url ) {
					window.location.assign( url );
				} ).catch( function ( e ) {
					btn.disabled = false;
					setMsg( msg, errorText( e ) );
				} );
			} );
		} );
	}

	/* ---------------------------------------------------------------- */
	/* Login screen                                                     */
	/* ---------------------------------------------------------------- */

	function initLogin() {
		var box = document.getElementById( 'pit-login' );
		var form = document.getElementById( 'loginform' );
		if ( ! box || ! form || ! supported ) {
			return;
		}
		var btn = document.getElementById( 'pit-login-button' );
		var msg = document.getElementById( 'pit-login-message' );
		var userField = document.getElementById( 'user_login' );
		var pending = null; // AbortController of the running request.
		var busy = false;

		// Put the one-touch button first.
		form.insertBefore( box, form.firstChild );
		box.hidden = ! on( cfg.button );

		function field( name ) {
			var el = form.querySelector( '[name="' + name + '"]' );
			return el ? el : null;
		}

		function run( conditional ) {
			if ( pending ) {
				pending.abort();
			}
			var ctrl = new AbortController();
			pending = ctrl;

			return passkeyLogin( ctrl.signal, conditional, function () {
				var remember = field( 'rememberme' );
				var redirect = field( 'redirect_to' );
				return {
					remember: remember && remember.checked ? '1' : '0',
					redirect_to: redirect ? redirect.value : ''
				};
			}, function () {
				busy = true;
				btn.disabled = true;
				setMsg( msg, t.working, true );
			} )
				.then( function ( url ) {
					window.location.assign( url );
				} )
				.catch( function ( e ) {
					if ( ctrl.signal.aborted ) {
						return; // Replaced by another request: stay quiet.
					}
					busy = false;
					btn.disabled = false;
					// A cancelled autofill prompt is not an error worth showing.
					if ( ! ( conditional && ! e.server ) ) {
						setMsg( msg, errorText( e ) );
					}
				} );
		}

		btn.addEventListener( 'click', function () {
			if ( busy ) {
				return;
			}
			setMsg( msg, '' );
			run( false );
		} );

		// Passkey autofill: suggested right in the username field, when supported.
		if ( on( cfg.autofill ) && userField && PublicKeyCredential.isConditionalMediationAvailable ) {
			PublicKeyCredential.isConditionalMediationAvailable().then( function ( ok ) {
				if ( ! ok || pending ) {
					return;
				}
				var ac = ( userField.getAttribute( 'autocomplete' ) || 'username' ).replace( /\bwebauthn\b/, '' ).trim();
				userField.setAttribute( 'autocomplete', ac + ' webauthn' );
				run( true );
			} ).catch( function () {} );
		}
	}

	/* ---------------------------------------------------------------- */
	/* Profile screen                                                   */
	/* ---------------------------------------------------------------- */

	function deviceName() {
		var ua = navigator.userAgent || '';
		if ( /iPhone/.test( ua ) ) {
			return 'iPhone';
		}
		if ( /iPad/.test( ua ) ) {
			return 'iPad';
		}
		if ( /Android/.test( ua ) ) {
			return 'Android';
		}
		if ( /Macintosh|Mac OS X/.test( ua ) ) {
			return 'Mac';
		}
		if ( /Windows/.test( ua ) ) {
			return 'Windows';
		}
		if ( /CrOS/.test( ua ) ) {
			return 'Chromebook';
		}
		if ( /Linux/.test( ua ) ) {
			return 'Linux';
		}
		return 'Passkey';
	}

	function initProfile() {
		var root = document.getElementById( 'pit-profile' );
		if ( ! root ) {
			return;
		}
		var list = document.getElementById( 'pit-list' );
		var msg = document.getElementById( 'pit-profile-message' );
		var add = document.getElementById( 'pit-add' );
		var nameField = document.getElementById( 'pit-name' );
		if ( nameField && ! nameField.value ) {
			nameField.value = deviceName();
		}
		if ( nameField && add ) {
			// Enter in the name field adds the passkey instead of saving the profile form.
			nameField.addEventListener( 'keydown', function ( ev ) {
				if ( ev.key === 'Enter' ) {
					ev.preventDefault();
					add.click();
				}
			} );
		}
		var user = root.getAttribute( 'data-user' );

		if ( add ) {
			if ( ! supported ) {
				add.disabled = true;
				setMsg( msg, t.unsupported );
			}
			add.addEventListener( 'click', function () {
				var challengeId;
				add.disabled = true;
				setMsg( msg, t.working, true );
				post( 'register_options' )
					.then( function ( data ) {
						challengeId = data.challengeId;
						var pk = data.publicKey;
						pk.challenge = b64uToBuf( pk.challenge );
						pk.user.id = b64uToBuf( pk.user.id );
						pk.excludeCredentials = ( pk.excludeCredentials || [] ).map( function ( c ) {
							return { type: c.type, id: b64uToBuf( c.id ) };
						} );
						return navigator.credentials.create( { publicKey: pk } );
					} )
					.then( function ( cred ) {
						return post( 'register_verify', {
							challengeId: challengeId,
							credential: serialize( cred ),
							name: ( nameField && nameField.value.trim() ) || deviceName()
						} );
					} )
					.then( function ( data ) {
						list.innerHTML = data.html;
						setMsg( msg, t.added, true );
						if ( nameField ) {
							nameField.value = deviceName();
						}
					} )
					.catch( function ( e ) {
						setMsg( msg, errorText( e ) );
					} )
					.then( function () {
						add.disabled = false;
					} );
			} );
		}

		list.addEventListener( 'click', function ( ev ) {
			var target = ev.target;
			var row = target.closest( 'tr[data-id]' );
			if ( ! row ) {
				return;
			}
			var id = row.getAttribute( 'data-id' );
			var req = null;
			if ( target.classList.contains( 'pit-rename' ) ) {
				var name = window.prompt( t.rename, target.getAttribute( 'data-name' ) || '' );
				if ( name === null ) {
					return;
				}
				req = post( 'rename', { user: user, id: id, name: name } );
			} else if ( target.classList.contains( 'pit-delete' ) ) {
				if ( ! window.confirm( t.confirmDel ) ) {
					return;
				}
				req = post( 'delete', { user: user, id: id } );
			}
			if ( req ) {
				req.then( function ( data ) {
					list.innerHTML = data.html;
					setMsg( msg, '' );
				} ).catch( function ( e ) {
					setMsg( msg, errorText( e ) );
				} );
			}
		} );
	}

	/* ---------------------------------------------------------------- */
	/* Confirm a signed-in identity (two-step sign-in, sensitive actions) */
	/* ---------------------------------------------------------------- */

	function initBound() {
		var btn = document.getElementById( 'pit-bound-button' );
		if ( ! btn ) {
			return;
		}
		var msg = document.getElementById( 'pit-bound-message' );
		if ( ! supported ) {
			setMsg( msg, t.unsupported );
			btn.disabled = true;
			return;
		}
		function go() {
			btn.disabled = true;
			setMsg( msg, '' );
			passkeyLogin( null, false, function () {
				return { redirect_to: btn.getAttribute( 'data-redirect' ) || '' };
			}, function () {
				setMsg( msg, t.working, true );
			}, {
				options: 'bound_options',
				verify: 'bound_verify',
				params: { purpose: btn.getAttribute( 'data-purpose' ), token: btn.getAttribute( 'data-token' ) || '' }
			} ).then( function ( url ) {
				window.location.assign( url );
			} ).catch( function ( e ) {
				btn.disabled = false;
				setMsg( msg, errorText( e ) );
			} );
		}
		btn.addEventListener( 'click', go );
	}

	if ( cfg.mode === 'login' ) {
		initLogin();
	}
	if ( document.getElementById( 'pit-profile' ) ) {
		initProfile();
	}
	initButtons();
	initBound();
}() );
