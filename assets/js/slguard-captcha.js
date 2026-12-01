/**
 * Site Login Guard: CAPTCHA helper.
 *
 * - reCAPTCHA v3: fetches a token (with the form's action) right before submit.
 * - Lazy forms (comments): the provider script is only loaded on the first focus /
 *   pointer / key interaction with the form, so visitors who never comment never
 *   contact the provider.
 * Configuration comes from window.slguardCaptcha (added with wp_add_inline_script).
 */
( function () {
	'use strict';

	var cfg = window.slguardCaptcha || {};
	var loaded = false;

	function loadProvider() {
		if ( loaded || ! cfg.scriptUrl ) {
			return;
		}
		loaded = true;
		var s = document.createElement( 'script' );
		s.src = cfg.scriptUrl;
		s.async = true;
		s.defer = true;
		document.head.appendChild( s );
	}

	function showError( input ) {
		var id = input.id + '-err';
		var p = document.getElementById( id );
		if ( ! p ) {
			p = document.createElement( 'p' );
			p.id = id;
			p.className = 'slguard-captcha-error';
			p.setAttribute( 'role', 'alert' );
			input.parentNode.appendChild( p );
		}
		p.textContent = cfg.errorText || '';
	}

	function resubmit( form, submitter ) {
		if ( form.requestSubmit ) {
			if ( submitter && submitter.form === form ) {
				form.requestSubmit( submitter );
			} else {
				form.requestSubmit();
			}
		} else {
			HTMLFormElement.prototype.submit.call( form );
		}
	}

	function bindV3( input ) {
		var form = input.form;
		var busy = false;
		if ( ! form ) {
			return;
		}
		form.addEventListener( 'submit', function ( e ) {
			if ( input.value ) {
				return;
			}
			e.preventDefault();
			if ( busy ) {
				return;
			}
			busy = true;
			loadProvider();
			var submitter = e.submitter || null;
			var tries = 0;
			( function wait() {
				if ( window.grecaptcha && window.grecaptcha.execute ) {
					window.grecaptcha.ready( function () {
						window.grecaptcha.execute( cfg.siteKey, { action: input.getAttribute( 'data-action' ) || 'login' } ).then( function ( t ) {
							input.value = t;
							busy = false;
							resubmit( form, submitter );
							// Tokens expire after two minutes.
							setTimeout( function () {
								input.value = '';
							}, 110000 );
						}, function () {
							busy = false;
							showError( input );
						} );
					} );
				} else if ( ++tries < 40 ) {
					setTimeout( wait, 250 );
				} else {
					busy = false;
					showError( input );
				}
			} )();
		} );
	}

	function bindLazy( box ) {
		var form = box.closest( 'form' );
		if ( ! form ) {
			loadProvider();
			return;
		}
		var once = function () {
			loadProvider();
			[ 'focusin', 'pointerdown', 'keydown' ].forEach( function ( ev ) {
				form.removeEventListener( ev, once, true );
			} );
		};
		[ 'focusin', 'pointerdown', 'keydown' ].forEach( function ( ev ) {
			form.addEventListener( ev, once, true );
		} );
	}

	function init() {
		var inputs = document.querySelectorAll( 'input.slguard-rc3' );
		for ( var i = 0; i < inputs.length; i++ ) {
			bindV3( inputs[ i ] );
		}
		var lazy = document.querySelectorAll( '.slguard-captcha[data-slguard-lazy]' );
		for ( var j = 0; j < lazy.length; j++ ) {
			bindLazy( lazy[ j ] );
		}
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}
}() );
