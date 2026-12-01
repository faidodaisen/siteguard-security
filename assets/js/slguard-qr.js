/**
 * Site Login Guard: draws the authenticator QR code and handles the "Move to a new phone" button.
 */
( function () {
	'use strict';

	function drawQr() {
		var el = document.getElementById( 'slguard-qr' );
		if ( ! el || typeof window.slguardQrcode === 'undefined' ) {
			return;
		}
		var qr = window.slguardQrcode( 0, 'M' );
		qr.addData( el.getAttribute( 'data-uri' ) );
		qr.make();
		el.innerHTML = qr.createSvgTag( parseInt( el.getAttribute( 'data-size' ), 10 ) || 4, 0 );
		var svg = el.querySelector( 'svg' );
		if ( svg ) {
			svg.setAttribute( 'aria-hidden', 'true' );
			svg.setAttribute( 'focusable', 'false' );
		}
	}

	function bindReveal() {
		var buttons = document.querySelectorAll( '[data-slguard-reveal]' );
		for ( var i = 0; i < buttons.length; i++ ) {
			buttons[ i ].addEventListener( 'click', function ( e ) {
				var target = document.getElementById( e.currentTarget.getAttribute( 'data-slguard-reveal' ) );
				if ( target ) {
					target.hidden = false;
					var input = target.querySelector( 'input' );
					if ( input ) {
						input.focus();
					}
				}
				e.currentTarget.hidden = true;
			} );
		}
	}

	function init() {
		drawQr();
		bindReveal();
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}
}() );
