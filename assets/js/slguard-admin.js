/**
 * Site Login Guard admin: confirmation dialog for destructive actions.
 * Forms with data-slguard-confirm="Question?" ask in a native <dialog> before submitting.
 */
( function () {
	'use strict';

	var cfg = window.slguardAdmin || {};

	function ask( question, onYes ) {
		if ( typeof window.HTMLDialogElement !== 'function' ) {
			if ( window.confirm( question ) ) {
				onYes();
			}
			return;
		}
		var dlg = document.createElement( 'dialog' );
		dlg.className = 'slguard-dialog';
		dlg.setAttribute( 'aria-labelledby', 'slguard-dialog-text' );

		var p = document.createElement( 'p' );
		p.id = 'slguard-dialog-text';
		p.textContent = question;

		var actions = document.createElement( 'div' );
		actions.className = 'slguard-dialog-actions';

		var cancel = document.createElement( 'button' );
		cancel.type = 'button';
		cancel.className = 'button';
		cancel.textContent = cfg.cancel || 'Cancel';

		var ok = document.createElement( 'button' );
		ok.type = 'button';
		ok.className = 'button button-primary';
		ok.textContent = cfg.confirm || 'OK';

		actions.appendChild( cancel );
		actions.appendChild( ok );
		dlg.appendChild( p );
		dlg.appendChild( actions );
		document.body.appendChild( dlg );

		var close = function () {
			dlg.close();
			dlg.remove();
		};
		cancel.addEventListener( 'click', close );
		dlg.addEventListener( 'cancel', function ( e ) {
			e.preventDefault();
			close();
		} );
		ok.addEventListener( 'click', function () {
			close();
			onYes();
		} );
		dlg.showModal();
		cancel.focus();
	}

	document.addEventListener( 'submit', function ( e ) {
		var form = e.target;
		if ( ! form || ! form.hasAttribute || ! form.hasAttribute( 'data-slguard-confirm' ) ) {
			return;
		}
		if ( form.getAttribute( 'data-slguard-confirmed' ) === '1' ) {
			return;
		}
		e.preventDefault();
		ask( form.getAttribute( 'data-slguard-confirm' ), function () {
			form.setAttribute( 'data-slguard-confirmed', '1' );
			HTMLFormElement.prototype.submit.call( form );
		} );
	}, true );
}() );
