/**
 * FDWP Guard admin: confirmation dialog for destructive actions.
 * Forms with data-fdwpg-confirm="Question?" ask in a native <dialog> before submitting.
 */
( function () {
	'use strict';

	var cfg = window.fdwpgAdmin || {};

	function ask( question, onYes ) {
		if ( typeof window.HTMLDialogElement !== 'function' ) {
			if ( window.confirm( question ) ) {
				onYes();
			}
			return;
		}
		var dlg = document.createElement( 'dialog' );
		dlg.className = 'fdwpg-dialog';
		dlg.setAttribute( 'aria-labelledby', 'fdwpg-dialog-text' );

		var p = document.createElement( 'p' );
		p.id = 'fdwpg-dialog-text';
		p.textContent = question;

		var actions = document.createElement( 'div' );
		actions.className = 'fdwpg-dialog-actions';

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
		if ( ! form || ! form.hasAttribute || ! form.hasAttribute( 'data-fdwpg-confirm' ) ) {
			return;
		}
		if ( form.getAttribute( 'data-fdwpg-confirmed' ) === '1' ) {
			return;
		}
		e.preventDefault();
		ask( form.getAttribute( 'data-fdwpg-confirm' ), function () {
			form.setAttribute( 'data-fdwpg-confirmed', '1' );
			HTMLFormElement.prototype.submit.call( form );
		} );
	}, true );
}() );
