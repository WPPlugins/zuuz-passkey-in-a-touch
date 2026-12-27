<?php
/**
 * Plugin Name:       ZuuZ - Passkey in a Touch
 * Plugin URI:        https://www.zuuz.it/passkey-in-a-touch/
 * Description:       Sign in to WordPress with a passkey (fingerprint, face or device PIN). Zero configuration; username and password keep working as before.
 * Version:           1.5.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            ZuuZ
 * Author URI:        https://www.zuuz.it
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       zuuz-passkey-in-a-touch
 *
 * Copyright (C) 2026 ZuuZ software house - https://www.zuuz.it
 * Support: passkey@zuuz.it
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version. It is distributed WITHOUT ANY WARRANTY; see the LICENSE
 * file for details. The names "Passkey in a Touch" and "Passkey in un tocco"
 * and the logo are not licensed under the GPL.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

/*
 * Free edition from WordPress.org. If the Pro edition is installed too, it
 * takes over and deactivates this one, keeping all passkeys and settings.
 */
if ( function_exists( 'zpit_fs' ) ) {
	// The Pro edition is loaded too: let it take over.
	if ( zpit_fs() ) {
		zpit_fs()->set_basename( false, __FILE__ );
	}
} else {
	define( 'ZPIT_VERSION', '1.5.0' );
	define( 'ZPIT_FILE', __FILE__ );

	// Keep this "if": it makes the function_exists() check above work.
	if ( ! function_exists( 'zpit_fs' ) ) {
		/**
		 * Licensing hook used by the Pro edition; always false here.
		 *
		 * @return false
		 */
		function zpit_fs() {
			return false;
		}
	}

	require_once __DIR__ . '/includes/bootstrap.php';
}
