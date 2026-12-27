=== ZuuZ - Passkey in a Touch ===
Tags: passkey, webauthn, fido2, login, security
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.5.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Sign in with a passkey (fingerprint, face or device PIN). Zero configuration. Passwords keep working.

== Description ==

* Adds a "Sign in with a passkey" button and passkey autofill to the login screen.
* Users name, add, rename and remove passkeys from their profile.
* Settings > Passkey in a Touch: how many users use passkeys, plus optional settings (login button, autofill, email alert, passkeys per user, failed-attempt limit, allowed roles).
* Username and password login is untouched.
* Zero configuration: the relying party ID and origin come from the site URL.
* WebAuthn / FIDO2 with user verification required, single-use challenges, origin and RP ID checks, signature counter, per-IP rate limiting, email alert when a passkey is added.
* No external libraries, one database table, passkeys kept when the plugin is deleted, unless you choose to delete them (Settings).

Requires HTTPS (or localhost).

= Pro =

An optional paid edition, available at https://www.zuuz.it/passkey-in-a-touch/, adds: every passkey on the site with one-click revoke and adoption stats, passkeys required by role (optionally refusing the password), recovery codes, two-step sign-in, passkey confirmation before sensitive actions, sign-in links by email for lost devices, active sessions with remote sign-out, access log, a login button anywhere (shortcode, block, WooCommerce, wp_login_form) and passkey management from the WooCommerce account page.

== Frequently Asked Questions ==

= After "Allow & Continue" I get a 403 Forbidden page =

Your site's firewall (for example the 6G/5G rules of All-In-One Security, Wordfence or your host's ModSecurity) is blocking the return address, which contains special characters. Click "Skip" and use "Activate license" with your license key instead, or turn the firewall off for a minute, retry, and turn it back on.

= The passkey button is missing =

Passkeys require HTTPS (or localhost). Make sure both addresses in Settings > General start with https://, and that "Show the Sign in with a passkey button" is checked in the plugin options.

= Passkeys stopped working after moving the site to a new domain =

Passkeys are bound to the domain they were created on (with or without www). Sign in with your password and add a new passkey from your profile.

= I lost the device with my passkey =

Your password keeps working: sign in with it, remove the old passkey from your profile and add a new one.

= More help =

See https://www.zuuz.it/en/zuuz-passkey-in-a-touch/troubleshooting/ or email passkey@zuuz.it.

== Support ==

Website: https://www.zuuz.it/passkey-in-a-touch/
Documentation: https://www.zuuz.it/en/zuuz-passkey-in-a-touch/docs/
Troubleshooting: https://www.zuuz.it/en/zuuz-passkey-in-a-touch/troubleshooting/
Privacy: https://www.zuuz.it/en/privacy/
Support: passkey@zuuz.it

== Privacy ==

The plugin sends no data to the author or to third parties and uses no external services. Biometric data and PINs never leave the user's device. The site stores each passkey's public key, credential ID, name, dates and sync status, plus a random per-user identifier. A hash of the IP address is kept for up to 10 minutes after a failed passkey sign-in. Suggested privacy policy text and personal data export/erase are provided through the WordPress privacy tools.

== Copyright ==

Passkey in a Touch, Copyright (C) 2026 ZuuZ software house - https://www.zuuz.it
Released under the GPL v2 or later. The names "Passkey in a Touch" and "Passkey in un tocco" and the logo are not licensed under the GPL.

== Screenshots ==

1. The "Sign in with a passkey" button on the WordPress login screen.
2. Adding a passkey from the user profile: choose a name, then confirm with fingerprint, face or PIN.
3. The settings page. Everything works without changing anything here.

== Changelog ==

= 1.5.0 =
* New look for the plugin screens: settings page, profile section and the "Sign in with a passkey" button, in the ZuuZ style. The styles only apply to the plugin's own screens.

= 1.4.1 =
* Security: passkey sign-in requests are now tied to the browser that started them, and checked with a nonce.
* Moving data from "Passkey in a Touch" now merges every old passkey and switches the old plugin off only when all of them are copied.

= 1.4.0 =
* New name: ZuuZ - Passkey in a Touch (slug zuuz-passkey-in-a-touch). Passkeys and settings saved by "Passkey in a Touch" are moved over automatically, and the old plugin is switched off.
* Code prefix changed to zpit_.

= 1.3.12 =
* Pro: option to show only the passkey button on the login page, with a link to sign in with password or recovery code.

= 1.3.11 =
* Deleting the plugin now keeps the passkeys, unless "Delete all passkeys and settings when the plugin is deleted" is checked in Settings.

= 1.3.10 =
* Pro: the passkey confirmation for sensitive actions now opens inside wp-admin, so it works with renamed login pages and 5G/6G firewalls.

= 1.3.9 =
* Settings: the "Lost device" section only explains how to get back in.

= 1.3.8 =
* Pro: optional passkey-only sign-in for everyone, with lockout protection for the administrator and a wp-config.php emergency switch.

= 1.3.7 =
* Pro: new "Password sign-in" setting turns off username and password sign-in for every user who already has a passkey, not only for required roles.

= 1.3.6 =
* Settings: a "Lost device" section explains how users get back in after losing their passkey device.

= 1.3.5 =
* Pro: "Upgrade" links open the pricing page on zuuz.it, which leads to the secure checkout.

= 1.3.4 =
* Translations: Spanish, French, German and Portuguese (with Italian and English).

= 1.3.3 =
* Troubleshooting link and FAQ.

= 1.3.2 =
* All database queries fully prepared, including table names; frequent reads cached in the object cache.
* Translations loaded by WordPress (translate.wordpress.org).
* Requires WordPress 6.2 or later.

= 1.3.1 =
* WordPress.org edition without third-party SDKs.
* Tested up to WordPress 7.2.

= 1.3.0 =
* New name: Passkey in a Touch (Italian: Passkey in un tocco).
* Optional Pro edition, sold separately.
* Links to the documentation, support and privacy pages on zuuz.it.
* Plugin icon.

= 1.2.0 =
* Copyright and privacy tab with author details.
* Suggested privacy policy text, personal data exporter and eraser.
* LICENSE file.

= 1.1.0 =
* Settings page with the list of installed passkeys and optional settings.
* Choose the passkey name when creating it.

= 1.0.0 =
* First release.
