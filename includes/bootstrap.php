<?php
/**
 * Loads the plugin (called from the main file once, even if the free and
 * Pro versions are both installed).
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/class-pit-cbor.php';
require_once __DIR__ . '/class-pit-webauthn.php';
require_once __DIR__ . '/class-pit-store.php';
require_once __DIR__ . '/class-pit-plugin.php';
require_once __DIR__ . '/class-pit-settings.php';
require_once __DIR__ . '/class-pit-about.php';
require_once __DIR__ . '/class-pit-migrate.php';


register_activation_hook( ZPIT_FILE, array( 'ZPIT_Store', 'install' ) );

ZPIT_Plugin::init();
ZPIT_Settings::init();
ZPIT_About::init();


// Data saved under the plugin's previous name moves to the new names, once.
ZPIT_Migrate::run();
add_action( 'admin_init', array( 'ZPIT_Migrate', 'deactivate_old' ) );

/**
 * Remove every trace of the plugin: tables, user data, options.
 */
function zpit_uninstall_cleanup() {
	global $wpdb;
	// Moving between the free and Pro editions: keep the users' passkeys while
	// the other edition is still installed.
	foreach ( array( 'zuuz-passkey-in-a-touch', 'zuuz-passkey-in-a-touch-pro' ) as $dir ) {
		if ( basename( dirname( ZPIT_FILE ) ) !== $dir && file_exists( WP_PLUGIN_DIR . '/' . $dir . '/zuuz-passkey-in-a-touch.php' ) ) {
			return;
		}
	}
	// Keep the data unless the administrator asked to delete it (Settings > Plugin removal).
	$settings = get_option( 'zpit_settings', array() );
	if ( empty( $settings['delete_data'] ) ) {
		return;
	}
	$table = $wpdb->base_prefix . 'zpit_passkeys';
	// Uninstall removes the plugin's own table, as promised in the readme.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- dropping the plugin's own table on uninstall.
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) );
	delete_metadata( 'user', 0, 'zpit_user_handle', '', true );
	delete_site_option( 'zpit_db_version' );
	delete_option( 'zpit_db_version' );
	delete_option( 'zpit_settings' );
	if ( is_multisite() ) {
		foreach ( get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		) as $site_id ) {
			delete_blog_option( $site_id, 'zpit_settings' );
		}
	}
}

if ( zpit_fs() ) {
	zpit_fs()->add_action( 'after_uninstall', 'zpit_uninstall_cleanup' );
} else {
	register_uninstall_hook( ZPIT_FILE, 'zpit_uninstall_cleanup' );
}
