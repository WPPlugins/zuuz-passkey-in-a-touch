<?php
/**
 * One-time move of the data saved by "Passkey in a Touch" (the plugin's
 * previous name, with the "pit_" prefix) to the "zpit_" names, so that sites
 * keep every passkey and setting after switching to the renamed plugin.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

final class ZPIT_Migrate {

	const DONE = 'zpit_migrated';

	/** Names used before the rename (legacy data only, never written). */
	const OLD_SITE   = array( 'pit_db_version', 'pit_log_db_version' );
	const OLD_META   = array( 'pit_user_handle', 'pit_2fa', 'pit_recovery_codes', 'pit_prompt_snooze', 'pit_magic' );
	const OLD_PLUGIN = 'passkey-in-a-touch/passkey-in-a-touch.php';

	/** Columns copied from each legacy table (the id is left to the new table). */
	const COLUMNS = array(
		'pit_passkeys' => array( 'user_id', 'cred_hash', 'credential_id', 'public_key', 'alg', 'sign_count', 'aaguid', 'name', 'backup_eligible', 'backed_up', 'created_at', 'last_used_at' ),
		'pit_log'      => array( 'user_id', 'event', 'passkey_name', 'ip', 'user_agent', 'created_at' ),
	);

	/** How long to wait before trying again after an incomplete move. */
	const RETRY = 'zpit_migrate_retry';

	public static function run() {
		if ( get_site_transient( self::RETRY ) ) {
			return;
		}
		// The access log (Pro) moves on its own, whenever Pro is loaded.
		if ( class_exists( 'ZPIT_Pro_Log' ) && ! get_site_option( self::DONE . '_log' ) ) {
			if ( self::move_table( 'pit_log', 'zpit_log', array( 'ZPIT_Pro_Log', 'maybe_install' ), '' ) ) {
				update_site_option( self::DONE . '_log', 1 );
			} else {
				set_site_transient( self::RETRY, 1, HOUR_IN_SECONDS );
			}
		}
		if ( get_site_option( self::DONE ) ) {
			return;
		}
		if ( ! self::move_table( 'pit_passkeys', 'zpit_passkeys', array( 'ZPIT_Store', 'install' ), 'cred_hash' ) ) {
			// Legacy passkeys could not all be copied: keep the old data and the
			// old plugin untouched, and try again later.
			set_site_transient( self::RETRY, 1, HOUR_IN_SECONDS );
			return;
		}
		global $wpdb;
		// The new tables record their own schema version when created.
		foreach ( self::OLD_SITE as $old ) {
			delete_site_option( $old );
		}
		foreach ( self::OLD_META as $old ) {
			// One-time rename of the plugin's own user meta keys, never
			// overwriting a value already saved under the new key.
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time rename of the plugin's own meta keys.
				$wpdb->prepare(
					'UPDATE %i SET meta_key = %s WHERE meta_key = %s AND user_id NOT IN ( SELECT user_id FROM ( SELECT user_id FROM %i WHERE meta_key = %s ) AS done_ids )',
					$wpdb->usermeta,
					'z' . $old,
					$old,
					$wpdb->usermeta,
					'z' . $old
				)
			);
		}
		wp_cache_flush_group( 'user_meta' );
		$sites = is_multisite() ? get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) : array( 0 );
		foreach ( $sites as $site_id ) {
			if ( $site_id ) {
				switch_to_blog( $site_id );
			}
			$old = get_option( 'pit_settings', false );
			if ( false !== $old && false === get_option( 'zpit_settings', false ) ) {
				update_option( 'zpit_settings', $old );
			}
			delete_option( 'pit_settings' );
			if ( $site_id ) {
				restore_current_blog();
			}
		}
		wp_clear_scheduled_hook( 'pit_log_cleanup' );
		wp_cache_flush_group( 'zpit_passkeys' );
		update_site_option( self::DONE, 1 );
	}

	/**
	 * Copy the rows of a legacy table into the new one (created first by its
	 * own installer). Rows already in the new table are kept, and legacy rows
	 * are merged in: with a unique key, only the ones that are missing.
	 * The legacy table is dropped only once every row is verified as copied.
	 *
	 * @return bool True when nothing is left to move.
	 */
	private static function move_table( $old, $new, $installer, $unique ) {
		global $wpdb;
		$old_t = $wpdb->base_prefix . $old;
		$new_t = $wpdb->base_prefix . $new;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- one-time move of the plugin's own tables; $list is only %i placeholders, filled from an array.
		if ( $old_t !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $old_t ) ) ) {
			return true; // Nothing to move.
		}
		call_user_func( $installer );
		if ( $new_t !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $new_t ) ) ) {
			return false;
		}
		$cols = self::COLUMNS[ $old ];
		$list = implode( ', ', array_fill( 0, count( $cols ), '%i' ) );
		if ( '' !== $unique ) {
			$wpdb->query( $wpdb->prepare( "INSERT INTO %i ( {$list} ) SELECT {$list} FROM %i AS o WHERE NOT EXISTS ( SELECT 1 FROM %i AS n WHERE n.%i = o.%i )", array_merge( array( $new_t ), $cols, $cols, array( $old_t, $new_t, $unique, $unique ) ) ) );
			$missing = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i AS o WHERE NOT EXISTS ( SELECT 1 FROM %i AS n WHERE n.%i = o.%i )', $old_t, $new_t, $unique, $unique ) );
			$ok      = 0 === $missing;
		} else {
			$before = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $new_t ) );
			$rows   = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $old_t ) );
			$wpdb->query( $wpdb->prepare( "INSERT INTO %i ( {$list} ) SELECT {$list} FROM %i", array_merge( array( $new_t ), $cols, $cols, array( $old_t ) ) ) );
			$ok = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $new_t ) ) === $before + $rows;
		}
		if ( $ok ) {
			$wpdb->query( $wpdb->prepare( 'DROP TABLE %i', $old_t ) );
		}
		// phpcs:enable
		return $ok;
	}

	/** Once its data has moved, the renamed plugin replaces the old one. */
	public static function deactivate_old() {
		if ( get_site_option( self::DONE ) && is_plugin_active( self::OLD_PLUGIN ) ) {
			deactivate_plugins( self::OLD_PLUGIN, true );
		}
	}
}
