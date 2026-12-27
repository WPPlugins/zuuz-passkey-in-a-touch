<?php
/**
 * Passkey storage: one table, shared network-wide on multisite.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

final class ZPIT_Store {

	const DB_VERSION = '1';
	const OPTION     = 'zpit_db_version';

	public static function table() {
		global $wpdb;
		return $wpdb->base_prefix . 'zpit_passkeys';
	}

	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table   = self::table();
		$charset = $wpdb->get_charset_collate();
		dbDelta(
			"CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			user_id bigint(20) unsigned NOT NULL,
			cred_hash char(64) NOT NULL,
			credential_id text NOT NULL,
			public_key text NOT NULL,
			alg int(11) NOT NULL,
			sign_count bigint(20) unsigned NOT NULL DEFAULT 0,
			aaguid char(36) NOT NULL DEFAULT '',
			name varchar(100) NOT NULL DEFAULT '',
			backup_eligible tinyint(1) NOT NULL DEFAULT 0,
			backed_up tinyint(1) NOT NULL DEFAULT 0,
			created_at datetime NOT NULL,
			last_used_at datetime NULL DEFAULT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY cred_hash (cred_hash),
			KEY user_id (user_id)
			) {$charset};"
		);
		update_site_option( self::OPTION, self::DB_VERSION );
	}

	public static function maybe_install() {
		if ( self::DB_VERSION !== get_site_option( self::OPTION ) ) {
			self::install();
		}
	}

	public static function hash_id( $raw_credential_id ) {
		return hash( 'sha256', $raw_credential_id );
	}

	/*
	 * Passkeys live in the plugin's own table, so the queries below go to the
	 * database directly. Every value, the table name included (%i), goes through
	 * $wpdb->prepare(), and reads that run on every page view are cached in the
	 * object cache; any write clears that cache.
	 */

	const CACHE_GROUP = 'zpit_passkeys';

	/** Bumped on every write: invalidates all cached reads at once. */
	private static function cache_key( $key ) {
		$gen = wp_cache_get( 'gen', self::CACHE_GROUP );
		if ( false === $gen ) {
			$gen = (string) microtime( true );
			wp_cache_set( 'gen', $gen, self::CACHE_GROUP );
		}
		return $key . ':' . $gen;
	}

	private static function flush() {
		wp_cache_set( 'gen', (string) microtime( true ), self::CACHE_GROUP );
	}

	public static function find_by_credential( $raw_credential_id ) {
		global $wpdb;
		// Sign-in lookup: never cached, the signature counter must be fresh.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, read at sign-in.
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE cred_hash = %s', self::table(), self::hash_id( $raw_credential_id ) ) );
	}

	public static function for_user( $user_id ) {
		global $wpdb;
		$key  = self::cache_key( 'user_' . (int) $user_id );
		$rows = wp_cache_get( $key, self::CACHE_GROUP );
		if ( false === $rows ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- custom table, result cached.
			$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE user_id = %d ORDER BY created_at ASC', self::table(), $user_id ) );
			wp_cache_set( $key, $rows, self::CACHE_GROUP );
		}
		return $rows;
	}

	public static function get( $id, $user_id ) {
		foreach ( self::for_user( $user_id ) as $row ) {
			if ( (int) $row->id === (int) $id ) {
				return $row;
			}
		}
		return null;
	}

	public static function get_any( $id ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, admin-only single read.
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', self::table(), $id ) );
	}

	public static function count_for_user( $user_id ) {
		return count( self::for_user( $user_id ) );
	}

	public static function count_all() {
		global $wpdb;
		$key = self::cache_key( 'count_all' );
		$val = wp_cache_get( $key, self::CACHE_GROUP );
		if ( false === $val ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- custom table, result cached.
			$val = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table() ) );
			wp_cache_set( $key, $val, self::CACHE_GROUP );
		}
		return (int) $val;
	}

	public static function count_users() {
		global $wpdb;
		$key = self::cache_key( 'count_users' );
		$val = wp_cache_get( $key, self::CACHE_GROUP );
		if ( false === $val ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- custom table, result cached.
			$val = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(DISTINCT user_id) FROM %i', self::table() ) );
			wp_cache_set( $key, $val, self::CACHE_GROUP );
		}
		return (int) $val;
	}

	public static function all( $limit, $offset ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, paged admin list.
		return $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY COALESCE(last_used_at, created_at) DESC, id DESC LIMIT %d OFFSET %d', self::table(), $limit, $offset ) );
	}

	public static function add( $user_id, array $cred, $name ) {
		global $wpdb;
		self::flush();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- custom table.
		$ok = $wpdb->insert(
			self::table(),
			array(
				'user_id'         => (int) $user_id,
				'cred_hash'       => self::hash_id( $cred['credential_id'] ),
				'credential_id'   => ZPIT_WebAuthn::b64u_encode( $cred['credential_id'] ),
				'public_key'      => base64_encode( $cred['public_key'] ),
				'alg'             => (int) $cred['alg'],
				'sign_count'      => (int) $cred['sign_count'],
				'aaguid'          => $cred['aaguid'],
				'name'            => $name,
				'backup_eligible' => $cred['backup_eligible'] ? 1 : 0,
				'backed_up'       => $cred['backed_up'] ? 1 : 0,
				'created_at'      => current_time( 'mysql', true ),
			),
			array( '%d', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%d', '%d', '%s' )
		);
		return $ok ? (int) $wpdb->insert_id : 0;
	}

	public static function touch( $id, $sign_count, $backed_up ) {
		global $wpdb;
		self::flush();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, cache flushed above.
		return $wpdb->update(
			self::table(),
			array(
				'sign_count'   => (int) $sign_count,
				'backed_up'    => $backed_up ? 1 : 0,
				'last_used_at' => current_time( 'mysql', true ),
			),
			array( 'id' => (int) $id ),
			array( '%d', '%d', '%s' ),
			array( '%d' )
		);
	}

	public static function rename( $id, $user_id, $name ) {
		global $wpdb;
		self::flush();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, cache flushed above.
		return false !== $wpdb->update( self::table(), array( 'name' => $name ), array( 'id' => (int) $id, 'user_id' => (int) $user_id ), array( '%s' ), array( '%d', '%d' ) );
	}

	public static function delete( $id, $user_id ) {
		global $wpdb;
		self::flush();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, cache flushed above.
		return (bool) $wpdb->delete( self::table(), array( 'id' => (int) $id, 'user_id' => (int) $user_id ), array( '%d', '%d' ) );
	}

	public static function delete_for_user( $user_id ) {
		global $wpdb;
		self::flush();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom table, cache flushed above.
		$wpdb->delete( self::table(), array( 'user_id' => (int) $user_id ), array( '%d' ) );
	}
}
