<?php
/**
 * Settings > Passkey in a Touch: options and the list of installed passkeys.
 *
 * Every option has a safe default, so the plugin keeps working with zero
 * configuration; this page is only for administrators who want to adjust it.
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

final class ZPIT_Settings {

	const OPTION   = 'zpit_settings';
	const PAGE     = 'zuuz-passkey-in-a-touch';
	const PER_PAGE = 50;

	public static function defaults() {
		return apply_filters( 'zpit_settings_defaults', array(
			'login_button'  => 1,  // Show the "Sign in with a passkey" button.
			'autofill'      => 1,  // Offer passkeys in the username field.
			'email_on_add'  => 1,  // Email the user when a passkey is added.
			'max_per_user'  => 0,  // 0 = unlimited.
			'rate_limit'    => 20, // Failed passkey logins per IP every 10 minutes.
			'allowed_roles' => array(), // Empty = every role.
			'delete_data'   => 0,  // Delete passkeys and settings when the plugin is deleted.
		) );
	}

	public static function get( $key ) {
		$saved = get_option( self::OPTION, array() );
		$all   = array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/** Whether this user may use passkeys, according to the allowed roles. */
	public static function user_allowed( $user ) {
		$roles = (array) self::get( 'allowed_roles' );
		if ( ! $roles ) {
			return true;
		}
		if ( is_multisite() && is_super_admin( $user->ID ) ) {
			return true;
		}
		return (bool) array_intersect( $roles, (array) $user->roles );
	}

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( ZPIT_FILE ), array( __CLASS__, 'action_link' ) );
		add_action( 'zpit_settings_fields', array( __CLASS__, 'lost_device_field' ), 30 );
		add_action( 'zpit_settings_fields', array( __CLASS__, 'data_field' ), 90 );
	}

	/** Whether deleting the plugin also deletes the passkeys. */
	public static function data_field( $name ) {
		?>
		<tr>
			<th scope="row"><?php esc_html_e( 'Plugin removal', 'zuuz-passkey-in-a-touch' ); ?></th>
			<td>
				<label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[delete_data]" value="1" <?php checked( self::get( 'delete_data' ) ); ?>> <?php esc_html_e( 'Delete all passkeys and settings when the plugin is deleted', 'zuuz-passkey-in-a-touch' ); ?></label>
				<p class="description"><?php esc_html_e( 'Leave it unchecked to keep the passkeys: after reinstalling or updating by delete and upload, everyone signs in as before. Deactivating the plugin never deletes anything.', 'zuuz-passkey-in-a-touch' ); ?></p>
			</td>
		</tr>
		<?php
	}

	/** What happens when a user loses their device (free version; Pro shows its own option). */
	public static function lost_device_field() {
		if ( class_exists( 'ZPIT_Pro_Magic' ) ) {
			return;
		}
		?>
		<tr>
			<th scope="row"><?php esc_html_e( 'Lost device', 'zuuz-passkey-in-a-touch' ); ?></th>
			<td>
				<p><?php esc_html_e( 'Users who lose their device are never locked out: they sign in with their password (or reset it with "Lost your password?") and add a new passkey. Administrators can remove the lost passkey from the user\'s profile.', 'zuuz-passkey-in-a-touch' ); ?></p>
			</td>
		</tr>
		<?php
	}

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::PAGE ), $args ), admin_url( 'options-general.php' ) );
	}

	public static function action_link( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Settings', 'zuuz-passkey-in-a-touch' ) . '</a>' );
		$links[] = '<a href="' . esc_url( self::url( array( 'tab' => 'about' ) ) ) . '">' . esc_html__( 'Copyright and privacy', 'zuuz-passkey-in-a-touch' ) . '</a>';
		$links[] = '<a href="' . esc_url( ZPIT_About::page( 'troubleshooting' ) ) . '" target="_blank" rel="noopener">' . esc_html__( 'Troubleshooting', 'zuuz-passkey-in-a-touch' ) . '</a>';
		$links[] = '<a href="' . esc_url( ZPIT_About::page( 'support' ) ) . '" target="_blank" rel="noopener">' . esc_html__( 'Support', 'zuuz-passkey-in-a-touch' ) . '</a>';
		return $links;
	}

	public static function menu() {
		add_options_page(
			__( 'ZuuZ - Passkey in a Touch', 'zuuz-passkey-in-a-touch' ),
			__( 'ZuuZ - Passkey in a Touch', 'zuuz-passkey-in-a-touch' ),
			'manage_options',
			self::PAGE,
			array( __CLASS__, 'render' )
		);
	}

	public static function register() {
		register_setting(
			self::PAGE,
			self::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize' ),
				'default'           => self::defaults(),
			)
		);
	}

	public static function sanitize( $in ) {
		$in    = is_array( $in ) ? $in : array();
		$out   = array();
		$roles = array_keys( wp_roles()->get_names() );
		foreach ( array( 'login_button', 'autofill', 'email_on_add', 'delete_data' ) as $k ) {
			$out[ $k ] = empty( $in[ $k ] ) ? 0 : 1;
		}
		$out['max_per_user']  = isset( $in['max_per_user'] ) ? max( 0, min( 100, (int) $in['max_per_user'] ) ) : 0;
		$out['rate_limit']    = isset( $in['rate_limit'] ) ? max( 3, min( 1000, (int) $in['rate_limit'] ) ) : 20;
		$out['allowed_roles'] = isset( $in['allowed_roles'] ) && is_array( $in['allowed_roles'] )
			? array_values( array_intersect( array_map( 'sanitize_key', $in['allowed_roles'] ), $roles ) )
			: array();
		// Selecting every role is the same as no restriction.
		if ( count( $out['allowed_roles'] ) === count( $roles ) ) {
			$out['allowed_roles'] = array();
		}
		return apply_filters( 'zpit_sanitize_settings', $out, $in );
	}

	/* ------------------------------------------------------------------ */
	/* Page.                                                              */
	/* ------------------------------------------------------------------ */

	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$name = self::OPTION;
		?>
		<div class="wrap pit-settings">
			<div class="pit-head">
				<img src="<?php echo esc_url( plugins_url( 'assets/icon.svg', ZPIT_FILE ) ); ?>" width="44" height="44" alt="">
				<div>
					<h1><?php esc_html_e( 'ZuuZ - Passkey in a Touch', 'zuuz-passkey-in-a-touch' ); ?></h1>
					<p>
						<?php
						/* translators: %s: plugin version number */
						printf( esc_html__( 'WordPress plugin · version %s', 'zuuz-passkey-in-a-touch' ), esc_html( ZPIT_VERSION ) );
						?>
					</p>
				</div>
			</div>
			<hr class="wp-header-end">
			<?php
			if ( isset( $_GET['zpit_deleted'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only notice flag after a redirect from a nonce-checked action; nothing is changed here.
				$ok = '1' === sanitize_key( wp_unslash( $_GET['zpit_deleted'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only notice flag after a redirect from a nonce-checked action; nothing is changed here.
				printf(
					'<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
					$ok ? 'success' : 'error',
					$ok ? esc_html__( 'Passkey revoked.', 'zuuz-passkey-in-a-touch' ) : esc_html__( 'Could not revoke the passkey.', 'zuuz-passkey-in-a-touch' )
				);
			}
			if ( ! ZPIT_Plugin::available() ) {
				echo '<div class="notice notice-warning"><p>' . esc_html__( 'Passkeys require the site to be served over HTTPS.', 'zuuz-passkey-in-a-touch' ) . '</p></div>';
			}
			$tabs = apply_filters(
				'zpit_settings_tabs',
				array(
					'main'  => __( 'Passkeys and options', 'zuuz-passkey-in-a-touch' ),
					'about' => __( 'Copyright and privacy', 'zuuz-passkey-in-a-touch' ),
				)
			);
			$tab  = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'main'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only tab selection on a manage_options page; nothing is changed here.
			$tab  = isset( $tabs[ $tab ] ) ? $tab : 'main';
			echo '<nav class="nav-tab-wrapper">';
			foreach ( $tabs as $key => $label ) {
				printf(
					'<a href="%s" class="nav-tab %s">%s</a>',
					esc_url( self::url( 'main' === $key ? array() : array( 'tab' => $key ) ) ),
					$tab === $key ? 'nav-tab-active' : '',
					esc_html( $label )
				);
			}
			echo '</nav>';
			if ( 'about' === $tab ) {
				ZPIT_About::render();
				echo '</div>';
				return;
			}
			if ( 'main' !== $tab ) {
				do_action( 'zpit_settings_tab_' . $tab );
				echo '</div>';
				return;
			}
			?>
			<p><?php esc_html_e( 'The plugin works without changing anything here. Username and password login is never affected.', 'zuuz-passkey-in-a-touch' ); ?></p>
			<p class="description">
				<?php
				/* translators: %s: relying party ID (domain) */
				printf( esc_html__( 'Passkeys are tied to the domain %s.', 'zuuz-passkey-in-a-touch' ), '<code>' . esc_html( ZPIT_Plugin::rp_id() ) . '</code>' );
				?>
			</p>

			<h2 id="pit-installed"><?php esc_html_e( 'Installed passkeys', 'zuuz-passkey-in-a-touch' ); ?></h2>
			<?php
			if ( has_action( 'zpit_settings_installed' ) ) {
				do_action( 'zpit_settings_installed' );
			} else {
				self::render_summary();
			}
			?>

			<h2><?php esc_html_e( 'Options', 'zuuz-passkey-in-a-touch' ); ?></h2>
			<form method="post" action="options.php">
				<?php settings_fields( self::PAGE ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php esc_html_e( 'Login screen', 'zuuz-passkey-in-a-touch' ); ?></th>
						<td>
							<fieldset>
								<label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[login_button]" value="1" <?php checked( self::get( 'login_button' ) ); ?>> <?php esc_html_e( 'Show the "Sign in with a passkey" button', 'zuuz-passkey-in-a-touch' ); ?></label><br>
								<label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[autofill]" value="1" <?php checked( self::get( 'autofill' ) ); ?>> <?php esc_html_e( 'Suggest passkeys in the username field (autofill), where the browser supports it', 'zuuz-passkey-in-a-touch' ); ?></label>
							</fieldset>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Security alerts', 'zuuz-passkey-in-a-touch' ); ?></th>
						<td><label><input type="checkbox" name="<?php echo esc_attr( $name ); ?>[email_on_add]" value="1" <?php checked( self::get( 'email_on_add' ) ); ?>> <?php esc_html_e( 'Email the user every time a passkey is added to their account', 'zuuz-passkey-in-a-touch' ); ?></label></td>
					</tr>
					<tr>
						<th scope="row"><label for="pit-max"><?php esc_html_e( 'Passkeys per user', 'zuuz-passkey-in-a-touch' ); ?></label></th>
						<td>
							<input type="number" min="0" max="100" class="small-text" id="pit-max" name="<?php echo esc_attr( $name ); ?>[max_per_user]" value="<?php echo (int) self::get( 'max_per_user' ); ?>">
							<p class="description"><?php esc_html_e( 'Maximum number of passkeys each user can add. 0 means no limit.', 'zuuz-passkey-in-a-touch' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="pit-rate"><?php esc_html_e( 'Failed attempts', 'zuuz-passkey-in-a-touch' ); ?></label></th>
						<td>
							<input type="number" min="3" max="1000" class="small-text" id="pit-rate" name="<?php echo esc_attr( $name ); ?>[rate_limit]" value="<?php echo (int) self::get( 'rate_limit' ); ?>">
							<p class="description"><?php esc_html_e( 'Failed passkey logins allowed from the same IP address in 10 minutes before it is paused.', 'zuuz-passkey-in-a-touch' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Who can use passkeys', 'zuuz-passkey-in-a-touch' ); ?></th>
						<td>
							<fieldset>
								<?php
								$allowed = (array) self::get( 'allowed_roles' );
								foreach ( wp_roles()->get_names() as $role => $label ) {
									printf(
										'<label><input type="checkbox" name="%s[allowed_roles][]" value="%s" %s> %s</label><br>',
										esc_attr( $name ),
										esc_attr( $role ),
										checked( ! $allowed || in_array( $role, $allowed, true ), true, false ),
										esc_html( translate_user_role( $label ) )
									);
								}
								?>
							</fieldset>
							<p class="description"><?php esc_html_e( 'Users with other roles do not see the passkey section and cannot sign in with a passkey (their password keeps working).', 'zuuz-passkey-in-a-touch' ); ?></p>
						</td>
					</tr>
					<?php do_action( 'zpit_settings_fields', $name ); ?>
				</table>
				<?php submit_button(); ?>
			</form>
		</div>
		<?php
	}

	/** Free version: totals only, plus where to find the full list. */
	private static function render_summary() {
		$total = ZPIT_Store::count_all();
		$users = ZPIT_Store::count_users();
		echo '<p>' . esc_html(
			sprintf(
				/* translators: %s: number of passkeys */
				_n( '%s passkey', '%s passkeys', $total, 'zuuz-passkey-in-a-touch' ),
				number_format_i18n( $total )
			) . ' · ' . sprintf(
				/* translators: %s: number of users */
				_n( '%s user', '%s users', $users, 'zuuz-passkey-in-a-touch' ),
				number_format_i18n( $users )
			)
		) . '</p>';
		echo '<p class="description">' . esc_html__( 'Each user manages their own passkeys from their profile, and administrators can remove them from the user\'s profile page.', 'zuuz-passkey-in-a-touch' ) . '</p>';
		self::upsell( __( 'With Pro: every passkey on the site in one list with one-click revoke, two-step sign-in, passkey confirmation before sensitive actions, access log and adoption stats, active sessions with remote sign-out, recovery codes and email sign-in links, passkeys required by role, a login button for any page, WooCommerce and membership integrations.', 'zuuz-passkey-in-a-touch' ) );
	}

	/** A discreet, dismiss-free hint shown only on this plugin's own page. */
	public static function upsell( $text ) {
		$url = function_exists( 'zpit_fs' ) && zpit_fs() ? zpit_fs()->get_upgrade_url() : ZPIT_About::page( 'product' ) . ( 0 === strpos( get_user_locale(), 'it' ) ? '#prezzi' : '#pricing' );
		echo '<div class="pit-upsell"><p>' . esc_html( $text );
		if ( $url ) {
			echo ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Discover Pro', 'zuuz-passkey-in-a-touch' ) . '</a>';
		}
		echo '</p></div>';
	}
}
