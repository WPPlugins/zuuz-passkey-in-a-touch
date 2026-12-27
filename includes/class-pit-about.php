<?php
/**
 * Copyright, author information and privacy.
 *
 * - "Copyright and privacy" tab under Settings > Passkey in a Touch.
 * - Suggested text for the site's privacy policy (Settings > Privacy).
 * - Personal data exporter and eraser (Tools > Export / Erase Personal Data).
 *
 * @package PasskeyInATouch
 */

defined( 'ABSPATH' ) || exit;

final class ZPIT_About {

	const YEAR_START = 2026;

	/** Author and rights holder. */
	/**
	 * Page on www.zuuz.it in the admin's language (Italian pages for it_*, English otherwise).
	 *
	 * @param string $key docs|support|privacy|license|product|troubleshooting.
	 */
	public static function page( $key ) {
		$it    = 0 === strpos( get_user_locale(), 'it' );
		$paths = array(
			'product' => array( 'passkey-in-a-touch/', 'en/passkey-in-a-touch/' ),
			'docs'    => array( 'passkey-in-a-touch/documentazione/', 'en/passkey-in-a-touch/docs/' ),
			'support' => array( 'assistenza/', 'en/support/' ),
			'privacy' => array( 'privacy/', 'en/privacy/' ),
			'license' => array( 'licenza/', 'en/license/' ),
			'troubleshooting' => array( 'passkey-in-a-touch/risoluzione-problemi/', 'en/passkey-in-a-touch/troubleshooting/' ),
		);
		return 'https://www.zuuz.it/' . $paths[ $key ][ $it ? 0 : 1 ];
	}

	public static function author() {
		return array(
			'name'    => 'ZuuZ software house',
			'email'   => 'passkey@zuuz.it',
			'website' => 'https://www.zuuz.it',
		);
	}

	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'privacy_policy_content' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_eraser' ) );
	}

	public static function period() {
		$year = (int) gmdate( 'Y' );
		return $year > self::YEAR_START ? self::YEAR_START . '-' . $year : (string) self::YEAR_START;
	}

	/* ------------------------------------------------------------------ */
	/* Texts.                                                             */
	/* ------------------------------------------------------------------ */

	/** @return string[] Paragraphs. */
	public static function copyright_paragraphs() {
		return array(
			__( 'This software, including its source code, user interface, documentation and every other component, is a creative work of the author named above, protected by Italian Law no. 633 of 22 April 1941 (Copyright Law) as amended, and by international conventions on intellectual property.', 'zuuz-passkey-in-a-touch' ),
			__( 'It is distributed under the GNU General Public License, version 2 or (at your option) any later version, the same license as WordPress. You may use, study, modify and redistribute it under the terms of that license, provided that you keep this copyright notice and the license itself. The full text is in the LICENSE file included with the plugin.', 'zuuz-passkey-in-a-touch' ),
			__( 'The names "Passkey in a Touch" and "Passkey in un tocco" and the logo are not covered by the license: they may not be used to identify modified versions or derivative products without the prior written consent of the author.', 'zuuz-passkey-in-a-touch' ),
			__( 'The software is provided "as is", without warranty of any kind, express or implied. It works alongside the WordPress login without replacing it: before installing or updating it, a backup of the site is recommended. To the extent permitted by law, the author is not liable for errors, malfunctions, data loss or damage arising from the use of the plugin.', 'zuuz-passkey-in-a-touch' ),
			__( 'Third-party trademarks and names mentioned in the plugin (WordPress, FIDO, WebAuthn, Apple, Google, Microsoft, Windows Hello, Touch ID, Face ID) belong to their respective owners.', 'zuuz-passkey-in-a-touch' ),
		);
	}

	/** @return string[] Paragraphs. */
	public static function privacy_paragraphs() {
		return array(
			__( 'The plugin does not send any data to the author or to third parties, does not use external services, does not track visitors and sets no cookies of its own: after a passkey sign-in, WordPress sets its usual login cookies.', 'zuuz-passkey-in-a-touch' ),
			__( 'Fingerprints, face scans and device PINs never leave the user\'s device: the site only receives a cryptographic signature proving that verification took place.', 'zuuz-passkey-in-a-touch' ),
			__( 'For each passkey, the site database stores: the public key (which cannot be used to sign in on its own), the credential identifier, the name chosen by the user, the dates it was added and last used, whether it is synced across devices, and the authenticator model identifier when the device provides one. Each user also gets a random identifier, unrelated to their username or email, which is shared with their passkeys.', 'zuuz-passkey-in-a-touch' ),
			__( 'During sign-in, a one-time challenge is kept for at most 5 minutes. To block repeated failed attempts, a hash of the visitor\'s IP address is kept for at most 10 minutes; the IP address itself is not stored.', 'zuuz-passkey-in-a-touch' ),
			__( 'When a passkey is added, the user receives an email alert at the address on their profile (this can be turned off in the options).', 'zuuz-passkey-in-a-touch' ),
			sprintf(
				/* translators: 1: support email, 2: website */
				__( 'For questions about the plugin and how it handles data, write to %1$s or visit %2$s. Each site that uses the plugin remains the data controller for its own users.', 'zuuz-passkey-in-a-touch' ),
				self::author()['email'],
				preg_replace( '#^https?://#', '', self::author()['website'] )
			),
			__( 'Data is deleted when the user removes a passkey, when an administrator revokes it, when the user account is deleted, and in full when the plugin is uninstalled. Users\' data can also be exported or erased with the WordPress personal data tools (Tools > Export Personal Data / Erase Personal Data).', 'zuuz-passkey-in-a-touch' ),
		);
	}

	/* ------------------------------------------------------------------ */
	/* Settings tab.                                                      */
	/* ------------------------------------------------------------------ */

	public static function render() {
		$a = self::author();
		?>
		<div class="pit-about">
			<h2 class="pit-about-title">
				<img src="<?php echo esc_url( plugins_url( 'assets/icon.svg', ZPIT_FILE ) ); ?>" width="40" height="40" alt="" class="pit-logo">
				<?php esc_html_e( 'ZuuZ - Passkey in a Touch', 'zuuz-passkey-in-a-touch' ); ?>
				<small>
					<?php
					/* translators: %s: version number */
					printf( esc_html__( 'version %s', 'zuuz-passkey-in-a-touch' ), esc_html( ZPIT_VERSION ) );
					?>
				</small>
			</h2>
			<p><strong>
				<?php
				/* translators: 1: years, 2: author name */
				printf( esc_html__( '© %1$s %2$s - Released under the GPL v2 or later', 'zuuz-passkey-in-a-touch' ), esc_html( self::period() ), esc_html( $a['name'] ) );
				?>
			</strong></p>

			<div class="pit-box">
				<h3><?php esc_html_e( 'Author and rights holder', 'zuuz-passkey-in-a-touch' ); ?></h3>
				<table class="pit-author" role="presentation">
					<tr><th><?php esc_html_e( 'Name:', 'zuuz-passkey-in-a-touch' ); ?></th><td><?php echo esc_html( $a['name'] ); ?></td></tr>
					<tr><th><?php esc_html_e( 'Website:', 'zuuz-passkey-in-a-touch' ); ?></th><td><a href="<?php echo esc_url( $a['website'] ); ?>" target="_blank" rel="noopener"><?php echo esc_html( preg_replace( '#^https?://#', '', $a['website'] ) ); ?></a></td></tr>
					<tr><th><?php esc_html_e( 'Support:', 'zuuz-passkey-in-a-touch' ); ?></th><td><a href="<?php echo esc_url( 'mailto:' . $a['email'] ); ?>"><?php echo esc_html( $a['email'] ); ?></a> &middot; <a href="<?php echo esc_url( self::page( 'support' ) ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Support page', 'zuuz-passkey-in-a-touch' ); ?></a></td></tr>
					<tr><th><?php esc_html_e( 'Links:', 'zuuz-passkey-in-a-touch' ); ?></th><td><a href="<?php echo esc_url( self::page( 'docs' ) ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Documentation', 'zuuz-passkey-in-a-touch' ); ?></a> &middot; <a href="<?php echo esc_url( self::page( 'troubleshooting' ) ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Troubleshooting', 'zuuz-passkey-in-a-touch' ); ?></a> &middot; <a href="<?php echo esc_url( self::page( 'privacy' ) ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Privacy policy', 'zuuz-passkey-in-a-touch' ); ?></a> &middot; <a href="<?php echo esc_url( self::page( 'license' ) ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'License and terms of sale', 'zuuz-passkey-in-a-touch' ); ?></a></td></tr>
				</table>
				<p><button type="button" class="button" id="pit-copy-email" data-email="<?php echo esc_attr( $a['email'] ); ?>" data-done="<?php esc_attr_e( 'Email copied', 'zuuz-passkey-in-a-touch' ); ?>"><?php esc_html_e( 'Copy email', 'zuuz-passkey-in-a-touch' ); ?></button></p>
			</div>

			<div class="pit-box">
				<h3><?php esc_html_e( 'Intellectual property and copyright', 'zuuz-passkey-in-a-touch' ); ?></h3>
				<?php foreach ( self::copyright_paragraphs() as $p ) : ?>
					<p><?php echo esc_html( $p ); ?></p>
				<?php endforeach; ?>
			</div>

			<div class="pit-box">
				<h3><?php esc_html_e( 'Privacy', 'zuuz-passkey-in-a-touch' ); ?></h3>
				<?php foreach ( self::privacy_paragraphs() as $p ) : ?>
					<p><?php echo esc_html( $p ); ?></p>
				<?php endforeach; ?>
				<p>
					<?php
					printf(
						/* translators: %s: link to the Privacy Policy Guide */
						esc_html__( 'Text you can copy into your site\'s privacy policy is available in the %s.', 'zuuz-passkey-in-a-touch' ),
						'<a href="' . esc_url( admin_url( 'options-privacy.php?tab=policyguide' ) ) . '">' . esc_html__( 'Privacy Policy Guide', 'zuuz-passkey-in-a-touch' ) . '</a>'
					);
					?>
				</p>
			</div>
		</div>
		<?php
	}

	/* ------------------------------------------------------------------ */
	/* WordPress privacy tools.                                           */
	/* ------------------------------------------------------------------ */

	public static function privacy_policy_content() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$html = '<p class="privacy-policy-tutorial">' . esc_html__( 'Suggested text for sites that let users sign in with a passkey.', 'zuuz-passkey-in-a-touch' ) . '</p>'
			. '<p><strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'zuuz-passkey-in-a-touch' ) . ' </strong>'
			. esc_html__( 'If you choose to sign in with a passkey, the biometric data or PIN you use stays on your device and is never sent to us. We store the public key of your passkey, its name, the dates it was added and last used, and a random identifier linked to your account. These data are used only to let you sign in, and are deleted when you remove the passkey or your account. To protect accounts from attacks, a hash of your IP address is kept for up to 10 minutes after a failed passkey sign-in.', 'zuuz-passkey-in-a-touch' )
			. '</p>';
		wp_add_privacy_policy_content( __( 'ZuuZ - Passkey in a Touch', 'zuuz-passkey-in-a-touch' ), wp_kses_post( $html ) );
	}

	public static function register_exporter( $exporters ) {
		$exporters['zuuz-passkey-in-a-touch'] = array(
			'exporter_friendly_name' => __( 'Passkeys', 'zuuz-passkey-in-a-touch' ),
			'callback'               => array( __CLASS__, 'export' ),
		);
		return $exporters;
	}

	public static function register_eraser( $erasers ) {
		$erasers['zuuz-passkey-in-a-touch'] = array(
			'eraser_friendly_name' => __( 'Passkeys', 'zuuz-passkey-in-a-touch' ),
			'callback'             => array( __CLASS__, 'erase' ),
		);
		return $erasers;
	}

	public static function export( $email, $page = 1 ) {
		$user  = get_user_by( 'email', $email );
		$items = array();
		if ( $user ) {
			foreach ( ZPIT_Store::for_user( $user->ID ) as $r ) {
				$items[] = array(
					'group_id'    => 'pit-passkeys',
					'group_label' => __( 'Passkeys', 'zuuz-passkey-in-a-touch' ),
					'item_id'     => 'pit-passkey-' . (int) $r->id,
					'data'        => array(
						array(
							'name'  => __( 'Name', 'zuuz-passkey-in-a-touch' ),
							'value' => $r->name,
						),
						array(
							'name'  => __( 'Added', 'zuuz-passkey-in-a-touch' ),
							'value' => $r->created_at . ' UTC',
						),
						array(
							'name'  => __( 'Last used', 'zuuz-passkey-in-a-touch' ),
							'value' => $r->last_used_at ? $r->last_used_at . ' UTC' : '-',
						),
						array(
							'name'  => __( 'Synced', 'zuuz-passkey-in-a-touch' ),
							'value' => $r->backup_eligible ? __( 'Yes', 'zuuz-passkey-in-a-touch' ) : __( 'No', 'zuuz-passkey-in-a-touch' ),
						),
						array(
							'name'  => __( 'Credential ID', 'zuuz-passkey-in-a-touch' ),
							'value' => $r->credential_id,
						),
						array(
							'name'  => __( 'Public key', 'zuuz-passkey-in-a-touch' ),
							'value' => $r->public_key,
						),
					),
				);
			}
		}
		return array(
			'data' => $items,
			'done' => true,
		);
	}

	public static function erase( $email, $page = 1 ) {
		$user    = get_user_by( 'email', $email );
		$removed = false;
		if ( $user ) {
			$removed = (bool) ZPIT_Store::count_for_user( $user->ID );
			ZPIT_Store::delete_for_user( $user->ID );
			delete_user_meta( $user->ID, ZPIT_Plugin::META_HANDLE );
		}
		return array(
			'items_removed'  => $removed,
			'items_retained' => false,
			'messages'       => $removed ? array( __( 'Passkeys removed. The user can still sign in with their password.', 'zuuz-passkey-in-a-touch' ) ) : array(),
			'done'           => true,
		);
	}
}
