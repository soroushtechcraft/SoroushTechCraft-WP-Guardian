<?php
/**
 * Administrative controls for firewall, integrity, intelligence and remediation.
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Security_Admin {
	private $integrity;
	private $vulnerabilities;
	private $remediation;
	private $malware;
	private $authentication;

	public function __construct() {
		$this->integrity = new SCWPG_Integrity();
		$this->vulnerabilities = new SCWPG_Vulnerabilities();
		$this->remediation = new SCWPG_Remediation();
		$this->malware = new SCWPG_Malware();
		$this->authentication = new SCWPG_Authentication();
	}

	public function register() {
		add_action( 'admin_menu', array( $this, 'add_submenu' ) );
		add_action( 'admin_post_scwpg_integrity_baseline', array( $this, 'baseline' ) );
		add_action( 'admin_post_scwpg_integrity_scan', array( $this, 'integrity_scan' ) );
		add_action( 'admin_post_scwpg_core_verify', array( $this, 'core_verify' ) );
		add_action( 'admin_post_scwpg_hardening_apply', array( $this, 'hardening_apply' ) );
		add_action( 'admin_post_scwpg_hardening_rollback', array( $this, 'hardening_rollback' ) );
		add_action( 'admin_post_scwpg_firewall_settings', array( $this, 'save_firewall' ) );
		add_action( 'admin_post_scwpg_vulnerability_scan', array( $this, 'vulnerability_scan' ) );
		add_action( 'admin_post_scwpg_malware_scan', array( $this, 'malware_scan' ) );
		add_action( 'admin_post_scwpg_malware_quarantine', array( $this, 'malware_quarantine' ) );
		add_action( 'admin_post_scwpg_malware_restore', array( $this, 'malware_restore' ) );
		add_action( 'admin_post_scwpg_mfa_begin', array( $this, 'mfa_begin' ) );
		add_action( 'admin_post_scwpg_mfa_activate', array( $this, 'mfa_activate' ) );
		add_action( 'admin_post_scwpg_mfa_disable', array( $this, 'mfa_disable' ) );
	}

	public function add_submenu() {
		add_submenu_page( 'sc-wp-guardian', __( 'Protection & Monitoring', 'sc-wp-guardian' ), __( 'Protection & Monitoring', 'sc-wp-guardian' ), 'manage_options', 'scwpg-protection', array( $this, 'render' ) );
	}

	private function guard( $action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'sc-wp-guardian' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( $action );
	}

	private function redirect( $key, $value = 'complete' ) {
		wp_safe_redirect( add_query_arg( array( 'page' => 'scwpg-protection', $key => $value ), admin_url( 'admin.php' ) ) );
		exit;
	}

	public function baseline() {
		$this->guard( 'scwpg_integrity_baseline' );
		$result = $this->integrity->create_baseline();
		set_transient( 'scwpg_integrity_result_' . get_current_user_id(), array( 'baseline' => $result ), DAY_IN_SECONDS );
		$this->redirect( 'integrity', 'baseline' );
	}

	public function integrity_scan() {
		$this->guard( 'scwpg_integrity_scan' );
		$result = $this->integrity->scan();
		set_transient( 'scwpg_integrity_result_' . get_current_user_id(), $result, DAY_IN_SECONDS );
		$this->redirect( 'integrity', is_wp_error( $result ) ? 'missing' : 'scanned' );
	}

	public function core_verify() {
		$this->guard( 'scwpg_core_verify' );
		$result = $this->integrity->verify_core_checksums();
		set_transient( 'scwpg_core_checksum_result_' . get_current_user_id(), $result, DAY_IN_SECONDS );
		$this->redirect( 'core-checksums', is_wp_error( $result ) ? 'unavailable' : 'complete' );
	}

	public function hardening_apply() {
		$this->guard( 'scwpg_hardening_apply' );
		$selected = isset( $_POST['controls'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['controls'] ) ) : array();
		$result = $this->remediation->apply( $selected );
		set_transient( 'scwpg_hardening_result_' . get_current_user_id(), $result, DAY_IN_SECONDS );
		$this->redirect( 'hardening', 'applied' );
	}

	public function hardening_rollback() {
		$this->guard( 'scwpg_hardening_rollback' );
		$result = $this->remediation->rollback();
		$this->redirect( 'hardening', is_wp_error( $result ) ? 'no-snapshot' : 'rolled-back' );
	}

	public function save_firewall() {
		$this->guard( 'scwpg_firewall_settings' );
		$mode = isset( $_POST['mode'] ) ? sanitize_key( wp_unslash( $_POST['mode'] ) ) : 'monitor';
		if ( ! in_array( $mode, array( 'monitor', 'block' ), true ) ) {
			$mode = 'monitor';
		}
		$settings = array(
			'mode' => $mode,
			'rate_limit' => isset( $_POST['rate_limit'] ) ? 1 : 0,
			'allowlist' => $this->parse_ip_list( isset( $_POST['allowlist'] ) ? wp_unslash( $_POST['allowlist'] ) : '' ),
			'denylist' => $this->parse_ip_list( isset( $_POST['denylist'] ) ? wp_unslash( $_POST['denylist'] ) : '' ),
			'trusted_proxies' => $this->parse_ip_list( isset( $_POST['trusted_proxies'] ) ? wp_unslash( $_POST['trusted_proxies'] ) : '' ),
			'login_limit' => isset( $_POST['login_limit'] ) ? 1 : 0,
			'disable_xmlrpc' => isset( $_POST['disable_xmlrpc'] ) ? 1 : 0,
			'disable_registration' => isset( $_POST['disable_registration'] ) ? 1 : 0,
		);
		update_option( SCWPG_Firewall::OPTION, $settings, false );
		$this->redirect( 'firewall', 'saved' );
	}

	public function mfa_begin() {
		$this->guard( 'scwpg_mfa_begin' );
		$result = $this->authentication->begin_enrollment( get_current_user_id() );
		$this->redirect( 'mfa', is_wp_error( $result ) ? 'setup-failed' : 'pending' );
	}

	public function mfa_activate() {
		$this->guard( 'scwpg_mfa_activate' );
		$code = isset( $_POST['totp_code'] ) ? strtoupper( preg_replace( '/[^A-Z0-9]/i', '', wp_unslash( $_POST['totp_code'] ) ) ) : '';
		$result = $this->authentication->activate_enrollment( get_current_user_id(), $code );
		if ( ! is_wp_error( $result ) && ! empty( $result['recovery_codes'] ) ) {
			set_transient( 'scwpg_mfa_recovery_' . get_current_user_id(), $result['recovery_codes'], HOUR_IN_SECONDS );
		}
		$this->redirect( 'mfa', is_wp_error( $result ) ? 'invalid-code' : 'enabled' );
	}

	public function mfa_disable() {
		$this->guard( 'scwpg_mfa_disable' );
		$code = isset( $_POST['totp_code'] ) ? preg_replace( '/[^0-9]/', '', wp_unslash( $_POST['totp_code'] ) ) : '';
		$result = $this->authentication->disable_mfa( get_current_user_id(), $code );
		$this->redirect( 'mfa', is_wp_error( $result ) ? 'invalid-code' : 'disabled' );
	}

	public function malware_scan() {
		$this->guard( 'scwpg_malware_scan' );
		$result = $this->malware->scan();
		set_transient( 'scwpg_malware_result_' . get_current_user_id(), $result, DAY_IN_SECONDS );
		$this->redirect( 'malware', 'complete' );
	}

	public function malware_quarantine() {
		$this->guard( 'scwpg_malware_quarantine' );
		$id = isset( $_POST['finding_id'] ) ? sanitize_text_field( wp_unslash( $_POST['finding_id'] ) ) : '';
		$result = get_transient( 'scwpg_malware_result_' . get_current_user_id() );
		$selected = null;
		if ( is_array( $result ) && ! empty( $result['findings'] ) ) {
			foreach ( $result['findings'] as $finding ) {
				if ( isset( $finding['id'] ) && hash_equals( $finding['id'], $id ) ) {
					$selected = $finding;
					break;
				}
			}
		}
		if ( ! $selected || empty( $selected['quarantinable'] ) ) {
			$this->redirect( 'malware', 'invalid-target' );
		}
		$quarantined = $this->malware->quarantine( $selected['path'], $selected['sha256'] );
		set_transient( 'scwpg_malware_action_' . get_current_user_id(), $quarantined, DAY_IN_SECONDS );
		$this->redirect( 'malware', is_wp_error( $quarantined ) ? 'quarantine-failed' : 'quarantined' );
	}

	public function malware_restore() {
		$this->guard( 'scwpg_malware_restore' );
		$id = isset( $_POST['quarantine_id'] ) ? sanitize_text_field( wp_unslash( $_POST['quarantine_id'] ) ) : '';
		$result = $this->malware->restore( $id );
		set_transient( 'scwpg_malware_action_' . get_current_user_id(), $result, DAY_IN_SECONDS );
		$this->redirect( 'malware', is_wp_error( $result ) ? 'restore-failed' : 'restored' );
	}

	public function vulnerability_scan() {
		$this->guard( 'scwpg_vulnerability_scan' );
		$result = $this->vulnerabilities->check_installed_components();
		set_transient( 'scwpg_vulnerability_result_' . get_current_user_id(), $result, DAY_IN_SECONDS );
		$this->redirect( 'vulnerabilities', is_wp_error( $result ) ? 'unavailable' : 'complete' );
	}

	private function parse_ip_list( $raw ) {
		$items = preg_split( '/[\\s,;]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY );
		$valid = array();
		foreach ( $items as $item ) {
			$item = trim( $item );
			if ( filter_var( $item, FILTER_VALIDATE_IP ) ) {
				$valid[] = $item;
			}
		}
		return array_values( array_unique( $valid ) );
	}

	private function post_form( $action, $nonce ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '">';
		wp_nonce_field( $nonce );
	}

	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings = ( new SCWPG_Firewall() )->settings();
		$integrity = get_transient( 'scwpg_integrity_result_' . get_current_user_id() );
		$vulnerabilities = get_transient( 'scwpg_vulnerability_result_' . get_current_user_id() );
		$core_checksums = get_transient( 'scwpg_core_checksum_result_' . get_current_user_id() );
		$malware = get_transient( 'scwpg_malware_result_' . get_current_user_id() );
		$quarantine = $this->malware->list_quarantine();
		$malware_action = get_transient( 'scwpg_malware_action_' . get_current_user_id() );
		$current_user_id = get_current_user_id();
		$mfa_secret = $this->authentication->active_secret( $current_user_id );
		$mfa_secret_error = is_wp_error( $mfa_secret );
		$mfa_active = ! $mfa_secret_error && (bool) $mfa_secret;
		$mfa_pending = $this->authentication->pending_secret( $current_user_id );
		if ( is_wp_error( $mfa_pending ) ) {
			$mfa_pending = false;
		}
		$mfa_recovery_codes = get_transient( 'scwpg_mfa_recovery_' . $current_user_id );
		if ( false !== $mfa_recovery_codes ) {
			delete_transient( 'scwpg_mfa_recovery_' . $current_user_id );
		}
		$events = get_option( 'scwpg_security_events', array() );
		$events = is_array( $events ) ? array_slice( $events, 0, 20 ) : array();
		?>
		<div class="wrap scwpg-wrap">
			<header class="scwpg-hero"><div><p class="scwpg-eyebrow">SOROUSH TECH CRAFT</p><h1><?php esc_html_e( 'Protection & Monitoring', 'sc-wp-guardian' ); ?></h1><p><?php esc_html_e( 'Firewall controls, file integrity, vulnerability intelligence and reversible hardening.', 'sc-wp-guardian' ); ?></p></div></header>
			<?php if ( isset( $_GET['firewall'] ) ) : ?><div class="notice notice-success"><p><?php esc_html_e( 'Firewall settings saved.', 'sc-wp-guardian' ); ?></p></div><?php endif; ?>
			<section class="scwpg-finding">
				<h2><?php esc_html_e( 'Request firewall & login protection', 'sc-wp-guardian' ); ?></h2>
				<p><?php esc_html_e( 'The bundled local ruleset inspects bounded URI, query and form fields; it also supports exact IP allow/deny lists, trusted-proxy-aware client IP parsing and optional soft per-path rate limiting. This is not a remotely managed commercial WAF rule feed. Monitor mode records signals without blocking. Block mode can reject legitimate requests; validate on staging first.', 'sc-wp-guardian' ); ?></p>
				<?php $this->post_form( 'scwpg_firewall_settings', 'scwpg_firewall_settings' ); ?>
					<p><label><?php esc_html_e( 'Firewall mode', 'sc-wp-guardian' ); ?> <select name="mode"><option value="monitor" <?php selected( $settings['mode'], 'monitor' ); ?>>Monitor</option><option value="block" <?php selected( $settings['mode'], 'block' ); ?>>Block</option></select></label></p>
					<p><label><input type="checkbox" name="login_limit" value="1" <?php checked( $settings['login_limit'] ); ?>> <?php esc_html_e( 'Enable login throttling (8 failed attempts / 15 minutes / IP)', 'sc-wp-guardian' ); ?></label></p>
					<p><label><input type="checkbox" name="rate_limit" value="1" <?php checked( $settings['rate_limit'] ); ?>> <?php esc_html_e( 'Enable soft endpoint rate limit (120 requests / minute / IP / path)', 'sc-wp-guardian' ); ?></label></p>
					<p><label><?php esc_html_e( 'IP allowlist (one IP per line; exact addresses only)', 'sc-wp-guardian' ); ?><br><textarea name="allowlist" rows="3" class="large-text"><?php echo esc_textarea( implode( "\n", $settings['allowlist'] ) ); ?></textarea></label></p>
					<p><label><?php esc_html_e( 'IP denylist (one IP per line; exact addresses only)', 'sc-wp-guardian' ); ?><br><textarea name="denylist" rows="3" class="large-text"><?php echo esc_textarea( implode( "\n", $settings['denylist'] ) ); ?></textarea></label></p>
					<p><label><?php esc_html_e( 'Trusted reverse proxies (one exact IP per line; never trust arbitrary X-Forwarded-For headers)', 'sc-wp-guardian' ); ?><br><textarea name="trusted_proxies" rows="3" class="large-text"><?php echo esc_textarea( implode( "\n", $settings['trusted_proxies'] ) ); ?></textarea></label></p>
					<p><label><input type="checkbox" name="disable_xmlrpc" value="1" <?php checked( $settings['disable_xmlrpc'] ); ?>> <?php esc_html_e( 'Disable XML-RPC', 'sc-wp-guardian' ); ?></label></p>
					<p><label><input type="checkbox" name="disable_registration" value="1" <?php checked( $settings['disable_registration'] ); ?>> <?php esc_html_e( 'Disable public user registration', 'sc-wp-guardian' ); ?></label></p>
					<?php submit_button( __( 'Save firewall settings', 'sc-wp-guardian' ) ); ?>
				</form>
			</section>
			<section class="scwpg-finding">
				<h2><?php esc_html_e( 'File integrity monitoring', 'sc-wp-guardian' ); ?></h2>
				<p><?php esc_html_e( 'Create a local SHA-256 baseline for WordPress core, plugins and themes, then compare files against it. Establish the baseline only after verifying that the site is clean. Uploads and cache directories are excluded; scans are bounded to 12,000 files and 5 MB per file.', 'sc-wp-guardian' ); ?></p>
				<?php $this->post_form( 'scwpg_integrity_baseline', 'scwpg_integrity_baseline' ); ?><?php submit_button( __( 'Create / replace baseline', 'sc-wp-guardian' ), 'secondary', 'submit', false ); ?></form>
				<?php $this->post_form( 'scwpg_integrity_scan', 'scwpg_integrity_scan' ); ?><?php submit_button( __( 'Scan file changes', 'sc-wp-guardian' ), 'primary', 'submit', false ); ?></form>
				<?php if ( is_array( $integrity ) ) : ?>
					<p><strong><?php echo esc_html( isset( $integrity['checked'] ) ? sprintf( __( '%d files checked.', 'sc-wp-guardian' ), $integrity['checked'] ) : ( isset( $integrity['baseline']['count'] ) ? sprintf( __( 'Baseline created for %d files.', 'sc-wp-guardian' ), $integrity['baseline']['count'] ) : '' ) ); ?></strong></p>
					<?php if ( ! empty( $integrity['changes'] ) ) : ?><ul><?php foreach ( $integrity['changes'] as $change ) : ?><li><?php echo esc_html( strtoupper( $change['type'] ) . ': ' . $change['path'] ); ?></li><?php endforeach; ?></ul><?php elseif ( isset( $integrity['changes'] ) ) : ?><p><?php esc_html_e( 'No differences detected against the saved baseline.', 'sc-wp-guardian' ); ?></p><?php endif; ?>
				<?php endif; ?>
				<?php $this->post_form( 'scwpg_core_verify', 'scwpg_core_verify' ); ?><?php submit_button( __( 'Verify official WordPress core checksums', 'sc-wp-guardian' ), 'secondary', 'submit', false ); ?></form>
				<?php if ( is_wp_error( $core_checksums ) ) : ?><p><?php echo esc_html( $core_checksums->get_error_message() ); ?></p><?php elseif ( is_array( $core_checksums ) ) : ?><p><?php echo esc_html( sprintf( __( 'Official checksum comparison: %1$d files checked; %2$d mismatches; WordPress %3$s.', 'sc-wp-guardian' ), $core_checksums['checked'], count( $core_checksums['issues'] ), $core_checksums['version'] ) ); ?></p><?php endif; ?>
			</section>
			<section class="scwpg-finding">
				<h2><?php esc_html_e( 'Multi-factor authentication & CAPTCHA', 'sc-wp-guardian' ); ?></h2>
				<p><?php esc_html_e( 'TOTP multi-factor authentication is available for the currently signed-in administrator account. Enroll with an authenticator app and keep your phone clock synchronized. MFA applies to the standard WordPress login form; application passwords and external authentication flows are not covered by this module.', 'sc-wp-guardian' ); ?></p>
				<?php if ( is_array( $mfa_recovery_codes ) ) : ?><div class="notice notice-warning"><p><strong><?php esc_html_e( 'Save these one-time recovery codes now. They are shown only once.', 'sc-wp-guardian' ); ?></strong></p><ul><?php foreach ( $mfa_recovery_codes as $recovery_code ) : ?><li><code><?php echo esc_html( $recovery_code ); ?></code></li><?php endforeach; ?></ul></div><?php endif; ?>
				<?php if ( isset( $_GET['mfa'] ) && 'setup-failed' === sanitize_key( wp_unslash( $_GET['mfa'] ) ) ) : ?><p><?php esc_html_e( 'MFA setup failed because secure encryption is unavailable.', 'sc-wp-guardian' ); ?></p><?php endif; ?>
				<?php if ( $mfa_secret_error ) : ?><p><?php esc_html_e( 'The stored MFA secret cannot be decrypted. Authentication remains fail-closed; recover the account through a verified administrative procedure before removing the encrypted MFA metadata.', 'sc-wp-guardian' ); ?></p><?php elseif ( $mfa_active ) : ?>
					<p><strong><?php esc_html_e( 'TOTP MFA is enabled for your account.', 'sc-wp-guardian' ); ?></strong></p>
					<?php $this->post_form( 'scwpg_mfa_disable', 'scwpg_mfa_disable' ); ?><label><?php esc_html_e( 'Current authenticator or unused recovery code', 'sc-wp-guardian' ); ?> <input name="totp_code" inputmode="text" maxlength="32" required></label> <?php submit_button( __( 'Disable MFA', 'sc-wp-guardian' ), 'delete', 'submit', false ); ?></form>
				<?php elseif ( $mfa_pending ) : ?>
					<p><?php esc_html_e( 'Add this secret manually to your TOTP authenticator app. It is displayed only while enrollment is pending.', 'sc-wp-guardian' ); ?></p><p><code><?php echo esc_html( $mfa_pending ); ?></code></p>
					<?php $this->post_form( 'scwpg_mfa_activate', 'scwpg_mfa_activate' ); ?><label><?php esc_html_e( 'Enter the six-digit authenticator code', 'sc-wp-guardian' ); ?> <input name="totp_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required></label> <?php submit_button( __( 'Verify and enable MFA', 'sc-wp-guardian' ), 'primary', 'submit', false ); ?></form>
				<?php else : ?>
					<?php $this->post_form( 'scwpg_mfa_begin', 'scwpg_mfa_begin' ); ?><?php submit_button( __( 'Set up TOTP MFA for my account', 'sc-wp-guardian' ), 'primary', 'submit', false ); ?></form>
				<?php endif; ?>
				<p><?php esc_html_e( 'Optional Cloudflare Turnstile login CAPTCHA can be enabled by defining SCWPG_TURNSTILE_SITE_KEY and SCWPG_TURNSTILE_SECRET_KEY in wp-config.php. Never commit the secret key. If the provider is unavailable, the challenge fails closed for password logins.', 'sc-wp-guardian' ); ?></p>
			</section>
			<section class="scwpg-finding">
				<h2><?php esc_html_e( 'Malware heuristics & quarantine', 'sc-wp-guardian' ); ?></h2>
				<p><?php esc_html_e( 'Scans executable PHP-family files in WordPress core, plugins, themes and uploads using bounded heuristic signatures. A match is an indicator, not proof of compromise. Review every result against a trusted vendor copy. Quarantine is disabled unless an absolute writable directory outside both WordPress and the web document root is configured as SCWPG_QUARANTINE_DIR in wp-config.php.', 'sc-wp-guardian' ); ?></p>
				<?php $this->post_form( 'scwpg_malware_scan', 'scwpg_malware_scan' ); ?><?php submit_button( __( 'Run malware heuristic scan', 'sc-wp-guardian' ), 'primary', 'submit', false ); ?></form>
				<?php if ( is_array( $malware ) ) : ?>
					<p><?php echo esc_html( sprintf( __( '%1$d executable files and %2$d database records checked; %3$d indicators found.', 'sc-wp-guardian' ), $malware['files_checked'], $malware['database_records_checked'], count( $malware['findings'] ) ) ); ?></p>
					<?php foreach ( $malware['findings'] as $finding ) : ?>
						<div class="scwpg-finding"><strong><?php echo esc_html( $finding['relative_path'] ); ?></strong><p><?php echo esc_html( implode( ', ', $finding['signals'] ) ); ?></p><code><?php echo esc_html( $finding['sha256'] ); ?></code>
							<?php if ( ! empty( $finding['quarantinable'] ) ) : ?><?php $this->post_form( 'scwpg_malware_quarantine', 'scwpg_malware_quarantine' ); ?><input type="hidden" name="finding_id" value="<?php echo esc_attr( $finding['id'] ); ?>"><?php submit_button( __( 'Quarantine reviewed file', 'sc-wp-guardian' ), 'delete', 'submit', false ); ?></form><?php else : ?><p><?php esc_html_e( 'Core or unsupported path: quarantine is intentionally unavailable for this target.', 'sc-wp-guardian' ); ?></p><?php endif; ?>
						</div>
					<?php endforeach; ?>
				<?php endif; ?>
				<?php if ( is_wp_error( $malware_action ) ) : ?><p><?php echo esc_html( $malware_action->get_error_message() ); ?></p><?php elseif ( is_array( $malware_action ) ) : ?><p><?php esc_html_e( 'File action completed. Review the quarantine inventory below.', 'sc-wp-guardian' ); ?></p><?php endif; ?>
				<h3><?php esc_html_e( 'Quarantine inventory', 'sc-wp-guardian' ); ?></h3>
				<?php if ( is_wp_error( $quarantine ) ) : ?><p><?php echo esc_html( $quarantine->get_error_message() ); ?></p><?php elseif ( empty( $quarantine ) ) : ?><p><?php esc_html_e( 'No quarantined files are currently recorded.', 'sc-wp-guardian' ); ?></p><?php else : ?><ul><?php foreach ( $quarantine as $item ) : ?><li><?php echo esc_html( $item['original_path'] . ' · ' . $item['quarantined_at'] ); ?> <?php $this->post_form( 'scwpg_malware_restore', 'scwpg_malware_restore' ); ?><input type="hidden" name="quarantine_id" value="<?php echo esc_attr( $item['id'] ); ?>"><?php submit_button( __( 'Restore file', 'sc-wp-guardian' ), 'secondary', 'submit', false ); ?></form></li><?php endforeach; ?></ul><?php endif; ?>
			</section>
			<section class="scwpg-finding">
				<h2><?php esc_html_e( 'Vulnerability intelligence', 'sc-wp-guardian' ); ?></h2>
				<p><?php esc_html_e( 'Queries the WPScan API for installed plugin, theme and WordPress versions. Requires an API token defined as SCWPG_WPSCAN_API_TOKEN in wp-config.php. Provider coverage, quota and response availability apply.', 'sc-wp-guardian' ); ?></p>
				<?php $this->post_form( 'scwpg_vulnerability_scan', 'scwpg_vulnerability_scan' ); ?><?php submit_button( __( 'Check installed components', 'sc-wp-guardian' ), 'secondary', 'submit', false ); ?></form>
				<?php if ( is_wp_error( $vulnerabilities ) ) : ?><p><?php echo esc_html( $vulnerabilities->get_error_message() ); ?></p><?php elseif ( is_array( $vulnerabilities ) ) : ?><p><?php echo esc_html( sprintf( __( 'Provider: %1$s · Checked: %2$s · Components checked: %3$d', 'sc-wp-guardian' ), $vulnerabilities['provider'], $vulnerabilities['checked_at'], count( $vulnerabilities['results'] ) ) ); ?></p><ul><?php foreach ( $vulnerabilities['results'] as $component ) : ?><li><?php echo esc_html( sprintf( '%1$s %2$s (%3$s): %4$d affected · %5$d not affected · %6$d unknown', strtoupper( $component['type'] ), $component['slug'], $component['version'], $component['counts']['affected'], $component['counts']['not_affected'], $component['counts']['unknown'] ) ); ?><?php if ( ! empty( $component['advisories'] ) ) : ?><ul><?php foreach ( $component['advisories'] as $advisory ) : ?><li><strong><?php echo esc_html( $advisory['title'] ); ?></strong> — <?php echo esc_html( strtoupper( $advisory['status'] ) ); ?><?php if ( ! empty( $advisory['fixed_in'] ) ) : ?> · <?php echo esc_html( sprintf( __( 'Fixed in %s', 'sc-wp-guardian' ), $advisory['fixed_in'] ) ); ?><?php endif; ?><?php if ( ! empty( $advisory['cve'] ) ) : ?> · CVE: <?php echo esc_html( implode( ', ', $advisory['cve'] ) ); ?><?php endif; ?><?php foreach ( $advisory['references'] as $reference ) : ?> · <a href="<?php echo esc_url( $reference ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Reference', 'sc-wp-guardian' ); ?></a><?php endforeach; ?></li><?php endforeach; ?></ul><?php endif; ?></li><?php endforeach; ?></ul><?php endif; ?>
			</section>
			<section class="scwpg-finding">
				<h2><?php esc_html_e( 'Approved hardening & rollback', 'sc-wp-guardian' ); ?></h2>
				<p><?php esc_html_e( 'These controls affect runtime WordPress behavior only. Review operational impact first. They do not edit wp-config.php, server rules or filesystem permissions.', 'sc-wp-guardian' ); ?></p>
				<?php $this->post_form( 'scwpg_hardening_apply', 'scwpg_hardening_apply' ); ?>
					<p><label><input type="checkbox" name="controls[]" value="disable_xmlrpc"> <?php esc_html_e( 'Disable XML-RPC', 'sc-wp-guardian' ); ?></label></p>
					<p><label><input type="checkbox" name="controls[]" value="disable_registration"> <?php esc_html_e( 'Disable public registration', 'sc-wp-guardian' ); ?></label></p>
					<p><label><input type="checkbox" name="controls[]" value="login_limit"> <?php esc_html_e( 'Enable login throttling', 'sc-wp-guardian' ); ?></label></p>
					<?php submit_button( __( 'Apply selected hardening controls', 'sc-wp-guardian' ), 'primary' ); ?>
				</form>
				<?php $this->post_form( 'scwpg_hardening_rollback', 'scwpg_hardening_rollback' ); ?><?php submit_button( __( 'Restore saved settings snapshot', 'sc-wp-guardian' ), 'secondary', 'submit', false ); ?></form>
			</section>
 			<section class="scwpg-finding"><h2><?php esc_html_e( 'Recent security events', 'sc-wp-guardian' ); ?></h2><?php if ( empty( $events ) ) : ?><p><?php esc_html_e( 'No security events have been recorded yet.', 'sc-wp-guardian' ); ?></p><?php else : ?><ul><?php foreach ( $events as $event ) : ?><li><?php echo esc_html( $event['time'] . ' · ' . $event['type'] . ' · ' . $event['detail'] ); ?></li><?php endforeach; ?></ul><?php endif; ?></section>
			<p><a href="https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian" target="_blank" rel="noopener noreferrer">GitHub</a> · <a href="https://www.linkedin.com/in/soroushsoleimani/" target="_blank" rel="noopener noreferrer">LinkedIn</a></p>
			<p><?php esc_html_e( 'Important: this is an evolving security tool, not a substitute for an independent audit. Do not enable blocking mode or apply hardening on production without staging validation and a verified backup.', 'sc-wp-guardian' ); ?></p>
		</div>
		<?php
	}
}
