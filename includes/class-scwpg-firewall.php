<?php
/**
 * Conservative request firewall and login throttling.
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Firewall {
	const OPTION = 'scwpg_firewall_settings';
	const MAX_ATTEMPTS = 8;
	const WINDOW = 900;

	public function register() {
		add_action( 'init', array( $this, 'inspect_request' ), 0 );
		add_filter( 'authenticate', array( $this, 'throttle_authentication' ), 25, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failed_login' ) );
		add_action( 'wp_login', array( $this, 'clear_failed_logins' ) );
		add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc' ) );
		add_filter( 'pre_option_users_can_register', array( $this, 'filter_registration' ) );
	}

	public function settings() {
		$settings = get_option( self::OPTION, array() );
		return wp_parse_args( is_array( $settings ) ? $settings : array(), array(
			'mode' => 'monitor',
			'login_limit' => 0,
			'disable_xmlrpc' => 0,
			'disable_registration' => 0,
		) );
	}

	public function inspect_request() {
		if ( is_admin() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$settings = $this->settings();
		$query = isset( $_SERVER['QUERY_STRING'] ) ? (string) wp_unslash( $_SERVER['QUERY_STRING'] ) : '';
		$signals = array(
			'null-byte' => false !== strpos( $query, '%00' ) || false !== strpos( $query, "\0" ),
			'traversal' => (bool) preg_match( '/(?:\.\.|%2e%2e)(?:\/|%2f|\\\\|%5c)/i', $query ),
			'script-injection' => (bool) preg_match( '/(?:<script|javascript\s*:|onerror\s*=)/i', $query ),
			'sql-pattern' => (bool) preg_match( '/(?:union\s+select|sleep\s*\(|benchmark\s*\()/i', $query ),
		);
		$matches = array_keys( array_filter( $signals ) );
		if ( empty( $matches ) ) {
			return;
		}
		$this->log_event( 'request_signal', implode( ',', $matches ) );
		if ( 'block' === $settings['mode'] ) {
			status_header( 403 );
			wp_die( esc_html__( 'Request blocked by WP Guardian firewall rules.', 'sc-wp-guardian' ), esc_html__( 'Request blocked', 'sc-wp-guardian' ), array( 'response' => 403 ) );
		}
	}

	public function throttle_authentication( $user, $username, $password ) {
		$settings = $this->settings();
		if ( empty( $settings['login_limit'] ) || empty( $username ) ) {
			return $user;
		}
		$key = $this->attempt_key();
		$attempts = (int) get_transient( $key );
		if ( $attempts >= self::MAX_ATTEMPTS ) {
			return new WP_Error( 'scwpg_rate_limited', __( 'Too many failed sign-in attempts. Try again later.', 'sc-wp-guardian' ) );
		}
		return $user;
	}

	public function clear_failed_logins( $username, $user ) {
		delete_transient( $this->attempt_key() );
	}

	public function record_failed_login( $username ) {
		$key = $this->attempt_key();
		$count = (int) get_transient( $key );
		set_transient( $key, $count + 1, self::WINDOW );
		$this->log_event( 'login_failed', 'Failed authentication for a submitted username.' );
	}

	private function attempt_key() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
		return 'scwpg_login_' . hash_hmac( 'sha256', $ip, wp_salt( 'auth' ) );
	}

	public function filter_xmlrpc( $enabled ) {
		$settings = $this->settings();
		return ! empty( $settings['disable_xmlrpc'] ) ? false : $enabled;
	}

	public function filter_registration( $value ) {
		$settings = $this->settings();
		return ! empty( $settings['disable_registration'] ) ? 0 : $value;
	}

	private function log_event( $type, $detail ) {
		$events = get_option( 'scwpg_security_events', array() );
		$events = is_array( $events ) ? $events : array();
		array_unshift( $events, array(
			'time' => current_time( 'mysql', true ),
			'type' => sanitize_key( $type ),
			'detail' => sanitize_text_field( $detail ),
		) );
		update_option( 'scwpg_security_events', array_slice( $events, 0, 200 ), false );
	}
}
