<?php
/**
 * Layered request inspection, IP controls and endpoint throttling.
 *
 * The bundled ruleset is a conservative local ruleset, not a managed
 * commercial WAF feed. Monitor mode is the safe default.
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Firewall {
	const OPTION = 'scwpg_firewall_settings';
	const MAX_ATTEMPTS = 8;
	const WINDOW = 900;
	const RULESET_VERSION = '2026.12.1';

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
			'rate_limit' => 0,
			'disable_xmlrpc' => 0,
			'disable_registration' => 0,
			'allowlist' => array(),
			'denylist' => array(),
			'trusted_proxies' => array(),
		) );
	}

	public function inspect_request() {
		if ( is_admin() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$settings = $this->settings();
		$ip = $this->client_ip( $settings );
		if ( in_array( $ip, $settings['allowlist'], true ) ) {
			return;
		}
		$signals = array();
		if ( in_array( $ip, $settings['denylist'], true ) ) {
			$signals[] = 'denylisted-ip';
		}
		$payload = $this->request_payload();
		$decoded = $payload;
		for ( $i = 0; $i < 2; ++$i ) {
			$decoded = rawurldecode( $decoded );
		}
		$rules = array(
			'null-byte' => '/\\x00|%00/i',
			'path-traversal' => '/(?:\\.\\.[\\\\\\/]|%2e%2e(?:%2f|%5c))/i',
			'cross-site-scripting' => '/(?:<\\s*script|javascript\\s*:|on(?:error|load)\\s*=|<\\s*iframe)/i',
			'sql-injection' => '/(?:\\bunion\\s+(?:all\\s+)?select\\b|\\bselect\\b.{0,80}\\bfrom\\b|\\bsleep\\s*\\(|\\bbenchmark\\s*\\()/i',
			'command-injection' => '/(?:;\\s*(?:cat|id|whoami|curl|wget|bash|sh)\\b|\\$\\(\\s*(?:id|whoami|curl|wget))/i',
			'php-wrapper' => '/(?:php:\\/*(?:input|filter)|data:\\s*text\\/php)/i',
		);
		foreach ( $rules as $name => $pattern ) {
			if ( preg_match( $pattern, $decoded ) ) {
				$signals[] = $name;
			}
		}
		if ( ! empty( $settings['rate_limit'] ) && $this->over_request_limit( $ip ) ) {
			$signals[] = 'endpoint-rate-limit';
		}
		$signals = array_values( array_unique( $signals ) );
		if ( empty( $signals ) ) {
			return;
		}
		$this->log_event( 'waf_signal', implode( ',', $signals ) );
		if ( 'block' === $settings['mode'] ) {
			status_header( 403 );
			wp_die( esc_html__( 'Request blocked by WP Guardian request firewall.', 'sc-wp-guardian' ), esc_html__( 'Request blocked', 'sc-wp-guardian' ), array( 'response' => 403 ) );
		}
	}

	private function request_payload() {
		$parts = array();
		foreach ( array( 'REQUEST_URI', 'QUERY_STRING' ) as $key ) {
			if ( isset( $_SERVER[ $key ] ) ) {
				$parts[] = substr( (string) wp_unslash( $_SERVER[ $key ] ), 0, 4096 );
			}
		}
		$content_type = isset( $_SERVER['CONTENT_TYPE'] ) ? strtolower( (string) wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) : '';
		$content_length = isset( $_SERVER['CONTENT_LENGTH'] ) ? absint( $_SERVER['CONTENT_LENGTH'] ) : 0;
		if ( 0 === strpos( $content_type, 'application/json' ) && $content_length > 0 && $content_length <= 16384 ) {
			$json_body = file_get_contents( 'php://input', false, null, 0, 16384 );
			if ( is_string( $json_body ) ) {
				$parts[] = $json_body;
			}
		}
		$count = 0;
		foreach ( array( $_GET, $_POST ) as $source ) {
			if ( ! is_array( $source ) ) {
				continue;
			}
			array_walk_recursive(
				$source,
				function ( $value ) use ( &$parts, &$count ) {
					if ( $count >= 100 ) {
						return;
					}
					if ( is_scalar( $value ) ) {
						$parts[] = substr( (string) wp_unslash( $value ), 0, 2048 );
						++$count;
					}
				}
			);
		}
		return substr( implode( "\n", $parts ), 0, 32768 );
	}

	private function client_ip( $settings ) {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		if ( ! filter_var( $remote, FILTER_VALIDATE_IP ) ) {
			return 'unknown';
		}
		if ( ! in_array( $remote, $settings['trusted_proxies'], true ) || empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
			return $remote;
		}
		$chain = array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) );
		$chain[] = $remote;
		for ( $i = count( $chain ) - 1; $i >= 0; --$i ) {
			$candidate = $chain[ $i ];
			if ( filter_var( $candidate, FILTER_VALIDATE_IP ) && ! in_array( $candidate, $settings['trusted_proxies'], true ) ) {
				return $candidate;
			}
		}
		return $remote;
	}

	private function over_request_limit( $ip ) {
		$path = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '/';
		$path = (string) wp_parse_url( $path, PHP_URL_PATH );
		$key = 'scwpg_waf_rate_' . hash_hmac( 'sha256', $ip . '|' . $path, wp_salt( 'auth' ) );
		$count = (int) get_transient( $key );
		set_transient( $key, $count + 1, MINUTE_IN_SECONDS );
		return $count >= 120;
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
		$settings = $this->settings();
		$ip = $this->client_ip( $settings );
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
