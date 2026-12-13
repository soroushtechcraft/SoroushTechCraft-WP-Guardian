<?php
/**
 * Optional TOTP MFA and Cloudflare Turnstile login challenge.
 *
 * Credentials are configured in wp-config.php; TOTP secrets are encrypted
 * at rest with an installation-derived key.
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Authentication {
	const ACTIVE_META = '_scwpg_totp_secret';
	const PENDING_META = '_scwpg_totp_pending';
	const RECOVERY_META = '_scwpg_totp_recovery_hashes';
	const RATE_WINDOW = 300;
	const MAX_FAILURES = 5;

	public function register() {
		add_action( 'login_form', array( $this, 'render_login_fields' ) );
		add_filter( 'authenticate', array( $this, 'verify_turnstile_before_auth' ), 5, 3 );
		add_filter( 'wp_authenticate_user', array( $this, 'verify_login_challenges' ), 99, 2 );
	}

	public function render_login_fields() {
		if ( defined( 'SCWPG_TURNSTILE_SITE_KEY' ) && SCWPG_TURNSTILE_SITE_KEY && defined( 'SCWPG_TURNSTILE_SECRET_KEY' ) && SCWPG_TURNSTILE_SECRET_KEY ) {
			echo '<p class="scwpg-turnstile"><label>' . esc_html__( 'Human verification', 'sc-wp-guardian' ) . '</label><div class="cf-turnstile" data-sitekey="' . esc_attr( SCWPG_TURNSTILE_SITE_KEY ) . '"></div></p>';
			echo '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>';
		}
		$username = isset( $_POST['log'] ) ? sanitize_user( wp_unslash( $_POST['log'] ) ) : '';
		$user = $username ? get_user_by( 'login', $username ) : false;
		if ( $user && $this->active_secret( $user->ID ) ) {
			echo '<p><label for="scwpg_totp_code">' . esc_html__( 'Authenticator code', 'sc-wp-guardian' ) . '</label><input type="text" inputmode="text" maxlength="32" autocomplete="one-time-code" name="scwpg_totp_code" id="scwpg_totp_code" class="input" value=""></p>';
		}
	}

	public function verify_turnstile_before_auth( $user, $username, $password ) {
		if ( is_wp_error( $user ) || ! defined( 'WP_LOGIN' ) || ! WP_LOGIN || 'POST' !== strtoupper( isset( $_SERVER['REQUEST_METHOD'] ) ? $_SERVER['REQUEST_METHOD'] : '' ) ) {
			return $user;
		}
		if ( ! defined( 'SCWPG_TURNSTILE_SITE_KEY' ) || ! SCWPG_TURNSTILE_SITE_KEY || ! defined( 'SCWPG_TURNSTILE_SECRET_KEY' ) || ! SCWPG_TURNSTILE_SECRET_KEY ) {
			return $user;
		}
		$key = 'scwpg_turnstile_' . hash( 'sha256', $this->client_ip() );
		$failures = (int) get_transient( $key );
		if ( $failures >= self::MAX_FAILURES ) {
			return new WP_Error( 'scwpg_turnstile_rate_limited', __( 'Human-verification attempts are temporarily locked. Try again later.', 'sc-wp-guardian' ) );
		}
		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
		if ( ! $this->verify_turnstile( $token ) ) {
			set_transient( $key, $failures + 1, self::RATE_WINDOW );
			return new WP_Error( 'scwpg_turnstile_failed', __( 'Human verification failed. Please try again.', 'sc-wp-guardian' ) );
		}
		delete_transient( $key );
		return $user;
	}

	public function verify_login_challenges( $user, $password ) {
		if ( is_wp_error( $user ) || ! ( $user instanceof WP_User ) || ! defined( 'WP_LOGIN' ) || ! WP_LOGIN || 'POST' !== strtoupper( isset( $_SERVER['REQUEST_METHOD'] ) ? $_SERVER['REQUEST_METHOD'] : '' ) ) {
			return $user;
		}
		$rate_key = 'scwpg_auth_' . hash( 'sha256', $user->ID . '|' . $this->client_ip() );
		$failures = (int) get_transient( $rate_key );
		if ( $failures >= self::MAX_FAILURES ) {
			return new WP_Error( 'scwpg_auth_rate_limited', __( 'Additional authentication challenges are temporarily locked. Try again later.', 'sc-wp-guardian' ) );
		}
		$secret = $this->active_secret( $user->ID );
		if ( is_wp_error( $secret ) ) {
			return new WP_Error( 'scwpg_mfa_key_unavailable', __( 'MFA secret could not be decrypted. Contact a site administrator to recover account access.', 'sc-wp-guardian' ) );
		}
		if ( $secret ) {
			$code = isset( $_POST['scwpg_totp_code'] ) ? strtoupper( preg_replace( '/[^A-Z0-9]/i', '', wp_unslash( $_POST['scwpg_totp_code'] ) ) ) : '';
			if ( ! self::verify_totp( $secret, $code, time() ) && ! $this->consume_recovery_code( $user->ID, $code ) ) {
				set_transient( $rate_key, $failures + 1, self::RATE_WINDOW );
				return new WP_Error( 'scwpg_totp_failed', __( 'The authenticator code is invalid or expired.', 'sc-wp-guardian' ) );
			}
		}
		delete_transient( $rate_key );
		return $user;
	}

	public function begin_enrollment( $user_id ) {
		if ( ! function_exists( 'openssl_encrypt' ) || ! function_exists( 'random_bytes' ) ) {
			return new WP_Error( 'scwpg_mfa_crypto_unavailable', __( 'OpenSSL and a secure random source are required to enable MFA.', 'sc-wp-guardian' ) );
		}
		$secret = self::base32_encode( random_bytes( 20 ) );
		$encrypted = $this->encrypt( $secret );
		if ( ! $encrypted ) {
			return new WP_Error( 'scwpg_mfa_encrypt_failed', __( 'The MFA secret could not be encrypted for storage.', 'sc-wp-guardian' ) );
		}
		update_user_meta( $user_id, self::PENDING_META, $encrypted );
		return $secret;
	}

	public function pending_secret( $user_id ) {
		$encrypted = get_user_meta( $user_id, self::PENDING_META, true );
		if ( ! $encrypted ) {
			return false;
		}
		$secret = $this->decrypt( $encrypted );
		return false === $secret ? new WP_Error( 'scwpg_mfa_pending_unreadable', __( 'Pending MFA data cannot be decrypted. Start enrollment again.', 'sc-wp-guardian' ) ) : $secret;
	}

	public function activate_enrollment( $user_id, $code ) {
		$secret = $this->pending_secret( $user_id );
		if ( ! $secret || ! self::verify_totp( $secret, $code, time() ) ) {
			return new WP_Error( 'scwpg_totp_enrollment', __( 'The code did not verify. Check the authenticator time and try again.', 'sc-wp-guardian' ) );
		}
		$encrypted = $this->encrypt( $secret );
		if ( ! $encrypted ) {
			return new WP_Error( 'scwpg_mfa_encrypt_failed', __( 'The MFA secret could not be encrypted for storage.', 'sc-wp-guardian' ) );
		}
		update_user_meta( $user_id, self::ACTIVE_META, $encrypted );
		delete_user_meta( $user_id, self::PENDING_META );
		$codes = array();
		$hashes = array();
		for ( $i = 0; $i < 10; ++$i ) {
			$recovery = strtoupper( wp_generate_password( 12, false, false ) );
			$codes[] = $recovery;
			$hashes[] = password_hash( $recovery, PASSWORD_DEFAULT );
		}
		update_user_meta( $user_id, self::RECOVERY_META, $hashes );
		return array( 'recovery_codes' => $codes );
	}

	public function disable_mfa( $user_id, $code ) {
		$secret = $this->active_secret( $user_id );
		if ( is_wp_error( $secret ) || ! $secret || ( ! self::verify_totp( $secret, $code, time() ) && ! $this->consume_recovery_code( $user_id, $code ) ) ) {
			return new WP_Error( 'scwpg_totp_disable', __( 'A valid current authenticator code is required to disable MFA.', 'sc-wp-guardian' ) );
		}
		delete_user_meta( $user_id, self::ACTIVE_META );
		delete_user_meta( $user_id, self::PENDING_META );
		delete_user_meta( $user_id, self::RECOVERY_META );
		return true;
	}

	public function active_secret( $user_id ) {
		$encrypted = get_user_meta( $user_id, self::ACTIVE_META, true );
		if ( ! $encrypted ) {
			return false;
		}
		$secret = $this->decrypt( $encrypted );
		return false === $secret ? new WP_Error( 'scwpg_mfa_secret_unreadable', __( 'The saved MFA secret cannot be decrypted. This can happen after WordPress authentication salts are rotated.', 'sc-wp-guardian' ) ) : $secret;
	}

	public static function verify_totp( $secret, $code, $time = null ) {
		if ( ! is_string( $code ) || ! preg_match( '/^[0-9]{6}$/', $code ) ) {
			return false;
		}
		$key = self::base32_decode( $secret );
		if ( false === $key ) {
			return false;
		}
		$counter = (int) floor( ( null === $time ? time() : $time ) / 30 );
		for ( $offset = -1; $offset <= 1; ++$offset ) {
			$binary = pack( 'N*', 0 ) . pack( 'N*', $counter + $offset );
			$hash = hash_hmac( 'sha1', $binary, $key, true );
			$position = ord( substr( $hash, -1 ) ) & 0x0F;
			$number = ( ( ord( $hash[ $position ] ) & 0x7F ) << 24 ) |
				( ( ord( $hash[ $position + 1 ] ) & 0xFF ) << 16 ) |
				( ( ord( $hash[ $position + 2 ] ) & 0xFF ) << 8 ) |
				( ord( $hash[ $position + 3 ] ) & 0xFF );
			$expected = str_pad( (string) ( $number % 1000000 ), 6, '0', STR_PAD_LEFT );
			if ( hash_equals( $expected, $code ) ) {
				return true;
			}
		}
		return false;
	}

	private function consume_recovery_code( $user_id, $code ) {
		if ( ! is_string( $code ) || ! preg_match( '/^[A-Z0-9]{12}$/', $code ) ) {
			return false;
		}
		$hashes = get_user_meta( $user_id, self::RECOVERY_META, true );
		if ( ! is_array( $hashes ) ) {
			return false;
		}
		foreach ( $hashes as $index => $hash ) {
			if ( is_string( $hash ) && password_verify( $code, $hash ) ) {
				unset( $hashes[ $index ] );
				update_user_meta( $user_id, self::RECOVERY_META, array_values( $hashes ) );
				return true;
			}
		}
		return false;
	}

	private function verify_turnstile( $token ) {
		if ( ! $token || strlen( $token ) > 2048 ) {
			return false;
		}
		$response = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
			'timeout' => 8,
			'redirection' => 0,
			'body' => array(
				'secret' => SCWPG_TURNSTILE_SECRET_KEY,
				'response' => $token,
				'remoteip' => $this->client_ip(),
			),
		) );
		if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
			return false;
		}
		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		return is_array( $data ) && ! empty( $data['success'] );
	}

	private function client_ip() {
		return isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
	}

	private function encrypt( $plaintext ) {
		if ( ! function_exists( 'openssl_encrypt' ) || ! function_exists( 'random_bytes' ) ) {
			return '';
		}
		$iv = random_bytes( 12 );
		$tag = '';
		$key = hash( 'sha256', wp_salt( 'auth' ), true );
		$ciphertext = openssl_encrypt( $plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );
		return false === $ciphertext ? false : base64_encode( $iv . $tag . $ciphertext );
	}

	private function decrypt( $encoded ) {
		if ( ! function_exists( 'openssl_decrypt' ) ) {
			return false;
		}
		$raw = base64_decode( $encoded, true );
		if ( ! is_string( $raw ) || strlen( $raw ) < 29 ) {
			return false;
		}
		$key = hash( 'sha256', wp_salt( 'auth' ), true );
		$plaintext = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ) );
		return false === $plaintext ? false : $plaintext;
	}

	private static function base32_encode( $data ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits = '';
		foreach ( str_split( $data ) as $char ) {
			$bits .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT );
		}
		$output = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			if ( strlen( $chunk ) < 5 ) {
				$chunk = str_pad( $chunk, 5, '0', STR_PAD_RIGHT );
			}
			$output .= $alphabet[ bindec( $chunk ) ];
		}
		return $output;
	}

	private static function base32_decode( $encoded ) {
		$encoded = strtoupper( preg_replace( '/[^A-Z2-7]/', '', (string) $encoded ) );
		if ( '' === $encoded ) {
			return false;
		}
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits = '';
		foreach ( str_split( $encoded ) as $char ) {
			$position = strpos( $alphabet, $char );
			if ( false === $position ) {
				return false;
			}
			$bits .= str_pad( decbin( $position ), 5, '0', STR_PAD_LEFT );
		}
		$output = '';
		foreach ( str_split( $bits, 8 ) as $chunk ) {
			if ( 8 === strlen( $chunk ) ) {
				$output .= chr( bindec( $chunk ) );
			}
		}
		return $output;
	}
}
