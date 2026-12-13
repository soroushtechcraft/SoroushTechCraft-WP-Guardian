<?php
/**
 * Vulnerability intelligence adapter (WPScan API).
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Vulnerabilities {
	const CACHE_TTL = 6 * HOUR_IN_SECONDS;

	/**
	 * Query WPScan only when an administrator configures an API token.
	 * The API token is read from wp-config.php; it is never rendered in the UI.
	 */
	public function check_installed_components() {
		if ( ! defined( 'SCWPG_WPSCAN_API_TOKEN' ) || ! SCWPG_WPSCAN_API_TOKEN ) {
			return new WP_Error( 'scwpg_vulndb_unconfigured', __( 'Vulnerability intelligence is not configured. Define SCWPG_WPSCAN_API_TOKEN in wp-config.php to enable WPScan API lookups.', 'sc-wp-guardian' ) );
		}
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		$results = array();
		$plugins = get_plugins();
		foreach ( $plugins as $file => $plugin ) {
			$slug = dirname( $file );
			if ( '.' === $slug ) {
				$slug = basename( $file, '.php' );
			}
			$data = $this->request( 'plugins/' . rawurlencode( $slug ) );
			if ( ! is_wp_error( $data ) ) {
				$results[] = $this->normalize_result( 'plugin', $slug, $plugin['Version'], $data );
			}
		}
		$themes = wp_get_themes();
		foreach ( $themes as $slug => $theme ) {
			$data = $this->request( 'themes/' . rawurlencode( $slug ) );
			if ( ! is_wp_error( $data ) ) {
				$results[] = $this->normalize_result( 'theme', $slug, $theme->get( 'Version' ), $data );
			}
		}
		$core = $this->request( 'wordpresses/' . rawurlencode( get_bloginfo( 'version' ) ) );
		if ( ! is_wp_error( $core ) ) {
			$results[] = $this->normalize_result( 'wordpress', 'core', get_bloginfo( 'version' ), $core );
		}
		return array( 'checked_at' => current_time( 'mysql', true ), 'provider' => 'WPScan API', 'results' => $results );
	}

	private function normalize_result( $type, $slug, $version, $data ) {
		$payload = isset( $data[ $slug ] ) && is_array( $data[ $slug ] ) ? $data[ $slug ] : $data;
		if ( ! isset( $payload['vulnerabilities'] ) ) {
			foreach ( $data as $candidate ) {
				if ( is_array( $candidate ) && isset( $candidate['vulnerabilities'] ) ) {
					$payload = $candidate;
					break;
				}
			}
		}
		$raw = isset( $payload['vulnerabilities'] ) && is_array( $payload['vulnerabilities'] ) ? $payload['vulnerabilities'] : array();
		$advisories = array();
		$counts = array( 'affected' => 0, 'not_affected' => 0, 'unknown' => 0 );
		foreach ( array_slice( $raw, 0, 100 ) as $advisory ) {
			if ( ! is_array( $advisory ) ) {
				continue;
			}
			$status = self::evaluate_advisory( $version, $advisory );
			++$counts[ $status ];
			$advisories[] = array(
				'title' => isset( $advisory['title'] ) ? sanitize_text_field( $advisory['title'] ) : __( 'Untitled advisory', 'sc-wp-guardian' ),
				'status' => $status,
				'fixed_in' => isset( $advisory['fixed_in'] ) ? sanitize_text_field( $advisory['fixed_in'] ) : '',
				'cve' => isset( $advisory['references']['cve'] ) && is_array( $advisory['references']['cve'] ) ? array_map( 'sanitize_text_field', array_slice( $advisory['references']['cve'], 0, 5 ) ) : array(),
				'references' => isset( $advisory['references']['url'] ) && is_array( $advisory['references']['url'] ) ? array_map( 'esc_url_raw', array_slice( $advisory['references']['url'], 0, 5 ) ) : array(),
			);
		}
		return array(
			'type' => $type,
			'slug' => sanitize_key( $slug ),
			'version' => sanitize_text_field( $version ),
			'advisory_count' => count( $advisories ),
			'counts' => $counts,
			'advisories' => $advisories,
			'provider' => 'WPScan API',
			'checked_at' => current_time( 'mysql', true ),
		);
	}

	/**
	 * Compare a component version only when provider version bounds are explicit.
	 * Unknown or unsupported range syntax is never labelled vulnerable.
	 */
	public static function evaluate_advisory( $installed, $advisory ) {
		$installed = ltrim( (string) $installed, 'vV' );
		if ( '' === $installed || ! is_array( $advisory ) ) {
			return 'unknown';
		}
		$introduced = isset( $advisory['introduced_in'] ) ? ltrim( (string) $advisory['introduced_in'], 'vV' ) : '';
		if ( '' === $introduced && isset( $advisory['vulnerable_at'] ) ) {
			$introduced = ltrim( (string) $advisory['vulnerable_at'], 'vV' );
		}
		$fixed = isset( $advisory['fixed_in'] ) ? ltrim( (string) $advisory['fixed_in'], 'vV' ) : '';
		if ( '' !== $introduced && ! preg_match( '/^[0-9][0-9A-Za-z.+_-]*$/', $introduced ) ) {
			return 'unknown';
		}
		if ( '' !== $fixed && ! preg_match( '/^[0-9][0-9A-Za-z.+_-]*$/', $fixed ) ) {
			return 'unknown';
		}
		if ( '' !== $introduced && version_compare( $installed, $introduced, '<' ) ) {
			return 'not_affected';
		}
		if ( '' !== $introduced && '' !== $fixed ) {
			if ( version_compare( $introduced, $fixed, '>=' ) ) {
				return 'unknown';
			}
			return version_compare( $installed, $fixed, '<' ) ? 'affected' : 'not_affected';
		}
		if ( '' !== $introduced && '' === $fixed ) {
			return version_compare( $installed, $introduced, '>=' ) ? 'affected' : 'not_affected';
		}
		$range = isset( $advisory['vulnerable_versions'] ) ? trim( (string) $advisory['vulnerable_versions'] ) : '';
		if ( preg_match( '/^(<=|<|>=|>|=)\\s*([0-9][0-9A-Za-z.+_-]*)$/', $range, $matches ) ) {
			return version_compare( $installed, $matches[2], $matches[1] ) ? 'affected' : 'not_affected';
		}
		return 'unknown';
	}

	private function request( $endpoint ) {
		$key = 'scwpg_vuln_' . md5( $endpoint );
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return $cached;
		}
		$url = 'https://wpscan.com/api/v3/' . $endpoint;
		$response = wp_remote_get( $url, array(
			'timeout' => 12,
			'redirection' => 2,
			'headers' => array( 'Authorization' => 'Token token=' . SCWPG_WPSCAN_API_TOKEN ),
		) );
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( 200 !== $status ) {
			return new WP_Error( 'scwpg_wpscan_http', sprintf( 'WPScan API returned HTTP %d.', $status ) );
		}
		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $data ) ) {
			return new WP_Error( 'scwpg_wpscan_json', __( 'WPScan API returned an invalid response.', 'sc-wp-guardian' ) );
		}
		set_transient( $key, $data, self::CACHE_TTL );
		return $data;
	}
}
