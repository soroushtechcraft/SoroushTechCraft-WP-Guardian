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
		$advisories = isset( $payload['vulnerabilities'] ) && is_array( $payload['vulnerabilities'] ) ? $payload['vulnerabilities'] : array();
		return array(
			'type' => $type,
			'slug' => $slug,
			'version' => $version,
			'advisory_count' => count( $advisories ),
			'advisories' => array_slice( $advisories, 0, 20 ),
			'requires_version_review' => true,
		);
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
