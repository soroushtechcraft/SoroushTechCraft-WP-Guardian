<?php
/**
 * Plugin Name: SoroushTechCraft WP Guardian
 * Plugin URI: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian
 * Description: WordPress security monitoring, firewall controls and guided hardening.
 * Version: 0.3.0-beta.1
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Author: SoroushTechCraft
 * Author URI: https://github.com/soroushtechcraft
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: sc-wp-guardian
 * Domain Path: /languages
 */
defined( 'ABSPATH' ) || exit;

define( 'SCWPG_VERSION', '0.3.0-beta.1' );
define( 'SCWPG_FILE', __FILE__ );
define( 'SCWPG_PATH', plugin_dir_path( __FILE__ ) );
define( 'SCWPG_URL', plugin_dir_url( __FILE__ ) );

require_once SCWPG_PATH . 'includes/class-scwpg-scanner.php';
require_once SCWPG_PATH . 'includes/class-scwpg-admin.php';
require_once SCWPG_PATH . 'includes/class-scwpg-integrity.php';
require_once SCWPG_PATH . 'includes/class-scwpg-firewall.php';
require_once SCWPG_PATH . 'includes/class-scwpg-vulnerabilities.php';
require_once SCWPG_PATH . 'includes/class-scwpg-remediation.php';
require_once SCWPG_PATH . 'includes/class-scwpg-security-admin.php';
require_once SCWPG_PATH . 'includes/class-scwpg-malware.php';
require_once SCWPG_PATH . 'includes/class-scwpg-authentication.php';

/** Bootstrap the plugin services. */
function scwpg_bootstrap() {
	$scanner = new SCWPG_Scanner();
	$admin = new SCWPG_Admin( $scanner );
	$admin->register();

	$authentication = new SCWPG_Authentication();
	$authentication->register();

	$firewall = new SCWPG_Firewall();
	$firewall->register();

	$security_admin = new SCWPG_Security_Admin();
	$security_admin->register();
}
add_action( 'plugins_loaded', 'scwpg_bootstrap' );

/** Schedule recurring integrity checks after an administrator creates a baseline. */
function scwpg_schedule_integrity_monitor() {
	if ( ! wp_next_scheduled( 'scwpg_integrity_cron' ) ) {
		wp_schedule_event( time() + 300, 'daily', 'scwpg_integrity_cron' );
	}
}
add_action( 'init', 'scwpg_schedule_integrity_monitor' );

/** Run scheduled integrity comparisons and record detected changes locally. */
function scwpg_run_integrity_monitor() {
	$integrity = new SCWPG_Integrity();
	$result = $integrity->scan();
	if ( is_wp_error( $result ) ) {
		return;
	}
	update_option( 'scwpg_integrity_last_cron', $result, false );
	if ( ! empty( $result['changes'] ) ) {
		$events = get_option( 'scwpg_security_events', array() );
		$events = is_array( $events ) ? $events : array();
		foreach ( array_slice( $result['changes'], 0, 100 ) as $change ) {
			array_unshift( $events, array(
				'time' => current_time( 'mysql', true ),
				'type' => 'integrity_' . sanitize_key( $change['type'] ),
				'detail' => sanitize_text_field( $change['path'] ),
			) );
		}
		update_option( 'scwpg_security_events', array_slice( $events, 0, 200 ), false );
	}
}
add_action( 'scwpg_integrity_cron', 'scwpg_run_integrity_monitor' );

/** Remove the scheduled integrity job when the plugin is deactivated. */
function scwpg_deactivate() {
	wp_clear_scheduled_hook( 'scwpg_integrity_cron' );
}
register_deactivation_hook( SCWPG_FILE, 'scwpg_deactivate' );
