<?php
/**
 * Plugin Name: SoroushTechCraft WP Guardian
 * Plugin URI: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian
 * Description: WordPress security monitoring, firewall controls and guided hardening.
 * Version: 0.2.0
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

define( 'SCWPG_VERSION', '0.2.0' );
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

/** Bootstrap the plugin services. */
function scwpg_bootstrap() {
	$scanner = new SCWPG_Scanner();
	$admin = new SCWPG_Admin( $scanner );
	$admin->register();

	$firewall = new SCWPG_Firewall();
	$firewall->register();

	$security_admin = new SCWPG_Security_Admin();
	$security_admin->register();
}
add_action( 'plugins_loaded', 'scwpg_bootstrap' );
