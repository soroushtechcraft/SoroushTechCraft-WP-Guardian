<?php
/**
 * Plugin Name: SoroushTechCraft WP Guardian
 * Plugin URI: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian
 * Description: A transparent, consent-first security health scanner and hardening assistant for WordPress.
 * Version: 0.1.0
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

define( 'SCWPG_VERSION', '0.1.0' );
define( 'SCWPG_FILE', __FILE__ );
define( 'SCWPG_PATH', plugin_dir_path( __FILE__ ) );
define( 'SCWPG_URL', plugin_dir_url( __FILE__ ) );

require_once SCWPG_PATH . 'includes/class-scwpg-scanner.php';
require_once SCWPG_PATH . 'includes/class-scwpg-admin.php';

/**
 * Bootstrap the plugin.
 *
 * @return void
 */
function scwpg_bootstrap() {
	$scanner = new SCWPG_Scanner();
	$admin   = new SCWPG_Admin( $scanner );
	$admin->register();
}
add_action( 'plugins_loaded', 'scwpg_bootstrap' );
