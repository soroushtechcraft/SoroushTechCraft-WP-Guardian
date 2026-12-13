<?php
/**
 * Explicitly approved, reversible runtime hardening controls.
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Remediation {
	const OPTION = 'scwpg_hardening_controls';
	const BACKUP = 'scwpg_hardening_rollback';

	/** Apply only reversible WordPress-option/runtime controls. */
	public function apply( $controls ) {
		$allowed = array( 'disable_xmlrpc', 'disable_registration', 'login_limit' );
		$controls = array_values( array_intersect( $allowed, (array) $controls ) );
		$previous = get_option( SCWPG_Firewall::OPTION, array() );
		if ( false === get_option( self::BACKUP, false ) ) {
			update_option( self::BACKUP, is_array( $previous ) ? $previous : array(), false );
		}
		$current = wp_parse_args( is_array( $previous ) ? $previous : array(), array(
			'mode' => 'monitor',
			'login_limit' => 0,
			'disable_xmlrpc' => 0,
			'disable_registration' => 0,
			'rate_limit' => 0,
			'allowlist' => array(),
			'denylist' => array(),
			'trusted_proxies' => array(),
		) );
		foreach ( array( 'login_limit', 'disable_xmlrpc', 'disable_registration' ) as $control ) {
			if ( in_array( $control, $controls, true ) ) {
				$current[ $control ] = 1;
			}
		}
		update_option( SCWPG_Firewall::OPTION, $current, false );
		update_option( self::OPTION, $current, false );
		return $current;
	}

	/** Restore the exact firewall settings captured before the first change. */
	public function rollback() {
		$backup = get_option( self::BACKUP, false );
		if ( false === $backup || ! is_array( $backup ) ) {
			return new WP_Error( 'scwpg_no_rollback', __( 'No saved hardening snapshot is available.', 'sc-wp-guardian' ) );
		}
		update_option( SCWPG_Firewall::OPTION, $backup, false );
		update_option( self::OPTION, $backup, false );
		delete_option( self::BACKUP );
		return true;
	}
}
