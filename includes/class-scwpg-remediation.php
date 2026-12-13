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
		$current = get_option( self::OPTION, array() );
		$current = is_array( $current ) ? $current : array();
		if ( false === get_option( self::BACKUP, false ) ) {
			update_option( self::BACKUP, $current, false );
		}
		foreach ( $allowed as $key ) {
			$current[ $key ] = in_array( $key, $controls, true ) ? 1 : 0;
		}
		update_option( self::OPTION, $current, false );
		update_option( SCWPG_Firewall::OPTION, array_merge( array(
			'mode' => 'monitor',
			'login_limit' => 0,
			'disable_xmlrpc' => 0,
			'disable_registration' => 0,
		), $current ), false );
		return $current;
	}

	/** Restore the snapshot captured before the first hardening change. */
	public function rollback() {
		$backup = get_option( self::BACKUP, false );
		if ( false === $backup || ! is_array( $backup ) ) {
			return new WP_Error( 'scwpg_no_rollback', __( 'No saved hardening snapshot is available.', 'sc-wp-guardian' ) );
		}
		update_option( self::OPTION, $backup, false );
		update_option( SCWPG_Firewall::OPTION, array_merge( array(
			'mode' => 'monitor',
			'login_limit' => 0,
			'disable_xmlrpc' => 0,
			'disable_registration' => 0,
		), $backup ), false );
		delete_option( self::BACKUP );
		return true;
	}
}
