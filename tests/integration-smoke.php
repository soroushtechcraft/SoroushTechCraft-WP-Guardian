<?php
/**
 * Smoke tests executed inside a disposable WordPress installation.
 */
require dirname( __DIR__, 4 ) . '/wp-load.php';

$required = array( 'SCWPG_Scanner', 'SCWPG_Integrity', 'SCWPG_Firewall', 'SCWPG_Vulnerabilities', 'SCWPG_Remediation', 'SCWPG_Security_Admin' );
foreach ( $required as $class ) {
	if ( ! class_exists( $class ) ) {
		fwrite( STDERR, "Missing class: {$class}\n" );
		exit( 1 );
	}
}

$scan = ( new SCWPG_Scanner() )->scan();
if ( ! is_array( $scan ) || empty( $scan['counts'] ) || ! isset( $scan['findings'] ) ) {
	fwrite( STDERR, "Scanner returned an invalid result.\n" );
	exit( 1 );
}

$integrity = new SCWPG_Integrity();
$baseline = $integrity->create_baseline();
if ( empty( $baseline['files'] ) ) {
	fwrite( STDERR, "Integrity baseline is empty.\n" );
	exit( 1 );
}
$comparison = $integrity->scan();
if ( is_wp_error( $comparison ) || ! isset( $comparison['changes'] ) ) {
	fwrite( STDERR, "Integrity comparison failed.\n" );
	exit( 1 );
}

$firewall = new SCWPG_Firewall();
$firewall->register();
$remediation = new SCWPG_Remediation();
$remediation->apply( array( 'login_limit' ) );
if ( empty( $firewall->settings()['login_limit'] ) ) {
	fwrite( STDERR, "Hardening setting was not applied.\n" );
	exit( 1 );
}
if ( is_wp_error( $remediation->rollback() ) ) {
	fwrite( STDERR, "Hardening rollback failed.\n" );
	exit( 1 );
}

echo "WordPress integration smoke tests passed.\n";
