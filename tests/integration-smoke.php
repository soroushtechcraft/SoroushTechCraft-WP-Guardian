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

$probe = __DIR__ . '/.scwpg-integrity-probe.tmp';
file_put_contents( $probe, 'baseline-content' );
$integrity = new SCWPG_Integrity();
$baseline = $integrity->create_baseline();
if ( empty( $baseline['files'] ) ) {
	fwrite( STDERR, "Integrity baseline is empty.\n" );
	unlink( $probe );
	exit( 1 );
}
file_put_contents( $probe, 'changed-content' );
$comparison = $integrity->scan();
$detected = false;
if ( ! is_wp_error( $comparison ) && isset( $comparison['changes'] ) ) {
	foreach ( $comparison['changes'] as $change ) {
		if ( 'modified' === $change['type'] && wp_normalize_path( $probe ) === $change['path'] ) {
			$detected = true;
			break;
		}
	}
}
unlink( $probe );
if ( ! $detected ) {
	fwrite( STDERR, "Integrity monitor did not detect the modified test file.\n" );
	exit( 1 );
}

$test_plugin_dir = WP_PLUGIN_DIR . '/scwpg-malware-fixture';
wp_mkdir_p( $test_plugin_dir );
$test_malware_file = $test_plugin_dir . '/fixture.php';
file_put_contents( $test_malware_file, '<?php eval(base64_decode(\'ZXZpbA==\'));' );
$malware = new SCWPG_Malware();
$malware_result = $malware->scan();
$malware_detected = false;
foreach ( $malware_result['findings'] as $finding ) {
	if ( $test_malware_file === $finding['path'] && in_array( 'obfuscated-base64-execution', $finding['signals'], true ) ) {
		$malware_detected = true;
		break;
	}
}
unlink( $test_malware_file );
rmdir( $test_plugin_dir );
if ( ! $malware_detected ) {
	fwrite( STDERR, "Malware heuristic did not detect the controlled test fixture.\\n" );
	exit( 1 );
}
$post_id = wp_insert_post( array( 'post_title' => 'WP Guardian malware fixture', 'post_content' => '<?php eval(base64_decode(\'YQ==\'));', 'post_status' => 'draft' ) );
$db_scan = $malware->scan();
$db_detected = false;
foreach ( $db_scan['findings'] as $finding ) {
	if ( 'database' === $finding['component'] && 'wp_posts #' . $post_id . ' (post)' === $finding['relative_path'] ) {
		$db_detected = true;
		break;
	}
}
wp_delete_post( $post_id, true );
if ( ! $db_detected ) {
	fwrite( STDERR, "Malware heuristic did not inspect the controlled database fixture.\\n" );
	exit( 1 );
}
$quarantine_dir = WP_PLUGIN_DIR . '/scwpg-quarantine-fixture';
wp_mkdir_p( $quarantine_dir );
$quarantine_file = $quarantine_dir . '/suspicious.php';
file_put_contents( $quarantine_file, '<?php echo \'quarantine fixture\';' );
$_SERVER['DOCUMENT_ROOT'] = ABSPATH;
$quarantine_hash = hash_file( 'sha256', $quarantine_file );
$quarantine_result = $malware->quarantine( $quarantine_file, $quarantine_hash );
if ( is_wp_error( $quarantine_result ) || file_exists( $quarantine_file ) ) {
	fwrite( STDERR, "Quarantine did not safely move the test file.\\n" );
	exit( 1 );
}
$restore_result = $malware->restore( $quarantine_result['id'] );
if ( is_wp_error( $restore_result ) || ! is_file( $quarantine_file ) || ! hash_equals( $quarantine_hash, hash_file( 'sha256', $quarantine_file ) ) ) {
	fwrite( STDERR, "Quarantine restore or hash verification failed.\\n" );
	exit( 1 );
}
unlink( $quarantine_file );
rmdir( $quarantine_dir );
$quarantine_result = $malware->quarantine( WP_PLUGIN_DIR . '/missing.php', str_repeat( '0', 64 ) );
if ( ! is_wp_error( $quarantine_result ) ) {
	fwrite( STDERR, "Quarantine accepted an invalid target.\\n" );
	exit( 1 );
}

$affected = SCWPG_Vulnerabilities::evaluate_advisory( '1.2.2', array( 'introduced_in' => '1.2.0', 'fixed_in' => '1.2.3' ) );
$patched = SCWPG_Vulnerabilities::evaluate_advisory( '1.2.3', array( 'fixed_in' => '1.2.3' ) );
$unknown = SCWPG_Vulnerabilities::evaluate_advisory( '1.2.2', array( 'fixed_in' => '1.2.3' ) );
if ( 'affected' !== $affected || 'not_affected' !== $patched || 'unknown' !== $unknown ) {
	fwrite( STDERR, "Version-aware vulnerability assessment test failed.\\n" );
	exit( 1 );
}

if ( ! SCWPG_Authentication::verify_totp( 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '287082', 59 ) || SCWPG_Authentication::verify_totp( 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '000000', 59 ) ) {
	fwrite( STDERR, "TOTP RFC 6238 verification test failed.\\n" );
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
if ( is_wp_error( $remediation->rollback() ) || ! empty( $firewall->settings()['login_limit'] ) ) {
	fwrite( STDERR, "Hardening rollback did not restore the previous settings.\n" );
	exit( 1 );
}

echo "WordPress integration smoke tests passed.\n";
