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
$stored_post = $wpdb->get_var( $wpdb->prepare( 'SELECT post_content FROM ' . $wpdb->posts . ' WHERE ID = %d', $post_id ) );
$direct_match = $wpdb->get_var( $wpdb->prepare( 'SELECT ID FROM ' . $wpdb->posts . ' WHERE ID = %d AND post_content LIKE %s', $post_id, '%eval%' ) );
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
	fwrite( STDERR, 'DB diagnostic post_id=' . $post_id . ' direct_match=' . var_export( $direct_match, true ) . ' content=' . substr( (string) $stored_post, 0, 120 ) . ' db_error=' . $wpdb->last_error . ' scan_records=' . $db_scan['database_records_checked'] . ' findings=' . wp_json_encode( $db_scan['findings'] ) . "\\n" );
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
$patched = SCWPG_Vulnerabilities::evaluate_advisory( '1.2.3', array( 'introduced_in' => '1.2.0', 'fixed_in' => '1.2.3' ) );
$unknown = SCWPG_Vulnerabilities::evaluate_advisory( '1.2.2', array( 'fixed_in' => '1.2.3' ) );
if ( 'affected' !== $affected || 'not_affected' !== $patched || 'unknown' !== $unknown ) {
	fwrite( STDERR, "Version-aware vulnerability assessment test failed.\\n" );
	exit( 1 );
}

if ( ! SCWPG_Authentication::verify_totp( 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '287082', 59 ) || SCWPG_Authentication::verify_totp( 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '000000', 59 ) ) {
	fwrite( STDERR, "TOTP RFC 6238 verification test failed.\\n" );
	exit( 1 );
}

require_once ABSPATH . 'wp-admin/includes/user.php';
$mfa_user_id = wp_insert_user( array( 'user_login' => 'scwpg-mfa-fixture', 'user_pass' => wp_generate_password( 24 ), 'user_email' => 'mfa-fixture@example.test' ) );
$authentication = new SCWPG_Authentication();
$pending_secret = $authentication->begin_enrollment( $mfa_user_id );
if ( is_wp_error( $pending_secret ) || $authentication->pending_secret( $mfa_user_id ) !== $pending_secret ) {
	fwrite( STDERR, "MFA secret encryption/enrollment test failed.\\n" );
	exit( 1 );
}
$decode = array( 'A' => 0, 'B' => 1, 'C' => 2, 'D' => 3, 'E' => 4, 'F' => 5, 'G' => 6, 'H' => 7, 'I' => 8, 'J' => 9, 'K' => 10, 'L' => 11, 'M' => 12, 'N' => 13, 'O' => 14, 'P' => 15, 'Q' => 16, 'R' => 17, 'S' => 18, 'T' => 19, 'U' => 20, 'V' => 21, 'W' => 22, 'X' => 23, 'Y' => 24, 'Z' => 25, '2' => 26, '3' => 27, '4' => 28, '5' => 29, '6' => 30, '7' => 31 );
$bits = '';
foreach ( str_split( $pending_secret ) as $char ) {
	$bits .= str_pad( decbin( $decode[ $char ] ), 5, '0', STR_PAD_LEFT );
}
$binary_key = '';
foreach ( str_split( $bits, 8 ) as $chunk ) {
	if ( 8 === strlen( $chunk ) ) {
		$binary_key .= chr( bindec( $chunk ) );
	}
}
$counter = (int) floor( time() / 30 );
$counter_bytes = pack( 'N*', 0 ) . pack( 'N*', $counter );
$totp_hash = hash_hmac( 'sha1', $counter_bytes, $binary_key, true );
$offset = ord( substr( $totp_hash, -1 ) ) & 0x0F;
$totp_number = ( ( ord( $totp_hash[ $offset ] ) & 0x7F ) << 24 ) | ( ( ord( $totp_hash[ $offset + 1 ] ) & 0xFF ) << 16 ) | ( ( ord( $totp_hash[ $offset + 2 ] ) & 0xFF ) << 8 ) | ( ord( $totp_hash[ $offset + 3 ] ) & 0xFF );
$enrollment_code = str_pad( (string) ( $totp_number % 1000000 ), 6, '0', STR_PAD_LEFT );
$enrollment = $authentication->activate_enrollment( $mfa_user_id, $enrollment_code );
if ( is_wp_error( $enrollment ) || empty( $enrollment['recovery_codes'] ) || 10 !== count( $enrollment['recovery_codes'] ) ) {
	fwrite( STDERR, "MFA activation or recovery-code generation failed.\\n" );
	exit( 1 );
}
if ( is_wp_error( $authentication->disable_mfa( $mfa_user_id, $enrollment['recovery_codes'][0] ) ) || $authentication->active_secret( $mfa_user_id ) ) {
	fwrite( STDERR, "One-time MFA recovery-code disable test failed.\\n" );
	exit( 1 );
}
wp_delete_user( $mfa_user_id );

define( 'WP_LOGIN', true );
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST['cf-turnstile-response'] = 'test-token';
$mock_turnstile_success = true;
$mock_turnstile = function ( $preempt, $args, $url ) use ( &$mock_turnstile_success ) {
	if ( false !== strpos( $url, 'challenges.cloudflare.com/turnstile/v0/siteverify' ) ) {
		return array( 'headers' => array(), 'body' => wp_json_encode( array( 'success' => $mock_turnstile_success ) ), 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array(), 'filename' => null );
	}
	return $preempt;
};
add_filter( 'pre_http_request', $mock_turnstile, 10, 3 );
if ( is_wp_error( $authentication->verify_turnstile_before_auth( null, 'test-user', 'password' ) ) ) {
	fwrite( STDERR, "Turnstile valid-response test failed.\\n" );
	exit( 1 );
}
$mock_turnstile_success = false;
if ( ! is_wp_error( $authentication->verify_turnstile_before_auth( null, 'test-user', 'password' ) ) ) {
	fwrite( STDERR, "Turnstile fail-closed test failed.\\n" );
	exit( 1 );
}
remove_filter( 'pre_http_request', $mock_turnstile, 10 );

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
