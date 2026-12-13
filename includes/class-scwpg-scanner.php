<?php
/**
 * Read-only security health checks.
 *
 * @package SoroushTechCraftWPGuardian
 */

defined( 'ABSPATH' ) || exit;

/**
 * Performs conservative, read-only WordPress security checks.
 */
class SCWPG_Scanner {

	/**
	 * Run all currently supported checks.
	 *
	 * @return array<string,mixed>
	 */
	public function scan() {
		$findings = array();

		$this->check_core_updates( $findings );
		$this->check_component_updates( $findings );
		$this->check_debug_configuration( $findings );
		$this->check_file_editor( $findings );
		$this->check_administrator_accounts( $findings );
		$this->check_uploads_php_execution( $findings );

		$counts = array(
			'critical' => 0,
			'high'     => 0,
			'medium'   => 0,
			'low'      => 0,
			'info'     => 0,
		);

		foreach ( $findings as $finding ) {
			$severity = $finding['severity'];
			if ( isset( $counts[ $severity ] ) ) {
				++$counts[ $severity ];
			}
		}

		return array(
			'scanned_at' => current_time( 'mysql', true ),
			'wordpress'  => get_bloginfo( 'version' ),
			'findings'   => $findings,
			'counts'     => $counts,
		);
	}

	/**
	 * Add a normalized finding.
	 *
	 * @param array $findings Findings by reference.
	 * @param string $id Stable finding identifier.
	 * @param string $severity Severity.
	 * @param string $title Short title.
	 * @param string $detail Evidence and context.
	 * @param string $recommendation Suggested next step.
	 * @return void
	 */
	private function add_finding( &$findings, $id, $severity, $title, $detail, $recommendation ) {
		$findings[] = array(
			'id'             => sanitize_key( $id ),
			'severity'       => $severity,
			'title'          => $title,
			'detail'         => $detail,
			'recommendation' => $recommendation,
		);
	}

	/**
	 * Check whether a core update is available.
	 *
	 * @param array $findings Findings by reference.
	 * @return void
	 */
	private function check_core_updates( &$findings ) {
		require_once ABSPATH . WPINC . '/update.php';
		require_once ABSPATH . 'wp-admin/includes/update.php';

		$updates = get_core_updates( array( 'dismissed' => false ) );
		if ( is_array( $updates ) && ! empty( $updates ) ) {
			foreach ( $updates as $update ) {
				if ( isset( $update->response ) && 'upgrade' === $update->response ) {
					$this->add_finding(
						$findings,
						'core-update-available',
						'high',
						__( 'A WordPress core update is available', 'sc-wp-guardian' ),
						sprintf(
							/* translators: %s: available WordPress version. */
							__( 'The installed version is %1$s; an update to %2$s is offered by WordPress.', 'sc-wp-guardian' ),
							get_bloginfo( 'version' ),
							isset( $update->version ) ? $update->version : __( 'a newer version', 'sc-wp-guardian' )
						),
						__( 'Review the release notes and update through the normal WordPress update process after taking a verified backup.', 'sc-wp-guardian' )
					);
					return;
				}
			}
		}

		if ( false === $updates || null === $updates ) {
			$this->add_finding(
				$findings,
				'core-update-data-unavailable',
				'low',
				__( 'WordPress core update data is unavailable', 'sc-wp-guardian' ),
				__( 'No current core update response is available in the local WordPress update data.', 'sc-wp-guardian' ),
				__( 'Refresh WordPress updates from the Dashboard before treating this check as complete.', 'sc-wp-guardian' )
			);
			return;
		}

		$this->add_finding(
			$findings,
			'core-update-status',
			'info',
			__( 'WordPress core update check completed', 'sc-wp-guardian' ),
			__( 'No pending core upgrade was reported by the WordPress update API.', 'sc-wp-guardian' ),
			__( 'Keep automatic security updates enabled where compatible with your maintenance policy.', 'sc-wp-guardian' )
		);
	}

	/**
	 * Check plugin and theme update transients.
	 *
	 * @param array $findings Findings by reference.
	 * @return void
	 */
	private function check_component_updates( &$findings ) {
		$updates = get_site_transient( 'update_plugins' );
		if ( is_object( $updates ) && ! empty( $updates->response ) ) {
			$count = count( (array) $updates->response );
			$this->add_finding(
				$findings,
				'plugin-updates-available',
				'high',
				__( 'Plugin updates are available', 'sc-wp-guardian' ),
				sprintf(
					/* translators: %d: number of plugin updates. */
					_n( '%d plugin has an available update.', '%d plugins have available updates.', $count, 'sc-wp-guardian' ),
					$count
				),
				__( 'Review changelogs and compatibility, then update from the WordPress dashboard after backing up the site.', 'sc-wp-guardian' )
			);
		}

		$theme_updates = get_site_transient( 'update_themes' );
		if ( is_object( $theme_updates ) && ! empty( $theme_updates->response ) ) {
			$count = count( (array) $theme_updates->response );
			$this->add_finding(
				$findings,
				'theme-updates-available',
				'medium',
				__( 'Theme updates are available', 'sc-wp-guardian' ),
				sprintf(
					/* translators: %d: number of theme updates. */
					_n( '%d theme has an available update.', '%d themes have available updates.', $count, 'sc-wp-guardian' ),
					$count
				),
				__( 'Review the theme changes and test the update on staging when possible.', 'sc-wp-guardian' )
			);
		}

		if ( ( ! is_object( $updates ) || empty( $updates->response ) ) && ( ! is_object( $theme_updates ) || empty( $theme_updates->response ) ) ) {
			$this->add_finding(
				$findings,
				'component-update-status',
				'info',
				__( 'Plugin and theme update check completed', 'sc-wp-guardian' ),
				__( 'No pending plugin or theme updates were present in the local WordPress update data.', 'sc-wp-guardian' ),
				__( 'Continue checking vendor advisories and remove components that are no longer maintained.', 'sc-wp-guardian' )
			);
		}
	}

	/**
	 * Detect risky debug configuration.
	 *
	 * @param array $findings Findings by reference.
	 * @return void
	 */
	private function check_debug_configuration( &$findings ) {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			$display = defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY;
			$severity = $display ? 'high' : 'medium';
			$this->add_finding(
				$findings,
				'debug-enabled',
				$severity,
				__( 'WordPress debugging is enabled', 'sc-wp-guardian' ),
				$display
					? __( 'WP_DEBUG and visible debug output are enabled. Error details may be exposed to visitors.', 'sc-wp-guardian' )
					: __( 'WP_DEBUG is enabled. Confirm that logs are protected and are not publicly accessible.', 'sc-wp-guardian' ),
				__( 'For production, disable public error display. If logging is required, store logs outside the public web root and restrict access.', 'sc-wp-guardian' )
			);
		} else {
			$this->add_finding(
				$findings,
				'debug-disabled',
				'info',
				__( 'WordPress debugging is not enabled', 'sc-wp-guardian' ),
				__( 'WP_DEBUG is not enabled according to the loaded configuration.', 'sc-wp-guardian' ),
				__( 'Enable protected logging temporarily when diagnosing issues, then disable it after troubleshooting.', 'sc-wp-guardian' )
			);
		}
	}

	/**
	 * Detect the built-in theme and plugin file editor.
	 *
	 * @param array $findings Findings by reference.
	 * @return void
	 */
	private function check_file_editor( &$findings ) {
		if ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) {
			$this->add_finding(
				$findings,
				'file-editor-disabled',
				'info',
				__( 'Built-in file editor is disabled', 'sc-wp-guardian' ),
				__( 'DISALLOW_FILE_EDIT is enabled.', 'sc-wp-guardian' ),
				__( 'Keep this restriction unless a documented operational need requires otherwise.', 'sc-wp-guardian' )
			);
			return;
		}

		$this->add_finding(
			$findings,
			'file-editor-enabled',
			'medium',
			__( 'Built-in theme and plugin editor is available', 'sc-wp-guardian' ),
			__( 'DISALLOW_FILE_EDIT is not enabled. An administrator account could edit PHP files from the dashboard.', 'sc-wp-guardian' ),
			__( 'Consider defining DISALLOW_FILE_EDIT as true in wp-config.php after confirming your deployment workflow.', 'sc-wp-guardian' )
		);
	}

	/**
	 * Report the number of administrator accounts as informational context.
	 *
	 * @param array $findings Findings by reference.
	 * @return void
	 */
	private function check_administrator_accounts( &$findings ) {
		$admins = get_users(
			array(
				'role'   => 'administrator',
				'fields' => 'ID',
				'number' => 0,
			)
		);
		$count = count( $admins );

		$this->add_finding(
			$findings,
			'administrator-account-review',
			$count > 3 ? 'medium' : 'info',
			__( 'Administrator account review', 'sc-wp-guardian' ),
			sprintf(
				/* translators: %d: administrator account count. */
				_n( '%d administrator account exists. Review whether it is still required.', '%d administrator accounts exist. Review whether each is still required.', $count, 'sc-wp-guardian' ),
				$count
			),
			__( 'Use individual accounts, strong unique passwords and multi-factor authentication. Remove access only after verifying ownership and business need.', 'sc-wp-guardian' )
		);
	}

	/**
	 * Check whether the uploads directory contains a common Apache deny rule.
	 *
	 * This is a configuration hint, not proof that script execution is blocked.
	 *
	 * @param array $findings Findings by reference.
	 * @return void
	 */
	private function check_uploads_php_execution( &$findings ) {
		$uploads = wp_upload_dir();
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			$this->add_finding(
				$findings,
				'uploads-directory-unavailable',
				'low',
				__( 'Uploads directory could not be inspected', 'sc-wp-guardian' ),
				__( 'WordPress did not return a readable uploads directory path.', 'sc-wp-guardian' ),
				__( 'Verify filesystem permissions and hosting configuration manually.', 'sc-wp-guardian' )
			);
			return;
		}

		$htaccess = trailingslashit( $uploads['basedir'] ) . '.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			$this->add_finding(
				$findings,
				'uploads-execution-rule-not-found',
				'low',
				__( 'No local uploads .htaccess rule was found', 'sc-wp-guardian' ),
				__( 'The scanner did not find an .htaccess file in the uploads directory. This does not establish whether the web server permits script execution.', 'sc-wp-guardian' ),
				__( 'Ask your hosting provider to verify that PHP and other executable scripts cannot run from uploads. Nginx and other servers require server-level rules.', 'sc-wp-guardian' )
			);
			return;
		}

		$this->add_finding(
			$findings,
			'uploads-execution-rule-review',
			'info',
			__( 'Uploads directory has a local .htaccess file', 'sc-wp-guardian' ),
			__( 'A local .htaccess file exists. Its directives and actual server behavior have not been evaluated by this check.', 'sc-wp-guardian' ),
			__( 'Have the effective web-server configuration tested; file presence alone is not proof of protection.', 'sc-wp-guardian' )
		);
	}
}
