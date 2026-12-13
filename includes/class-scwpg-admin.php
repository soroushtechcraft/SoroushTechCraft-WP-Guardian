<?php
/**
 * WordPress administration interface.
 *
 * @package SoroushTechCraftWPGuardian
 */

defined( 'ABSPATH' ) || exit;

/**
 * Registers the dashboard and handles manual scans.
 */
class SCWPG_Admin {

	/**
	 * Scanner instance.
	 *
	 * @var SCWPG_Scanner
	 */
	private $scanner;

	/**
	 * Constructor.
	 *
	 * @param SCWPG_Scanner $scanner Scanner service.
	 */
	public function __construct( SCWPG_Scanner $scanner ) {
		$this->scanner = $scanner;
	}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_scwpg_run_scan', array( $this, 'handle_scan' ) );
	}

	/**
	 * Register the dashboard page.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_menu_page(
			__( 'WP Guardian', 'sc-wp-guardian' ),
			__( 'WP Guardian', 'sc-wp-guardian' ),
			'manage_options',
			'sc-wp-guardian',
			array( $this, 'render_page' ),
			'dashicons-shield-alt',
			59
		);
	}

	/**
	 * Enqueue assets only on this plugin page.
	 *
	 * @param string $hook Current admin hook.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( 'toplevel_page_sc-wp-guardian' !== $hook ) {
			return;
		}

		wp_enqueue_style( 'scwpg-admin', SCWPG_URL . 'assets/admin.css', array(), SCWPG_VERSION );
	}

	/**
	 * Process a scan request from an authorized administrator.
	 *
	 * @return void
	 */
	public function handle_scan() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to run this scan.', 'sc-wp-guardian' ), '', array( 'response' => 403 ) );
		}

		check_admin_referer( 'scwpg_run_scan' );

		$result = $this->scanner->scan();
		set_transient( 'scwpg_last_scan_' . get_current_user_id(), $result, DAY_IN_SECONDS );

		wp_safe_redirect( add_query_arg( 'scan', 'complete', admin_url( 'admin.php?page=sc-wp-guardian' ) ) );
		exit;
	}

	/**
	 * Render the dashboard.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$result = get_transient( 'scwpg_last_scan_' . get_current_user_id() );
		?>
		<div class="wrap scwpg-wrap">
			<header class="scwpg-hero">
				<div class="scwpg-brand">
					<span class="scwpg-mark" aria-hidden="true">◆</span>
					<div>
						<p class="scwpg-eyebrow"><?php esc_html_e( 'SOROUSH TECH CRAFT', 'sc-wp-guardian' ); ?></p>
						<h1><?php esc_html_e( 'WP Guardian', 'sc-wp-guardian' ); ?></h1>
						<p><?php esc_html_e( 'Security health. Clear evidence. You stay in control.', 'sc-wp-guardian' ); ?></p>
					</div>
				</div>
				<div class="scwpg-version">v<?php echo esc_html( SCWPG_VERSION ); ?></div>
			</header>

			<section class="scwpg-intro">
				<div>
					<h2><?php esc_html_e( 'Your WordPress security overview', 'sc-wp-guardian' ); ?></h2>
					<p><?php esc_html_e( 'Run a security health scan, then open Protection & Monitoring for firewall controls, file integrity checks, vulnerability intelligence and administrator-approved hardening.', 'sc-wp-guardian' ); ?></p>
				</div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="scwpg_run_scan">
					<?php wp_nonce_field( 'scwpg_run_scan' ); ?>
					<button class="button button-primary scwpg-scan-button" type="submit"><?php esc_html_e( 'Run security scan', 'sc-wp-guardian' ); ?></button>
					<a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=scwpg-protection' ) ); ?>"><?php esc_html_e( 'Protection & Monitoring', 'sc-wp-guardian' ); ?></a>
				</form>
			</section>

			<?php if ( isset( $_GET['scan'] ) && 'complete' === sanitize_key( wp_unslash( $_GET['scan'] ) ) ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Scan completed. Review the findings below.', 'sc-wp-guardian' ); ?></p></div>
			<?php endif; ?>

			<?php if ( is_array( $result ) && isset( $result['counts'], $result['findings'] ) ) : ?>
				<section class="scwpg-stats" aria-label="<?php esc_attr_e( 'Finding counts', 'sc-wp-guardian' ); ?>">
					<?php foreach ( array( 'critical', 'high', 'medium', 'low', 'info' ) as $severity ) : ?>
						<div class="scwpg-stat scwpg-<?php echo esc_attr( $severity ); ?>">
							<span><?php echo esc_html( ucfirst( $severity ) ); ?></span>
							<strong><?php echo esc_html( (string) $result['counts'][ $severity ] ); ?></strong>
						</div>
					<?php endforeach; ?>
				</section>
				<p class="scwpg-scan-meta">
					<?php
					printf(
						/* translators: 1: scan date, 2: WordPress version. */
						esc_html__( 'Last scan: %1$s · WordPress %2$s', 'sc-wp-guardian' ),
						esc_html( $result['scanned_at'] ),
						esc_html( $result['wordpress'] )
					);
					?>
				</p>
				<section class="scwpg-findings">
					<h2><?php esc_html_e( 'Findings and recommendations', 'sc-wp-guardian' ); ?></h2>
					<?php foreach ( $result['findings'] as $finding ) : ?>
						<article class="scwpg-finding">
							<div class="scwpg-finding-heading">
								<h3><?php echo esc_html( $finding['title'] ); ?></h3>
								<span class="scwpg-severity scwpg-severity-<?php echo esc_attr( $finding['severity'] ); ?>"><?php echo esc_html( ucfirst( $finding['severity'] ) ); ?></span>
							</div>
							<p><?php echo esc_html( $finding['detail'] ); ?></p>
							<p class="scwpg-recommendation"><strong><?php esc_html_e( 'Recommendation:', 'sc-wp-guardian' ); ?></strong> <?php echo esc_html( $finding['recommendation'] ); ?></p>
						</article>
					<?php endforeach; ?>
				</section>
			<?php else : ?>
				<section class="scwpg-empty">
					<div class="scwpg-empty-icon" aria-hidden="true">⌁</div>
					<h2><?php esc_html_e( 'No scan has been run yet', 'sc-wp-guardian' ); ?></h2>
					<p><?php esc_html_e( 'Start your first scan to review important WordPress security settings.', 'sc-wp-guardian' ); ?></p>
				</section>
			<?php endif; ?>

			<footer class="scwpg-footer">
				<strong>SoroushTechCraft</strong>
				<a href="https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'GitHub project', 'sc-wp-guardian' ); ?></a>
				<span><?php esc_html_e( 'A security assistant — not a guarantee against compromise.', 'sc-wp-guardian' ); ?></span>
			</footer>
		</div>
		<?php
	}
}
