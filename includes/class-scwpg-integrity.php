<?php
/**
 * File integrity baseline and comparison.
 *
 * @package SoroushTechCraftWPGuardian
 */
defined( 'ABSPATH' ) || exit;

class SCWPG_Integrity {
	const OPTION = 'scwpg_integrity_baseline';
	const MAX_FILES = 12000;
	const MAX_FILE_BYTES = 5242880;

	/** Build a bounded baseline for core, plugins and themes. */
	public function create_baseline() {
		$roots = array(
			'core'    => array( ABSPATH . WPINC, ABSPATH . 'wp-admin' ),
			'plugins' => array( WP_PLUGIN_DIR ),
			'themes'  => array( get_theme_root() ),
		);
		$map = array();
		$this->walk_root_files( ABSPATH, $map );
		foreach ( $roots as $type => $paths ) {
			foreach ( $paths as $root ) {
				$this->walk( $root, $type, $map );
				if ( count( $map ) >= self::MAX_FILES ) {
					break 2;
				}
			}
		}
		$baseline = array(
			'created_at' => current_time( 'mysql', true ),
			'files'      => $map,
			'count'      => count( $map ),
			'truncated'  => count( $map ) >= self::MAX_FILES,
		);
		update_option( self::OPTION, $baseline, false );
		return $baseline;
	}

	/** Compare official WordPress core checksums with local core files. */
	public function verify_core_checksums() {
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$version = get_bloginfo( 'version' );
		$checksums = get_core_checksums( $version, get_locale() );
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			return new WP_Error( 'scwpg_core_checksum_unavailable', __( 'Official WordPress core checksums could not be retrieved.', 'sc-wp-guardian' ) );
		}
		$issues = array();
		foreach ( $checksums as $relative => $expected ) {
			$path = ABSPATH . ltrim( $relative, '/\\\\' );
			if ( ! is_file( $path ) ) {
				$issues[] = array( 'type' => 'missing', 'file' => $relative );
				continue;
			}
			$actual = @md5_file( $path );
			if ( ! is_string( $actual ) || ! hash_equals( strtolower( $expected ), strtolower( $actual ) ) ) {
				$issues[] = array( 'type' => 'modified', 'file' => $relative );
			}
		}
		return array( 'version' => $version, 'checked' => count( $checksums ), 'issues' => $issues, 'checked_at' => current_time( 'mysql', true ) );
	}

	/** Compare current files with the saved baseline. */
	public function scan() {
		$baseline = get_option( self::OPTION );
		if ( ! is_array( $baseline ) || empty( $baseline['files'] ) ) {
			return new WP_Error( 'scwpg_no_baseline', __( 'Create an integrity baseline before scanning changes.', 'sc-wp-guardian' ) );
		}
		$current = array();
		$this->walk_root_files( ABSPATH, $current );
		$roots = array( ABSPATH . WPINC, ABSPATH . 'wp-admin', WP_PLUGIN_DIR, get_theme_root() );
		foreach ( $roots as $root ) {
			$this->walk( $root, 'file', $current );
			if ( count( $current ) >= self::MAX_FILES ) {
				break;
			}
		}
		$changed = array();
		foreach ( $current as $path => $hash ) {
			if ( ! isset( $baseline['files'][ $path ] ) ) {
				$changed[] = array( 'type' => 'added', 'path' => $path );
			} elseif ( ! hash_equals( $baseline['files'][ $path ], $hash ) ) {
				$changed[] = array( 'type' => 'modified', 'path' => $path );
			}
		}
		foreach ( $baseline['files'] as $path => $hash ) {
			if ( ! isset( $current[ $path ] ) ) {
				$changed[] = array( 'type' => 'missing', 'path' => $path );
			}
		}
		return array(
			'scanned_at' => current_time( 'mysql', true ),
			'baseline_at' => isset( $baseline['created_at'] ) ? $baseline['created_at'] : '',
			'checked' => count( $current ),
			'changes' => array_slice( $changed, 0, 500 ),
			'truncated' => count( $current ) >= self::MAX_FILES || count( $changed ) > 500,
		);
	}

	private function walk_root_files( $root, &$map ) {
		$items = @scandir( $root );
		if ( ! is_array( $items ) ) {
			return;
		}
		foreach ( $items as $item ) {
			if ( '.' === $item || '..' === $item || in_array( $item, array( 'wp-admin', 'wp-includes', 'wp-content' ), true ) ) {
				continue;
			}
			$path = trailingslashit( $root ) . $item;
			if ( ! is_file( $path ) || is_link( $path ) || filesize( $path ) > self::MAX_FILE_BYTES ) {
				continue;
			}
			$hash = @hash_file( 'sha256', $path );
			if ( is_string( $hash ) ) {
				$map[ wp_normalize_path( $path ) ] = $hash;
			}
		}
	}

	private function walk( $root, $type, &$map ) {
		if ( ! is_dir( $root ) || ! is_readable( $root ) ) {
			return;
		}
		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY
			);
			foreach ( $iterator as $file ) {
				if ( count( $map ) >= self::MAX_FILES ) {
					return;
				}
				if ( ! $file->isFile() || $file->isLink() || $file->getSize() > self::MAX_FILE_BYTES ) {
					continue;
				}
				$path = wp_normalize_path( $file->getPathname() );
				if ( false !== strpos( $path, '/cache/' ) || false !== strpos( $path, '/uploads/' ) || false !== strpos( $path, '/node_modules/' ) ) {
					continue;
				}
				$hash = @hash_file( 'sha256', $path );
				if ( is_string( $hash ) ) {
					$map[ $path ] = $hash;
				}
			}
		} catch ( Exception $exception ) {
			// A partial baseline is explicitly marked by the caller's file cap.
		}
	}
}
