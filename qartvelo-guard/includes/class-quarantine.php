<?php
/**
 * Quarantine storage for held and suspicious files.
 *
 * @package WPCyberSecurity
 */

namespace WPCyberSecurity;

defined( 'ABSPATH' ) || exit;

/**
 * Held files are stored as <data>/quarantine/YYYY/MM/<random>.gz with mode
 * 0600: gzip-compressed, so what lies in the quarantine folder is compressed
 * data, never a script or any other file a server could run or serve as it
 * was. The early guard stores the uploads it holds the same way
 * (<data>/quarantine/guard/YYYY/MM/<sha256>.gz).
 *
 * Every read goes through this class (read_path(), to_temp(), read(),
 * stream(), restore(), sha256()), which decompresses on the fly. Copies kept
 * by versions before 1.2.1 (<random>.bin, uncompressed) are still read as
 * they are, and compress_legacy() converts them.
 */
class Quarantine {

	/** Extension of a compressed held copy. */
	const EXT = '.gz';

	/** Extension of an uncompressed held copy written before 1.2.1. */
	const LEGACY_EXT = '.bin';

	/** Cron event that converts held copies of versions before 1.2.1. */
	const CRON_HOOK = 'wpcybersec_compress_quarantine';

	/** Copies converted per compress_legacy() run. */
	const LEGACY_BATCH = 50;

	/** Read and write chunk size. */
	const CHUNK = 1048576;

	/**
	 * Compresses a file into quarantine. The original is deleted afterwards
	 * when $move is true.
	 *
	 * @param string $src  Absolute source path.
	 * @param bool   $move True to move (the source disappears), false to copy.
	 * @return array|\WP_Error { quarantine_path, sha256, size }
	 */
	public function hold( $src, $move = true ) {
		if ( ! is_file( $src ) || ! is_readable( $src ) ) {
			/* translators: %s: file path */
			return new \WP_Error( 'wpcybersec_q_missing', sprintf( __( 'File not found: %s', 'qartvelo-guard' ), $src ) );
		}
		$storage = wpcybersec()->storage;
		$ensured = $storage->ensure();
		if ( is_wp_error( $ensured ) ) {
			return $ensured;
		}

		$dir = $storage->quarantine_dir() . '/' . gmdate( 'Y/m' );
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new \WP_Error( 'wpcybersec_q_dir', __( 'Could not create the quarantine folder.', 'qartvelo-guard' ) );
		}

		$sha256 = (string) hash_file( 'sha256', $src );
		$size   = (int) filesize( $src );
		$dest   = $dir . '/' . strtolower( wp_generate_password( 24, false ) ) . self::EXT;

		if ( ! self::compress( $src, $dest, $sha256 ) ) {
			/* translators: %s: file path */
			return new \WP_Error( 'wpcybersec_q_write', sprintf( __( 'Could not move %s into quarantine. Check file permissions.', 'qartvelo-guard' ), $src ) );
		}
		if ( $move && ! Fs::delete( $src ) ) {
			// A move never ends with two copies: the original stays and nothing is held.
			Fs::delete( $dest );
			/* translators: %s: file path */
			return new \WP_Error( 'wpcybersec_q_write', sprintf( __( 'Could not move %s into quarantine. Check file permissions.', 'qartvelo-guard' ), $src ) );
		}

		return array(
			'quarantine_path' => wp_normalize_path( $dest ),
			'sha256'          => $sha256,
			'size'            => $size,
		);
	}

	/**
	 * Writes $src gzip-compressed to $dest: first under a temporary name in
	 * the same folder, then checked (the decompressed copy must have $sha256)
	 * and renamed, so a half-written copy is never taken for a held file.
	 *
	 * @param string $src    Source file.
	 * @param string $dest   Target (.gz).
	 * @param string $sha256 SHA-256 of the source.
	 * @return bool
	 */
	public static function compress( $src, $dest, $sha256 ) {
		if ( ! function_exists( 'gzopen' ) ) {
			return false;
		}
		$part = $dest . '.' . strtolower( wp_generate_password( 8, false ) ) . '.part';
		// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- streams a local file through zlib in chunks; WP_Filesystem has no streaming or compressing write.
		$in  = @fopen( $src, 'rb' );
		$out = $in ? @gzopen( $part, 'wb6' ) : false;
		$ok  = $in && $out;
		while ( $ok && ! feof( $in ) ) {
			$chunk = fread( $in, self::CHUNK );
			if ( false === $chunk ) {
				$ok = false;
				break;
			}
			if ( '' !== $chunk && gzwrite( $out, $chunk ) !== strlen( $chunk ) ) {
				$ok = false;
			}
		}
		if ( $in ) {
			fclose( $in );
		}
		if ( $out ) {
			$ok = gzclose( $out ) && $ok;
		}
		// phpcs:enable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		$ok = $ok && hash_equals( (string) $sha256, (string) @hash_file( 'sha256', 'compress.zlib://' . $part ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$ok = $ok && Fs::replace( $part, $dest );
		if ( ! $ok ) {
			Fs::delete( $part );
			return false;
		}
		Fs::chmod( $dest, 0600 );
		return true;
	}

	/**
	 * Path to open for reading the original bytes of a held copy: a
	 * compress.zlib:// stream for a compressed copy, the file itself for one
	 * written before 1.2.1.
	 *
	 * @param string $path Stored path.
	 * @return string
	 */
	public static function read_path( $path ) {
		$path = (string) $path;
		return self::is_compressed( $path ) ? 'compress.zlib://' . $path : $path;
	}

	/**
	 * @param string $path Stored path.
	 * @return bool Whether the held copy is gzip-compressed (every copy since 1.2.1).
	 */
	public static function is_compressed( $path ) {
		return self::EXT === substr( (string) $path, -strlen( self::EXT ) );
	}

	/**
	 * SHA-256 of the original bytes of a held copy.
	 *
	 * @param array $item Item row.
	 * @return string '' when it cannot be read.
	 */
	public function sha256( array $item ) {
		$src = $this->safe_path( $item );
		if ( is_wp_error( $src ) ) {
			return '';
		}
		return (string) @hash_file( 'sha256', self::read_path( $src ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}

	/**
	 * Decompresses a held copy to $dest (a new file: an existing one is never
	 * overwritten), through a temporary name in the same folder.
	 *
	 * @param string $src  Stored path.
	 * @param string $dest Target.
	 * @return bool
	 */
	private static function expand( $src, $dest ) {
		$part = $dest . '.' . strtolower( wp_generate_password( 8, false ) ) . '.part';
		// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- streams a local file out of zlib in chunks; WP_Filesystem has no streaming read.
		$in  = @fopen( self::read_path( $src ), 'rb' );
		$out = $in ? @fopen( $part, 'xb' ) : false;
		$ok  = $in && $out;
		while ( $ok && ! feof( $in ) ) {
			$chunk = fread( $in, self::CHUNK );
			if ( false === $chunk || ( '' !== $chunk && fwrite( $out, $chunk ) !== strlen( $chunk ) ) ) {
				$ok = false;
			}
		}
		if ( $in ) {
			fclose( $in );
		}
		if ( $out ) {
			$ok = fclose( $out ) && $ok;
		}
		// phpcs:enable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( $ok && ! @file_exists( $dest ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$ok = Fs::rename( $part, $dest );
		} else {
			$ok = false;
		}
		if ( ! $ok ) {
			Fs::delete( $part );
		}
		return $ok;
	}

	/**
	 * Moves an item's quarantined copy back to its original path.
	 *
	 * @param array $item Item row (needs quarantine_path and original_path).
	 * @return true|\WP_Error
	 */
	public function restore( array $item ) {
		$src = $this->safe_path( $item );
		if ( is_wp_error( $src ) ) {
			return $src;
		}
		$dest = wp_normalize_path( (string) $item['original_path'] );
		if ( '' === $dest ) {
			return new \WP_Error( 'wpcybersec_q_target', __( 'This item has no original location to restore to.', 'qartvelo-guard' ) );
		}
		// Same rule as Decisions::live_path(): only inside the scanned folders,
		// never inside the data folder (the row is data, not a trusted path).
		$scope = file_exists( $dest ) ? $dest : dirname( $dest );
		if ( ! Paths::in_scope( $scope ) || Storage::is_within( $dest, wpcybersec()->storage->data_dir() ) ) {
			return new \WP_Error( 'wpcybersec_q_target', __( 'Refusing to restore a file outside the scanned folders.', 'qartvelo-guard' ) );
		}
		// Nothing is written into wp-admin, wp-includes or the plugin's own
		// folder: an official file comes back with a reinstall (of WordPress
		// core, or of this plugin), any other file is put back by hand.
		// When the same file is already there again, nothing is written: the
		// held copy is removed below and the restore counts as done.
		if ( Paths::in_core_dir( $dest ) && ! file_exists( $dest ) ) {
			return self::core_refusal();
		}
		if ( file_exists( $dest ) ) {
			if ( $item['sha256'] && hash_file( 'sha256', $dest ) === $item['sha256'] ) {
				$this->purge( $item );
				return true;
			}
			/* translators: %s: file path */
			return new \WP_Error( 'wpcybersec_q_exists', sprintf( __( 'A different file already exists at %s. Move it away first.', 'qartvelo-guard' ), $dest ) );
		}
		if ( ! is_dir( dirname( $dest ) ) && ! wp_mkdir_p( dirname( $dest ) ) ) {
			return new \WP_Error( 'wpcybersec_q_dir', __( 'Could not recreate the original folder.', 'qartvelo-guard' ) );
		}
		if ( self::is_compressed( $src ) ) {
			// Decompressed into place, then the held copy is deleted. A copy that
			// cannot be deleted stays behind, but the file is back where it belongs.
			$ok = self::expand( $src, $dest );
			if ( $ok ) {
				Fs::delete( $src );
			}
		} else {
			// A copy from before 1.2.1: rename, or copy and delete across disks.
			$ok = @Fs::direct()->move( $src, $dest, false ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		if ( ! $ok ) {
			return new \WP_Error( 'wpcybersec_q_restore', __( 'Could not restore the file. Check file permissions.', 'qartvelo-guard' ) );
		}
		Fs::chmod( $dest, 0644 );
		return true;
	}

	/**
	 * Why a held file is not put back into wp-admin, wp-includes or the plugin's own folder, and what to
	 * do instead. One sentence for restore() and for Decisions::apply(), which
	 * refuses approve, mark safe and restore for such an item before it gets here.
	 *
	 * @return \WP_Error Code wpcybersec_q_core.
	 */
	public static function core_refusal() {
		return new \WP_Error( 'wpcybersec_q_core', __( 'This file was in wp-admin, wp-includes or the Qartvelo Guard folder, and Qartvelo Guard does not write into those folders. A WordPress file comes back when you reinstall WordPress core, a file of this plugin when you install the plugin again. Any other file: download it from quarantine and put it back yourself.', 'qartvelo-guard' ) );
	}

	/**
	 * Copies the quarantined file to a temp file (for importing approved uploads).
	 *
	 * @param array $item Item row.
	 * @return string|\WP_Error Temp file path. Caller deletes it.
	 */
	public function to_temp( array $item ) {
		$src = $this->safe_path( $item );
		if ( is_wp_error( $src ) ) {
			return $src;
		}
		if ( ! function_exists( 'wp_tempnam' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$tmp = wp_tempnam( basename( (string) $item['path'] ) );
		// wp_tempnam() creates the file empty; expand() never overwrites one.
		if ( $tmp ) {
			Fs::delete( $tmp );
		}
		if ( ! $tmp || ! self::expand( $src, $tmp ) ) {
			return new \WP_Error( 'wpcybersec_q_temp', __( 'Could not copy the held file to a temporary location.', 'qartvelo-guard' ) );
		}
		return $tmp;
	}

	/**
	 * Reads the quarantined copy (for the changes view). Unlike to_temp() no
	 * copy is written anywhere, so held configuration files never land in the
	 * system temp folder.
	 *
	 * @param array $item      Item row.
	 * @param int   $max_bytes Larger copies are refused.
	 * @return string|\WP_Error Content.
	 */
	public function read( array $item, $max_bytes ) {
		$src = $this->safe_path( $item );
		if ( is_wp_error( $src ) ) {
			return $src;
		}
		// One byte more than allowed is read, which tells a copy that is too large
		// (the size on disk is the compressed size).
		$content = @file_get_contents( self::read_path( $src ), false, null, 0, (int) $max_bytes + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
		if ( ! is_string( $content ) ) {
			return new \WP_Error( 'wpcybersec_q_read', __( 'The held copy could not be read. Check file permissions.', 'qartvelo-guard' ) );
		}
		if ( strlen( $content ) > (int) $max_bytes ) {
			return new \WP_Error( 'wpcybersec_q_large', __( 'The held copy is too large to show here.', 'qartvelo-guard' ) );
		}
		return $content;
	}

	/**
	 * Deletes an item's quarantined copy.
	 *
	 * @param array $item Item row.
	 * @return bool
	 */
	public function purge( array $item ) {
		$src = $this->safe_path( $item );
		if ( is_wp_error( $src ) ) {
			return false;
		}
		return Fs::delete( $src );
	}

	/**
	 * @param array $item Item row.
	 * @return bool
	 */
	public function exists( array $item ) {
		return ! is_wp_error( $this->safe_path( $item ) );
	}

	/**
	 * Sends the quarantined file as a download and exits.
	 *
	 * @param array $item Item row.
	 */
	public function stream( array $item ) {
		$src = $this->safe_path( $item );
		if ( is_wp_error( $src ) ) {
			wp_die( esc_html( $src->get_error_message() ) );
		}
		$name = sanitize_file_name( basename( (string) $item['path'] ) ) . '.quarantined';
		nocache_headers();
		header( 'Content-Type: application/octet-stream' );
		header( 'Content-Disposition: attachment; filename="' . $name . '"' );
		if ( ! self::is_compressed( $src ) ) {
			header( 'Content-Length: ' . filesize( $src ) );
		}
		header( 'X-Content-Type-Options: nosniff' );
		readfile( self::read_path( $src ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- streams the original bytes of the held file (decompressed) as an application/octet-stream attachment (nosniff); a binary download, never rendered as HTML.
		exit;
	}

	/**
	 * Cron handler: one batch of compress_legacy(), then the next batch a
	 * minute later while full batches are converted.
	 */
	public function run_compress_legacy() {
		if ( $this->compress_legacy() >= self::LEGACY_BATCH ) {
			Network::schedule_single( time() + MINUTE_IN_SECONDS, self::CRON_HOOK );
		}
	}

	/**
	 * Compresses held copies that versions before 1.2.1 kept uncompressed
	 * (.bin), a batch per call (after the update to 1.2.1, then with the
	 * daily maintenance, which also sweeps leftover .part files). Each copy is checked after compression (same SHA-256 as the
	 * uncompressed file) before its rows point at it and the old file is
	 * deleted. Copies of the early guard that are not imported yet are
	 * converted once they are.
	 *
	 * @return int Copies converted.
	 */
	public function compress_legacy() {
		global $wpdb;
		$storage = wpcybersec()->storage;
		$qdir    = $storage->quarantine_dir();
		$table   = Store::table( 'items' );
		$like    = '%' . $wpdb->esc_like( self::LEGACY_EXT );
		self::sweep_parts( $qdir );
		$done = 0;
		$last = 0;
		$seen = array();
		// Walked by id, so rows that cannot be converted (file gone, outside the
		// folder) never keep the copies behind them waiting.
		do {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own table; no WordPress API covers it.
			$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, quarantine_path FROM %i WHERE id > %d AND quarantine_path LIKE %s ORDER BY id ASC LIMIT 200', $table, $last, $like ), ARRAY_A );
			$rows = is_array( $rows ) ? $rows : array();
			foreach ( $rows as $row ) {
				$last = (int) $row['id'];
				$path = wp_normalize_path( (string) $row['quarantine_path'] );
				if ( isset( $seen[ $path ] ) ) {
					continue;
				}
				$seen[ $path ] = true;
				if ( ! Storage::is_within( $path, $qdir ) || ! is_file( $path ) || is_link( $path ) ) {
					continue;
				}
				$dest = substr( $path, 0, -strlen( self::LEGACY_EXT ) ) . self::EXT;
				if ( @file_exists( $dest ) || ! self::compress( $path, $dest, (string) hash_file( 'sha256', $path ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
					continue;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin's own table; no WordPress API covers it.
				$updated = $wpdb->update( $table, array( 'quarantine_path' => $dest ), array( 'quarantine_path' => $row['quarantine_path'] ), array( '%s' ), array( '%s' ) );
				if ( false === $updated ) {
					Fs::delete( $dest );
					continue;
				}
				Fs::delete( $path );
				if ( ++$done >= self::LEGACY_BATCH ) {
					return $done;
				}
			}
		} while ( 200 === count( $rows ) );
		return $done;
	}

	/**
	 * Deletes temporary .part files older than a day that an interrupted
	 * request left in the quarantine folder (the early guard's folder is swept
	 * by Guard_Manager).
	 *
	 * @param string $qdir Quarantine folder.
	 */
	private static function sweep_parts( $qdir ) {
		$list = @glob( $qdir . '/*/*/*.part', GLOB_NOSORT ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! is_array( $list ) ) {
			return;
		}
		$cutoff = time() - DAY_IN_SECONDS;
		foreach ( array_slice( $list, 0, 1000 ) as $path ) {
			$mtime = @filemtime( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( false !== $mtime && $mtime < $cutoff ) {
				Fs::delete( $path );
			}
		}
	}

	/**
	 * Validates that the stored quarantine path really is inside the quarantine folder.
	 *
	 * @param array $item Item row.
	 * @return string|\WP_Error
	 */
	private function safe_path( array $item ) {
		$path = isset( $item['quarantine_path'] ) ? (string) $item['quarantine_path'] : '';
		if ( '' === $path || ! is_file( $path ) ) {
			return new \WP_Error( 'wpcybersec_q_none', __( 'The quarantined copy no longer exists.', 'qartvelo-guard' ) );
		}
		if ( ! Storage::is_within( $path, wpcybersec()->storage->quarantine_dir() ) ) {
			return new \WP_Error( 'wpcybersec_q_path', __( 'Refusing to touch a file outside the quarantine folder.', 'qartvelo-guard' ) );
		}
		return $path;
	}
}
