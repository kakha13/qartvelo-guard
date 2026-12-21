<?php
/**
 * Reads and writes the early guard's config file.
 *
 * @package WPCyberSecurity
 */

namespace WPCyberSecurity;

defined( 'ABSPATH' ) || exit;

/**
 * The guard (guard/guard.php) runs through auto_prepend_file before WordPress
 * loads, so it cannot read options. It reads <data>/guard/config-<random>.json
 * instead, a plain data file that is parsed and never run:
 *
 *   {
 *     "enabled": true,
 *     "action": "block",
 *     "quarantine_dir": "/abs/data/quarantine/guard",
 *     "spool_file": "/abs/data/spool/guard-<random>.jsonl",
 *     "allow_file": "/abs/data/guard/allow-<random>.json",
 *     "exempt": [ "/wp-admin/async-upload.php" ],
 *     "max_bytes": 104857600,
 *     "message": "Upload held for administrator approval."
 *   }
 *
 * Versions before 1.2.2 kept both files as PHP (config.php, allow.php). They
 * are no longer read or written: Guard_Manager::maintain() writes the data
 * files and removes the old ones.
 *
 * Works without the plugin being booted (used by the deactivation hook).
 */
class Guard_Config {

	/** Files of versions before 1.2.2. */
	const LEGACY_FILES = array( 'config.php', 'allow.php' );

	/**
	 * @return string
	 */
	public static function file() {
		return ( new Storage() )->guard_dir() . '/config-' . Storage::name_token() . '.json';
	}

	/**
	 * @return string
	 */
	public static function allow_file() {
		return ( new Storage() )->guard_dir() . '/allow-' . Storage::name_token() . '.json';
	}

	/**
	 * @return array Empty array when no config exists.
	 */
	public static function read() {
		$file = self::file();
		if ( ! is_readable( $file ) ) {
			return array();
		}
		$config = json_decode( (string) @file_get_contents( $file ), true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file; WP_Filesystem may ask for FTP credentials, which a scan or cron run cannot answer.
		return is_array( $config ) ? $config : array();
	}

	/**
	 * @param array $config Full config array.
	 * @return bool
	 */
	public static function write( array $config ) {
		( new Storage() )->ensure();
		return self::write_data( self::file(), $config );
	}

	/**
	 * Writes an array as JSON.
	 *
	 * @param string $file Target.
	 * @param array  $data Data.
	 * @return bool False also when the data does not survive JSON unchanged (a folder name that is not UTF-8).
	 */
	public static function write_data( $file, array $data ) {
		$json = wp_json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		if ( ! is_string( $json ) || json_decode( $json, true ) !== $data ) {
			return false;
		}
		return self::atomic_write( $file, $json . "\n" );
	}

	/**
	 * Removes the PHP files of versions before 1.2.2 from the guard folder.
	 */
	public static function remove_legacy_files() {
		$dir = ( new Storage() )->guard_dir();
		foreach ( self::LEGACY_FILES as $name ) {
			if ( @is_file( $dir . '/' . $name ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				Fs::delete( $dir . '/' . $name );
			}
		}
	}

	/**
	 * Flips the enabled flag without touching the rest.
	 *
	 * @param bool $enabled New state.
	 */
	public static function set_enabled( $enabled ) {
		$config = self::read();
		if ( ! $config ) {
			return;
		}
		$config['enabled'] = (bool) $enabled;
		self::write( $config );
	}

	/**
	 * Writes a file through a temp file + rename so the guard never reads half a file.
	 *
	 * @param string $file    Target.
	 * @param string $content Content.
	 * @return bool
	 */
	public static function atomic_write( $file, $content ) {
		$tmp = $file . '.' . uniqid( 'tmp', true );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		if ( false === @file_put_contents( $tmp, $content, LOCK_EX ) ) {
			return false;
		}
		Fs::chmod( $tmp, 0640 );
		if ( ! Fs::replace( $tmp, $file ) ) {
			Fs::delete( $tmp );
			return false;
		}
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $file, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		return true;
	}
}
