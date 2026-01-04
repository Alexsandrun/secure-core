<?php
defined('ABSPATH') || exit;

/**
 * Diagnostics helper (no heavy scanning):
 * - Shows core versions, paths
 * - Health checks: uploads writable, audit writable
 * - Modules status snapshot
 * - Duplicate symbol guard (best-effort within plugin scope)
 */
final class Secure_Core_Diag {

	public static function snapshot(): array {
		$out = [
			'plugin_ver' => defined('SECURE_CORE_VERSION') ? SECURE_CORE_VERSION : '',
			'plugin_dir' => defined('SECURE_CORE_DIR') ? SECURE_CORE_DIR : '',
			'php' => PHP_VERSION,
			'wp' => get_bloginfo('version'),
			'host' => function_exists('secure_core_canonical_host') ? secure_core_canonical_host() : '',
			'checks' => [],
			'modules' => [],
			'symbols' => [],
		];

		$out['checks']['uploads'] = self::check_uploads_dir();
		$out['checks']['audit'] = class_exists('Secure_Core_Audit') ? Secure_Core_Audit::health() : ['ok' => false];

		$out['modules'] = class_exists('Secure_Core_Modules') ? Secure_Core_Modules::status_map() : [];

		$out['symbols'] = self::symbol_guard_report();

		return $out;
	}

	private static function check_uploads_dir(): array {
		$uploads = function_exists('wp_get_upload_dir') ? wp_get_upload_dir() : null;
		$base = is_array($uploads) ? (string)($uploads['basedir'] ?? '') : '';
		return [
			'basedir' => $base,
			'exists' => $base ? is_dir($base) : false,
			'writable' => $base ? is_writable($base) : false,
		];
	}

	/**
	 * Best-effort check for duplicates within plugin namespace:
	 * We can only reliably check "is already defined" for known symbols.
	 */
	private static function symbol_guard_report(): array {
		$classes = [
			'Secure_Core_Bootstrap',
			'Secure_Core_Audit',
			'Secure_Core_Security_Lock',
			'Secure_Core_Actions',
			'Secure_Core_Vault',
			'Secure_Core_Modules',
			'Secure_Core_License',
			'Secure_Core_Paid_Modules',
			'Secure_Core_Integrity_Pro',
			'Secure_Core_Update_Broker',
			'Secure_Core_Admin_Menu',
		];

		$funcs = [
			'secure_core_canonical_host',
			'secure_core_entitlements_fetch_token',
			'secure_core_remote_ip',
			'secure_core_ip_mask',
			'secure_core_ip_hash',
		];

		$report = [
			'classes' => [],
			'functions' => [],
		];

		foreach ($classes as $c) {
			$report['classes'][$c] = class_exists($c) ? 'defined' : 'missing';
		}
		foreach ($funcs as $f) {
			$report['functions'][$f] = function_exists($f) ? 'defined' : 'missing';
		}

		return $report;
	}
}

// *** END OF FILE ***
