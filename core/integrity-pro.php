<?php
defined('ABSPATH') || exit;

/**
 * Pro package integrity verifier:
 * - sc-manifest.json (signed)
 * - sc-manifest.sig  (base64 signature of raw bytes of sc-manifest.json)
 * - verifies signature + sha256 hashes of listed files
 *
 * NOTE: If OpenSSL is missing, we return "unavailable" (warning-only) to keep stability.
 */
final class Secure_Core_Integrity_Pro {

	private const CACHE_OPT = 'secure_core_integrity_cache';
	private const CACHE_TTL = 6 * HOUR_IN_SECONDS;

	/**
	 * RSA public key for verifying manifest signatures.
	 * TODO: replace with your real public key (can be same or separate from entitlements).
	 */
	private const PUBLIC_KEY_PEM = "-----BEGIN PUBLIC KEY-----\n...YOUR_RSA_PUBLIC_KEY...\n-----END PUBLIC KEY-----\n";

	/**
	 * @return array{status:string,reason:string}
	 * status: ok|fail|unavailable
	 */
	public static function verify_module_dir(string $module_id, string $base_dir): array {
		$base_dir = rtrim((string)$base_dir, '/');
		if ($base_dir === '') {
			return ['status' => 'fail', 'reason' => 'base_dir_empty'];
		}

		$manifest_path = $base_dir . '/sc-manifest.json';
		$sig_path      = $base_dir . '/sc-manifest.sig';

		$manifest_raw = @file_get_contents($manifest_path);
		if (!is_string($manifest_raw) || $manifest_raw === '') {
			return ['status' => 'fail', 'reason' => 'manifest_missing'];
		}
		$manifest_hash = hash('sha256', $manifest_raw);

		$cache = get_option(self::CACHE_OPT, []);
		$cache = is_array($cache) ? $cache : [];

		$now = time();
		if (!empty($cache[$module_id])
			&& is_array($cache[$module_id])
			&& ($cache[$module_id]['manifest_hash'] ?? '') === $manifest_hash
			&& (int)($cache[$module_id]['checked_ts'] ?? 0) > ($now - self::CACHE_TTL)
		) {
			return [
				'status' => (string)($cache[$module_id]['status'] ?? 'fail'),
				'reason' => (string)($cache[$module_id]['reason'] ?? 'cached'),
			];
		}

		// Crypto availability
		if (!function_exists('openssl_verify') || !function_exists('openssl_pkey_get_public')) {
			return self::cache_set($module_id, $manifest_hash, 'unavailable', 'openssl_missing');
		}

		$sig_b64 = @file_get_contents($sig_path);
		if (!is_string($sig_b64) || trim($sig_b64) === '') {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'sig_missing');
		}
		$sig = base64_decode(trim($sig_b64), true);
		if (!is_string($sig) || $sig === '') {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'sig_bad_base64');
		}

		$pub = openssl_pkey_get_public(self::PUBLIC_KEY_PEM);
		if (!$pub) {
			return self::cache_set($module_id, $manifest_hash, 'unavailable', 'pubkey_invalid');
		}

		$ok = openssl_verify($manifest_raw, $sig, $pub, OPENSSL_ALGO_SHA256);
		if ($ok !== 1) {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'sig_invalid');
		}

		$manifest = json_decode($manifest_raw, true);
		if (!is_array($manifest) || (int)($manifest['ver'] ?? 0) !== 1) {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'manifest_bad_json');
		}
		if (($manifest['module_id'] ?? '') !== $module_id) {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'module_id_mismatch');
		}

		$files = $manifest['files'] ?? null;
		if (!is_array($files) || empty($files)) {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'files_empty');
		}

		$base_real = realpath($base_dir);
		if ($base_real === false) {
			return self::cache_set($module_id, $manifest_hash, 'fail', 'base_dir_invalid');
		}

		foreach ($files as $rel => $expected_sha) {
			$rel = is_string($rel) ? $rel : '';
			$expected_sha = is_string($expected_sha) ? strtolower($expected_sha) : '';

			if ($rel === '' || !preg_match('/^[a-f0-9]{64}$/', $expected_sha)) {
				return self::cache_set($module_id, $manifest_hash, 'fail', 'files_bad_entry');
			}

			$path = $base_dir . '/' . ltrim($rel, '/');
			$real = realpath($path);

			// Prevent ../ escape
			if ($real === false || strpos($real, $base_real) !== 0) {
				return self::cache_set($module_id, $manifest_hash, 'fail', 'path_escape');
			}
			if (!is_file($real) || !is_readable($real)) {
				return self::cache_set($module_id, $manifest_hash, 'fail', 'file_missing');
			}

			$sha = hash_file('sha256', $real);
			if (!hash_equals($expected_sha, strtolower($sha))) {
				return self::cache_set($module_id, $manifest_hash, 'fail', 'hash_mismatch');
			}
		}

		return self::cache_set($module_id, $manifest_hash, 'ok', 'ok');
	}

	private static function cache_set(string $module_id, string $manifest_hash, string $status, string $reason): array {
		$cache = get_option(self::CACHE_OPT, []);
		$cache = is_array($cache) ? $cache : [];

		$cache[$module_id] = [
			'checked_ts' => time(),
			'manifest_hash' => $manifest_hash,
			'status' => $status,
			'reason' => $reason,
		];

		update_option(self::CACHE_OPT, $cache, false);

		return ['status' => $status, 'reason' => $reason];
	}
}

// *** END OF FILE ***
