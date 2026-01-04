<?php
defined('ABSPATH') || exit;

/**
 * Update Broker (core-owned):
 * - Pro packages register themselves (file + version + pkg)
 * - Core checks server once per day and injects updates into WP plugin update transient
 *
 * Stability rules:
 * - Any network/JSON errors => no updates, never fatal.
 * - Uses cache (autoload=no).
 */
final class Secure_Core_Update_Broker {

	private const OPT_CACHE = 'secure_core_update_cache'; // autoload=no
	private const CACHE_TTL = DAY_IN_SECONDS;             // 24h

	// TODO: replace with your real endpoint
	private const ENDPOINT_CHECK = 'https://license.example.com/v1/updates/check';

	private static array $registered = [];

	public static function register(array $args): void {
		$file = isset($args['file']) ? (string)$args['file'] : '';
		$ver  = isset($args['version']) ? (string)$args['version'] : '';
		$pkg  = isset($args['pkg']) ? (string)$args['pkg'] : '';

		if ($file === '' || $ver === '' || $pkg === '') return;

		self::$registered[$file] = [
			'file' => $file,
			'version' => $ver,
			'pkg' => $pkg,
		];
	}

	public static function init_hooks(): void {
		add_filter('site_transient_update_plugins', [__CLASS__, 'filter_updates'], 20);
	}

	public static function filter_updates($transient) {
		if (!is_object($transient)) return $transient;
		if (empty(self::$registered)) return $transient;

		$updates = self::get_updates_map();
		if (empty($updates)) return $transient;

		foreach (self::$registered as $file => $info) {
			if (empty($updates[$file]) || !is_array($updates[$file])) continue;

			$u = $updates[$file];

			$obj = (object) [
				'slug' => dirname($file),
				'plugin' => $file,
				'new_version' => (string)($u['new_version'] ?? ''),
				'package' => (string)($u['download_url'] ?? ''),
				'requires' => (string)($u['requires'] ?? ''),
				'tested' => (string)($u['tested'] ?? ''),
				'url' => '',
			];

			if ($obj->new_version !== '' && version_compare($obj->new_version, $info['version'], '>')) {
				$transient->response[$file] = $obj;
			}
		}

		return $transient;
	}

	private static function get_updates_map(): array {
		$cache = get_option(self::OPT_CACHE, []);
		$cache = is_array($cache) ? $cache : [];

		$now = time();
		$ts  = (int)($cache['ts'] ?? 0);

		if ($ts > 0 && ($now - $ts) < self::CACHE_TTL && !empty($cache['updates']) && is_array($cache['updates'])) {
			return $cache['updates'];
		}

		if (!class_exists('Secure_Core_Vault') || !class_exists('Secure_Core_License')) {
			return self::cache_write([], 'deps_missing');
		}

		$license_key = Secure_Core_Vault::get('license.key');
		if (!$license_key) {
			return self::cache_write([], 'no_license_key');
		}

		$installed = [];
		foreach (self::$registered as $file => $info) {
			$installed[$file] = (string)$info['version'];
		}

		$body = [
			'license_key' => $license_key,
			'site_id'     => Secure_Core_License::site_id(),
			'site_host'   => function_exists('secure_core_canonical_host') ? secure_core_canonical_host() : '',
			'installed'   => $installed,
		];

		$args = [
			'timeout' => 12,
			'redirection' => 0,
			'headers' => ['Content-Type' => 'application/json'],
			'body' => wp_json_encode($body),
		];

		$resp = wp_remote_post(self::ENDPOINT_CHECK, $args);
		if (is_wp_error($resp)) {
			return self::cache_write([], 'http_error');
		}

		$code = (int) wp_remote_retrieve_response_code($resp);
		$raw  = (string) wp_remote_retrieve_body($resp);

		if ($code !== 200) {
			return self::cache_write([], 'http_' . $code);
		}

		$data = json_decode($raw, true);
		if (!is_array($data) || !isset($data['updates']) || !is_array($data['updates'])) {
			return self::cache_write([], 'bad_json');
		}

		$norm = [];
		foreach ($data['updates'] as $file => $u) {
			if (!is_string($file) || !is_array($u)) continue;
			if (empty(self::$registered[$file])) continue;

			$norm[$file] = [
				'new_version'  => isset($u['new_version']) ? (string)$u['new_version'] : '',
				'download_url' => isset($u['download_url']) ? (string)$u['download_url'] : '',
				'requires'     => isset($u['requires']) ? (string)$u['requires'] : '',
				'tested'       => isset($u['tested']) ? (string)$u['tested'] : '',
			];
		}

		return self::cache_write($norm, 'ok');
	}

	private static function cache_write(array $updates, string $status): array {
		update_option(self::OPT_CACHE, [
			'ts' => time(),
			'status' => $status,
			'updates' => $updates,
		], false);

		return $updates;
	}
}

// *** END OF FILE ***
