<?php
defined('ABSPATH') || exit;

/**
 * Audit v1 (JSONL):
 * - Writes to wp-content/uploads/secure-core/audit.log
 * - One JSON per line
 * - Minimal overhead: no DB writes, no heavy context
 * - Adds .htaccess to protect log file on Apache
 *
 * Fields:
 *  ts   ISO8601 (UTC)
 *  event string
 *  actor int|null
 *  ctx  object (small)
 */
final class Secure_Core_Audit {

	private const REL_DIR  = 'secure-core';
	private const LOG_FILE = 'audit.log';

	private static ?int $actor_override = null;
	private static bool $checked_paths = false;
	private static ?string $log_path = null;

	/**
	 * Optional override for actor (e.g. when running actions as owner/admin).
	 */
	public static function set_actor_override(?int $user_id): void {
		self::$actor_override = $user_id !== null ? (int)$user_id : null;
	}

	public static function log_event(string $event, array $ctx = []): void {
		$event = trim((string)$event);
		if ($event === '') return;

		// Keep ctx small and safe
		$ctx = self::normalize_ctx($ctx);

		$entry = [
			'ts' => gmdate('c'),
			'event' => $event,
			'actor' => self::get_actor(),
			'ctx' => $ctx,
		];

		$line = wp_json_encode($entry, JSON_UNESCAPED_SLASHES);
		if (!is_string($line) || $line === '') return;

		$path = self::ensure_paths();
		if (!$path) return;

		// Append line with best-effort file lock
		self::append_line($path, $line . "\n");
	}

	/**
	 * Lightweight health info for admin UI / diagnostics.
	 */
	public static function health(): array {
		$path = self::ensure_paths();
		return [
			'ok' => (bool)$path,
			'log_path' => $path ?: '',
			'writable' => $path ? is_writable($path) : false,
		];
	}

	// -------------------------
	// Internals
	// -------------------------

	private static function get_actor(): ?int {
		if (self::$actor_override !== null) {
			return (int) self::$actor_override;
		}
		if (function_exists('get_current_user_id')) {
			$uid = (int) get_current_user_id();
			return $uid > 0 ? $uid : null;
		}
		return null;
	}

	private static function normalize_ctx(array $ctx): array {
		$out = [];
		foreach ($ctx as $k => $v) {
			$k = is_string($k) ? $k : '';
			if ($k === '') continue;

			// Keep only scalar / small arrays
			if (is_scalar($v) || $v === null) {
				$out[$k] = $v;
				continue;
			}
			if (is_array($v)) {
				$out[$k] = self::truncate_array($v, 20);
				continue;
			}

			// Convert objects/resources to string type label
			$out[$k] = '[' . gettype($v) . ']';
		}
		return $out;
	}

	private static function truncate_array(array $arr, int $max_items): array {
		$out = [];
		$i = 0;
		foreach ($arr as $k => $v) {
			if ($i >= $max_items) {
				$out['__truncated__'] = true;
				break;
			}
			$kk = is_string($k) ? $k : (string)$k;

			if (is_scalar($v) || $v === null) {
				$out[$kk] = $v;
			} elseif (is_array($v)) {
				$out[$kk] = self::truncate_array($v, 10);
			} else {
				$out[$kk] = '[' . gettype($v) . ']';
			}
			$i++;
		}
		return $out;
	}

	private static function ensure_paths(): ?string {
		if (self::$log_path !== null) {
			return self::$log_path;
		}

		$uploads = function_exists('wp_get_upload_dir') ? wp_get_upload_dir() : null;
		$base = is_array($uploads) ? (string)($uploads['basedir'] ?? '') : '';
		if ($base === '') return null;

		$dir = rtrim($base, '/') . '/' . self::REL_DIR;

		if (!self::$checked_paths) {
			self::$checked_paths = true;

			if (!is_dir($dir)) {
				@wp_mkdir_p($dir);
			}
			// Best-effort hardening for Apache
			self::maybe_write_htaccess($dir);
		}

		$path = $dir . '/' . self::LOG_FILE;

		// Ensure file exists (best-effort)
		if (!file_exists($path)) {
			@file_put_contents($path, '');
		}

		if (!is_writable($path)) {
			// If not writable, disable logging silently for stability
			return null;
		}

		self::$log_path = $path;
		return $path;
	}

	private static function maybe_write_htaccess(string $dir): void {
		$ht = rtrim($dir, '/') . '/.htaccess';
		if (file_exists($ht)) return;

		// Deny access to log-like files
		$rules = "Order allow,deny\nDeny from all\n";
		@file_put_contents($ht, $rules);
	}

	private static function append_line(string $path, string $line): void {
		$fp = @fopen($path, 'ab');
		if (!$fp) return;

		$locked = false;
		if (function_exists('flock')) {
			$locked = @flock($fp, LOCK_EX);
		}

		@fwrite($fp, $line);

		if ($locked && function_exists('flock')) {
			@flock($fp, LOCK_UN);
		}

		@fclose($fp);
	}
}

// *** END OF FILE ***
