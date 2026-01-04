<?php
defined('ABSPATH') || exit;

/**
 * Security Lock v1 (stable, minimal):
 * - Stored in single option: secure_core_lock_state (autoload=no)
 * - LOCKED blocks privileged actions via Secure_Core_Actions runner
 * - Unlock can be time-limited (TTL seconds)
 */
final class Secure_Core_Security_Lock {

	private const OPT_LOCK = 'secure_core_lock_state'; // autoload=no
	private const DEFAULT_TTL = 1800; // 30 min

	/**
	 * State format:
	 * [
	 *   'locked' => 1|0,
	 *   'until_ts' => int (0 means no TTL / locked indefinitely)
	 * ]
	 */

	public static function is_locked(): bool {
		$s = self::get_state();
		$locked = !empty($s['locked']);
		if (!$locked) return false;

		$until = (int)($s['until_ts'] ?? 0);
		if ($until > 0 && time() > $until) {
			// TTL passed -> auto-unlock
			self::set_unlocked();
			if (class_exists('Secure_Core_Audit')) {
				Secure_Core_Audit::log_event('lock_auto_unlocked', ['ttl' => true]);
			}
			return false;
		}
		return true;
	}

	public static function lock(): void {
		$state = [
			'locked' => 1,
			'until_ts' => 0,
		];
		update_option(self::OPT_LOCK, $state, false);

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('lock_enabled', []);
		}
	}

	/**
	 * Unlock for TTL seconds (default 30 min).
	 * If ttl=0 => unlock permanently until manually locked again.
	 */
	public static function unlock(int $ttl = self::DEFAULT_TTL): void {
		$ttl = max(0, (int)$ttl);
		$until = $ttl > 0 ? (time() + $ttl) : 0;

		$state = [
			'locked' => 0,
			'until_ts' => $until,
		];
		update_option(self::OPT_LOCK, $state, false);

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('lock_unlocked', ['ttl' => $ttl]);
		}
	}

	private static function set_unlocked(): void {
		$state = [
			'locked' => 0,
			'until_ts' => 0,
		];
		update_option(self::OPT_LOCK, $state, false);
	}

	public static function get_state(): array {
		$s = get_option(self::OPT_LOCK, []);
		$s = is_array($s) ? $s : [];

		// Default: locked by default (safer for dangerous actions).
		if (!isset($s['locked'])) {
			$s = ['locked' => 1, 'until_ts' => 0];
			add_option(self::OPT_LOCK, $s, '', false);
		}

		return $s;
	}
}

// *** END OF FILE ***
