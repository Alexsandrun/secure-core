<?php
defined('ABSPATH') || exit;

/**
 * Secure Core bootstrap.
 * Loads all core components in a strict order and initializes hooks.
 *
 * Stability:
 * - safe_require() won't fatal if a file is temporarily missing during rebuild.
 * - Capabilities are mapped to manage_options by default (admin-friendly).
 */
final class Secure_Core_Bootstrap {

	private static bool $inited = false;
	private static array $missing_files = [];

	public static function init(): void {
		if (self::$inited) return;
		self::$inited = true;

		self::register_capability_mapping();
		self::require_files();
		self::register_hooks();
		self::maybe_schedule_cron();

		// Boot modules once per request
		if (class_exists('Secure_Core_Modules') && is_callable(['Secure_Core_Modules', 'boot_all'])) {
			Secure_Core_Modules::boot_all();
		}

		// Show missing files notice (if any)
		self::hook_missing_files_notice();
	}

	/**
	 * Map our custom caps to WordPress admin cap (stable default).
	 * Later we can replace it with real role/cap management.
	 */
	private static function register_capability_mapping(): void {
		add_filter('map_meta_cap', function (array $caps, string $cap, int $user_id, array $args) {
			static $map = [
				'manage_security' => true,
				'manage_security_owner' => true,
				'view_security_owner' => true,
			];
			if (isset($map[$cap])) {
				return ['manage_options'];
			}
			return $caps;
		}, 10, 4);
	}

	private static function require_files(): void {
		$dir = __DIR__ . '/';

		// Helpers (no deps)
		self::safe_require($dir . 'helpers.php');

		// Security core (used by actions/modules)
		self::safe_require($dir . 'security-lock.php');
		self::safe_require($dir . 'audit.php');

		// Paid map + licensing gates
		self::safe_require($dir . 'paid-modules.php');
		self::safe_require($dir . 'license.php');

		// Pro integrity + updates
		self::safe_require($dir . 'integrity-pro.php');
		self::safe_require($dir . 'update-broker.php');

		// Actions + Vault + entitlements fetch helper
		self::safe_require($dir . 'actions.php');

		// Modules registry
		self::safe_require($dir . 'modules.php');

		// Admin UI
		self::safe_require(SECURE_CORE_DIR . 'admin/menu.php');

		// Built-in modules (free/core) - must load AFTER modules.php
		self::safe_require(SECURE_CORE_DIR . 'modules/login-monitor.php');
	}

	private static function register_hooks(): void {
		// Update broker hooks (safe if no Pro packages registered)
		if (class_exists('Secure_Core_Update_Broker') && is_callable(['Secure_Core_Update_Broker', 'init_hooks'])) {
			Secure_Core_Update_Broker::init_hooks();
		}

		// Admin menu
		if (class_exists('Secure_Core_Admin_Menu') && is_callable(['Secure_Core_Admin_Menu', 'init'])) {
			Secure_Core_Admin_Menu::init();
		}

		// Action runner (handles POST actions)
		if (class_exists('Secure_Core_Actions') && is_callable(['Secure_Core_Actions', 'init'])) {
			Secure_Core_Actions::init();
		}
	}

	private static function maybe_schedule_cron(): void {
		// Entitlements refresh (daily)
		add_action('secure_core_cron_entitlements_refresh', [__CLASS__, 'cron_entitlements_refresh']);
		if (!wp_next_scheduled('secure_core_cron_entitlements_refresh')) {
			wp_schedule_event(time() + 300, 'daily', 'secure_core_cron_entitlements_refresh');
		}

		// Integrity "tick" (hourly): real interval is controlled by option (1h/6h/12h/24h).
		add_action('secure_core_cron_integrity_tick', [__CLASS__, 'cron_integrity_tick']);
		if (!wp_next_scheduled('secure_core_cron_integrity_tick')) {
			wp_schedule_event(time() + 600, 'hourly', 'secure_core_cron_integrity_tick');
		}
	}

	/**
	 * Daily refresh: keeps entitlements token warm. Never breaks the site.
	 */
	public static function cron_entitlements_refresh(): void {
		if (!class_exists('Secure_Core_License') || !class_exists('Secure_Core_Vault')) return;
		if (!function_exists('secure_core_entitlements_fetch_token')) return;

		$state = get_option('secure_core_entitlements_state', []);
		$state = is_array($state) ? $state : [];

		$exp = (int)($state['exp_ts'] ?? 0);
		$now = time();

		// refresh when exp is unknown or within 3 days
		$should_refresh = ($exp === 0) || ($exp - $now < 3 * DAY_IN_SECONDS);
		if (!$should_refresh) return;

		$license_key = Secure_Core_Vault::get('license.key');
		if (!$license_key) return;

		$res = secure_core_entitlements_fetch_token($license_key, Secure_Core_License::site_id());
		if (empty($res['ok'])) {
			$state['last_fail_ts'] = $now;
			$state['status'] = 'refresh_failed';
			$state['last_error'] = $res['error_code'] ?? 'ERR_REFRESH';
			update_option('secure_core_entitlements_state', $state, false);
			return;
		}

		$store = Secure_Core_License::store_token((string)$res['token']);
		if (empty($store['ok'])) {
			$state['last_fail_ts'] = $now;
			$state['status'] = 'token_invalid';
			$state['last_error'] = $store['error'] ?? 'ERR_TOKEN_INVALID';
			update_option('secure_core_entitlements_state', $state, false);
			return;
		}

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('license_token_refreshed', ['result' => 'ok']);
		}
	}

	/**
	 * Integrity scheduled verifier.
	 *
	 * Uses hourly WP-Cron tick, but runs only when enabled and interval passed.
	 * Option format (autoload=no): secure_core_integrity_schedule
	 * [
	 *   'enabled' => 0|1,
	 *   'interval_sec' => 3600|21600|43200|86400,
	 *   'last_run_ts' => int
	 * ]
	 */
	public static function cron_integrity_tick(): void {
		$s = get_option('secure_core_integrity_schedule', []);
		$s = is_array($s) ? $s : [];

		$enabled = !empty($s['enabled']);
		if (!$enabled) return;

		$interval = (int)($s['interval_sec'] ?? 86400);
		if ($interval < 3600) $interval = 3600;

		$last = (int)($s['last_run_ts'] ?? 0);
		$now = time();

		if ($last > 0 && ($now - $last) < $interval) {
			return; // not due
		}

		if (!class_exists('Secure_Core_Modules') || !class_exists('Secure_Core_Paid_Modules') || !class_exists('Secure_Core_Integrity_Pro')) {
			return;
		}

		$mods = Secure_Core_Modules::status_map();
		$total = 0;
		$ok = 0;
		$fail = 0;
		$unavail = 0;

		foreach ($mods as $id => $m) {
			$id = (string)$id;
			$paid = Secure_Core_Paid_Modules::get($id);
			if (!$paid || empty($paid['integrity'])) continue;

			$base_dir = is_array($m) ? (string)($m['base_dir'] ?? '') : '';
			if ($base_dir === '') continue;

			$total++;
			$r = Secure_Core_Integrity_Pro::verify_module_dir($id, $base_dir);
			$st = (string)($r['status'] ?? 'fail');

			if ($st === 'ok') $ok++;
			elseif ($st === 'unavailable') $unavail++;
			else $fail++;
		}

		$s['last_run_ts'] = $now;
		$s['last_result'] = [
			'ts' => $now,
			'total' => $total,
			'ok' => $ok,
			'fail' => $fail,
			'unavailable' => $unavail,
		];
		update_option('secure_core_integrity_schedule', $s, false);

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('integrity_cron_run', [
				'total' => $total,
				'ok' => $ok,
				'fail' => $fail,
				'unavailable' => $unavail,
			]);
		}
	}

	private static function safe_require(string $path): void {
		if (is_string($path) && $path !== '' && file_exists($path)) {
			require_once $path;
			return;
		}
		self::$missing_files[] = $path;
	}

	private static function hook_missing_files_notice(): void {
		if (empty(self::$missing_files)) return;

		add_action('admin_notices', function () {
			if (!current_user_can('manage_options')) return;

			$list = array_unique(array_filter(self::$missing_files));
			$list = array_slice($list, 0, 10);

			echo '<div class="notice notice-warning"><p><strong>Secure Core:</strong> missing files during rebuild:</p><ul style="margin-left:18px; list-style:disc;">';
			foreach ($list as $p) {
				echo '<li><code>' . esc_html((string)$p) . '</code></li>';
			}
			echo '</ul></div>';
		});
	}
}

// *** END OF FILE ***
