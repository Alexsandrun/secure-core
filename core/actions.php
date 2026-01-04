<?php
defined('ABSPATH') || exit;

/**
 * Actions Runner:
 * - Registry (action_id => cap + requires_unlock + handler)
 * - POST handler (nonce + capability + security lock check)
 */
final class Secure_Core_Actions {

	/**
	 * action_id => [cap, requires_unlock, handler]
	 */
	private static array $registry = [];

	public static function init(): void {
		self::register_defaults();
		add_action('admin_init', [__CLASS__, 'maybe_handle_post']);
	}

	private static function register_defaults(): void {

		// --- Security Lock controls (must work even when LOCKED) ---
		self::register('ACT.LOCK.UNLOCK', [
			'cap' => 'manage_security',
			'requires_unlock' => false,
			'handler' => [__CLASS__, 'handle_lock_unlock'],
		]);

		self::register('ACT.LOCK.LOCK', [
			'cap' => 'manage_security',
			'requires_unlock' => false,
			'handler' => [__CLASS__, 'handle_lock_lock'],
		]);

		// --- Vault / License ---
		self::register('ACT.VAULT.SET_SECRET', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_vault_set_secret'],
		]);

		self::register('ACT.LICENSE.REFRESH_TOKEN', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_license_refresh_token'],
		]);

		self::register('ACT.TEST.DANGEROUS', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_test_dangerous'],
		]);

		// --- Integrity ---
		self::register('ACT.INTEGRITY.RUN_NOW', [
			'cap' => 'manage_security',
			'requires_unlock' => false,
			'handler' => [__CLASS__, 'handle_integrity_run_now'],
		]);

		self::register('ACT.INTEGRITY.RESET_BASELINE', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_integrity_reset_baseline'],
		]);
	}

	public static function register(string $action_id, array $def): void {
		$action_id = trim($action_id);
		if ($action_id === '') return;

		$def += [
			'cap' => 'manage_security',
			'requires_unlock' => false,
			'handler' => null,
		];

		self::$registry[$action_id] = $def;
	}

	public static function maybe_handle_post(): void {
		if ($_SERVER['REQUEST_METHOD'] !== 'POST') return;
		if (empty($_POST['action_id'])) return;

		$action_id = is_string($_POST['action_id']) ? trim($_POST['action_id']) : '';
		if ($action_id === '' || empty(self::$registry[$action_id])) return;

		if (empty($_POST['_wpnonce']) || !wp_verify_nonce((string)$_POST['_wpnonce'], 'secure_core_action')) {
			self::flash_admin_notice('error', 'Invalid nonce.');
			return;
		}

		$def = self::$registry[$action_id];

		$cap = (string)($def['cap'] ?? 'manage_security');
		if (!current_user_can($cap)) {
			self::flash_admin_notice('error', 'Insufficient permissions.');
			return;
		}

		$requires_unlock = !empty($def['requires_unlock']);
		if ($requires_unlock && class_exists('Secure_Core_Security_Lock') && Secure_Core_Security_Lock::is_locked()) {
			if (class_exists('Secure_Core_Audit')) {
				Secure_Core_Audit::log_event('action_blocked_locked', ['action_id' => $action_id]);
			}
			self::flash_admin_notice('warning', 'Security Lock is enabled. Unlock required.');
			return;
		}

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('action_start', ['action_id' => $action_id]);
		}

		$handler = $def['handler'] ?? null;
		try {
			$result = is_callable($handler) ? call_user_func($handler, $_POST) : ['ok' => false, 'error' => 'ERR_NO_HANDLER'];
		} catch (Throwable $e) {
			$result = ['ok' => false, 'error' => 'ERR_EXCEPTION'];
		}

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('action_done', [
				'action_id' => $action_id,
				'ok' => !empty($result['ok']),
				'error' => isset($result['error']) ? (string)$result['error'] : '',
			]);
		}

		if (!empty($result['ok'])) {
			self::flash_admin_notice('success', 'Action completed.');
		} else {
			$msg = 'Action failed.';
			if (!empty($result['error_msg_safe']) && is_string($result['error_msg_safe'])) {
				$msg .= ' ' . $result['error_msg_safe'];
			}
			self::flash_admin_notice('error', $msg);
		}
	}

	// ----------------------------
	// Security Lock (state stored in option secure_core_lock_state)
	// ----------------------------
	private static function lock_state_get(): array {
		$s = get_option('secure_core_lock_state', []);
		return is_array($s) ? $s : [];
	}

	private static function lock_state_set(array $s): bool {
		$s = is_array($s) ? $s : [];
		$s += ['locked' => 1, 'unlock_until' => 0, 'updated_ts' => time()];
		$s['updated_ts'] = time();
		return update_option('secure_core_lock_state', $s, false);
	}

	private static function handle_lock_unlock(array $req): array {
		$now = time();
		$ttl = 1800; // 30 min default

		// optional: allow override (5..120 minutes)
		if (isset($req['unlock_minutes'])) {
			$m = (int)$req['unlock_minutes'];
			if ($m >= 5 && $m <= 120) {
				$ttl = $m * 60;
			}
		}

		$s = self::lock_state_get();
		$s['locked'] = 1;
		$s['unlock_until'] = $now + $ttl;

		$ok = self::lock_state_set($s);

		if ($ok && class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('security_lock_unlocked', [
				'unlock_until' => (int)$s['unlock_until'],
				'ttl_sec' => (int)$ttl,
			]);
		}

		return $ok ? ['ok' => true] : ['ok' => false, 'error' => 'ERR_LOCK_STATE', 'error_msg_safe' => 'Failed to unlock.'];
	}

	private static function handle_lock_lock(array $req): array {
		$s = self::lock_state_get();
		$s['locked'] = 1;
		$s['unlock_until'] = 0;

		$ok = self::lock_state_set($s);

		if ($ok && class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('security_lock_locked', []);
		}

		return $ok ? ['ok' => true] : ['ok' => false, 'error' => 'ERR_LOCK_STATE', 'error_msg_safe' => 'Failed to lock.'];
	}

	// ----------------------------
	// Existing handlers
	// ----------------------------
	private static function handle_vault_set_secret(array $req): array {
		$k = isset($req['vault_key']) ? (string)$req['vault_key'] : '';
		$v = isset($req['vault_value']) ? (string)$req['vault_value'] : '';

		$k = trim($k);
		if ($k === '' || $v === '') {
			return ['ok' => false, 'error' => 'ERR_INPUT', 'error_msg_safe' => 'Key/value required.'];
		}

		$ok = class_exists('Secure_Core_Vault') ? Secure_Core_Vault::set($k, $v) : false;
		return $ok ? ['ok' => true] : ['ok' => false, 'error' => 'ERR_STORE', 'error_msg_safe' => 'Failed to store secret.'];
	}

	private static function handle_license_refresh_token(array $req): array {
		if (!class_exists('Secure_Core_License')) {
			return ['ok' => false, 'error' => 'ERR_DEP', 'error_msg_safe' => 'License module missing.'];
		}

		if (!class_exists('Secure_Core_Vault')) {
			return ['ok' => false, 'error' => 'ERR_DEP', 'error_msg_safe' => 'Vault missing.'];
		}

		$license_key = Secure_Core_Vault::get('license.key');
		if (!$license_key) {
			return ['ok' => false, 'error' => 'ERR_NO_LICENSE_KEY', 'error_msg_safe' => 'License key not set.'];
		}

		if (!function_exists('secure_core_entitlements_fetch_token')) {
			return ['ok' => false, 'error' => 'ERR_DEP', 'error_msg_safe' => 'Entitlements fetch helper missing.'];
		}

		$res = secure_core_entitlements_fetch_token($license_key, Secure_Core_License::site_id());
		if (empty($res['ok']) || empty($res['token'])) {
			$code = is_array($res) && isset($res['error']) ? (string)$res['error'] : 'ERR_REMOTE';
			return ['ok' => false, 'error' => $code, 'error_msg_safe' => 'Failed to refresh entitlements token.'];
		}

		$ok = Secure_Core_Vault::set('entitlements.token', (string)$res['token']);
		if (!$ok) {
			return ['ok' => false, 'error' => 'ERR_STORE', 'error_msg_safe' => 'Failed to store entitlements token.'];
		}

		return ['ok' => true];
	}

	private static function handle_test_dangerous(array $req): array {
		return ['ok' => true];
	}

	/**
	 * Built-in lightweight integrity for Secure Core plugin itself.
	 */
	private static function integrity_secure_core_self_check(): array {
		$plugin_dir = dirname(__DIR__); // .../plugins/secure-core
		$files = [
			'secure-core.php',
			'core/bootstrap.php',
			'core/loader.php',
			'core/actions.php',
			'core/audit.php',
			'core/security-lock.php',
			'core/modules.php',
			'admin/menu.php',
		];

		$current = [];
		$missing = [];
		foreach ($files as $rel) {
			$abs = $plugin_dir . '/' . $rel;
			if (!is_file($abs) || !is_readable($abs)) {
				$missing[] = $rel;
				continue;
			}
			$h = @sha1_file($abs);
			if (!$h) {
				$missing[] = $rel;
				continue;
			}
			$current[$rel] = $h;
		}

		$baseline = get_option('secure_core_integrity_self_baseline', null);
		if (!is_array($baseline) || empty($baseline['hashes']) || !is_array($baseline['hashes'])) {
			update_option('secure_core_integrity_self_baseline', [
				'ts' => time(),
				'hashes' => $current,
				'files' => $files,
			], false);

			return [
				'status' => 'ok',
				'reason' => 'baseline_created',
				'file_count' => count($current),
				'changed' => [],
				'missing' => $missing,
			];
		}

		$prev = $baseline['hashes'];
		$changed = [];

		foreach ($prev as $rel => $old_hash) {
			if (!isset($current[$rel])) {
				$missing[] = $rel;
				continue;
			}
			if ((string)$current[$rel] !== (string)$old_hash) {
				$changed[] = $rel;
			}
		}

		if (!empty($changed) || !empty($missing)) {
			return [
				'status' => 'fail',
				'reason' => 'hash_mismatch',
				'file_count' => count($current),
				'changed' => array_values(array_unique($changed)),
				'missing' => array_values(array_unique($missing)),
			];
		}

		return [
			'status' => 'ok',
			'reason' => 'match',
			'file_count' => count($current),
			'changed' => [],
			'missing' => [],
		];
	}

	private static function handle_integrity_run_now(array $req): array {
		$t0 = microtime(true);

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('integrity_run_manual_start', []);
		}

		$cache = get_option('secure_core_integrity_cache', []);
		$cache = is_array($cache) ? $cache : [];

		$total = 0;
		$ok = 0;
		$fail = 0;
		$unavailable = 0;

		$total++;
		$self = self::integrity_secure_core_self_check();
		$cache['secure_core'] = [
			'ts' => time(),
			'status' => (string)($self['status'] ?? 'fail'),
			'reason' => (string)($self['reason'] ?? ''),
			'meta' => [
				'file_count' => (int)($self['file_count'] ?? 0),
				'changed' => $self['changed'] ?? [],
				'missing' => $self['missing'] ?? [],
			],
		];

		if (($self['status'] ?? '') === 'ok') $ok++; else $fail++;

		$mods = class_exists('Secure_Core_Modules') ? Secure_Core_Modules::status_map() : [];
		$mods = is_array($mods) ? $mods : [];

		foreach ($mods as $id => $m) {
			$id = (string)$id;

			$paid = class_exists('Secure_Core_Paid_Modules') ? Secure_Core_Paid_Modules::get($id) : null;
			if (!$paid || empty($paid['integrity'])) {
				continue;
			}

			$total++;

			$base_dir = is_array($m) ? (string)($m['base_dir'] ?? '') : '';
			$status = 'unavailable';
			$reason = 'integrity_unavailable';

			if ($base_dir === '') {
				$status = 'fail';
				$reason = 'base_dir_missing';
			} elseif (!class_exists('Secure_Core_Integrity_Pro')) {
				$status = 'unavailable';
				$reason = 'integrity_module_missing';
			} else {
				try {
					$vr = Secure_Core_Integrity_Pro::verify_module_dir($id, $base_dir);
					$status = is_array($vr) ? (string)($vr['status'] ?? 'fail') : 'fail';
					$reason = is_array($vr) ? (string)($vr['reason'] ?? '') : 'invalid_result';
				} catch (Throwable $e) {
					$status = 'fail';
					$reason = 'exception';
				}
			}

			if ($status === 'ok') $ok++;
			elseif ($status === 'unavailable') $unavailable++;
			else $fail++;

			$cache[$id] = [
				'ts' => time(),
				'status' => $status,
				'reason' => $reason,
			];
		}

		update_option('secure_core_integrity_cache', $cache, false);

		$ts = time();
		$duration_ms = (int)round((microtime(true) - $t0) * 1000);

		$s = get_option('secure_core_integrity_schedule', []);
		$s = is_array($s) ? $s : [];
		$s += [
			'enabled' => 0,
			'interval_sec' => 86400,
			'last_run_ts' => 0,
			'last_result' => [],
		];

		$s['last_run_ts'] = $ts;
		$s['last_result'] = [
			'ts' => $ts,
			'total' => $total,
			'ok' => $ok,
			'fail' => $fail,
			'unavailable' => $unavailable,
			'duration_ms' => $duration_ms,
			'mode' => 'manual',
		];

		update_option('secure_core_integrity_schedule', $s, false);

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('integrity_run_manual_done', [
				'total' => $total,
				'ok' => $ok,
				'fail' => $fail,
				'unavailable' => $unavailable,
				'duration_ms' => $duration_ms,
			]);
		}

		return ['ok' => true];
	}

	private static function handle_integrity_reset_baseline(array $req): array {
		delete_option('secure_core_integrity_self_baseline');

		$cache = get_option('secure_core_integrity_cache', []);
		$cache = is_array($cache) ? $cache : [];
		if (isset($cache['secure_core'])) {
			unset($cache['secure_core']);
			update_option('secure_core_integrity_cache', $cache, false);
		}

		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event('integrity_self_baseline_reset', [
				'cleared_baseline' => true,
				'cleared_cache' => true,
			]);
		}

		return ['ok' => true];
	}

	private static function flash_admin_notice(string $type, string $message): void {
		$type = in_array($type, ['success', 'error', 'warning', 'info'], true) ? $type : 'info';
		$message = wp_strip_all_tags((string)$message);

		add_action('admin_notices', function () use ($type, $message) {
			$class = 'notice notice-' . $type;
			echo '<div class="' . esc_attr($class) . '"><p>' . esc_html($message) . '</p></div>';
		});
	}
}

// *** END OF FILE ***
