<?php
defined('ABSPATH') || exit;

/**
 * Secure Core — Actions Runner
 *
 * Совместимость:
 * - Работает с формами, которые POST'ятся обратно на admin.php?page=secure-core (inline POST)
 * - Также поддерживает admin-post.php?action=secure_core_action
 *
 * Nonce:
 * - основной: wp_nonce_field('secure_core_action', '_wpnonce')
 * - опциональный per-action: wp_nonce_field('secure_core_action|{action_id}', '_wpnonce_sc_action')
 *
 * Audit:
 * - action_start / action_done / action_blocked_locked / action_failed
 */
final class Secure_Core_Actions {

	private static array $registry = [];
	private static bool $inited = false;

	public static function init(): void {
		if (self::$inited) return;
		self::$inited = true;

		self::register_defaults();

		// 1) Forms that post to admin-post.php?action=secure_core_action
		add_action('admin_post_secure_core_action', [__CLASS__, 'handle_admin_post']);

		// 2) Forms that post back to admin.php?page=secure-core (no admin-post)
		add_action('admin_init', [__CLASS__, 'maybe_handle_inline_post'], 1);
	}

	private static function register_defaults(): void {
		// Security Lock
		self::register('ACT.SECURITY_LOCK.UNLOCK', [
			'cap' => 'manage_security',
			'requires_unlock' => false,
			'handler' => [__CLASS__, 'handle_security_lock_unlock'],
		]);

		self::register('ACT.SECURITY_LOCK.LOCK', [
			'cap' => 'manage_security',
			'requires_unlock' => false,
			'handler' => [__CLASS__, 'handle_security_lock_lock'],
		]);

		// License / Vault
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

		// Integrity
		self::register('ACT.INTEGRITY.RUN_NOW', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_integrity_run_now'],
		]);

		self::register('ACT.INTEGRITY.RESET_BASELINE', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_integrity_reset_baseline'],
		]);

		// Rate-limit
		self::register('ACT.RATE_LIMIT.RESET_STATE', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_rate_limit_reset_state'],
		]);

		self::register('ACT.RATE_LIMIT.RESET_DEFAULTS', [
			'cap' => 'manage_security',
			'requires_unlock' => true,
			'handler' => [__CLASS__, 'handle_rate_limit_reset_defaults'],
		]);
	}

	public static function register(string $action_id, array $def): void {
		$action_id = trim($action_id);
		if ($action_id === '') return;

		$cap = isset($def['cap']) && is_string($def['cap']) ? $def['cap'] : 'manage_options';
		$requires_unlock = !empty($def['requires_unlock']);
		$handler = $def['handler'] ?? null;

		if (!is_callable($handler)) return;

		self::$registry[$action_id] = [
			'cap' => $cap,
			'requires_unlock' => $requires_unlock,
			'handler' => $handler,
		];
	}

	/**
	 * admin-post.php?action=secure_core_action handler
	 */
	public static function handle_admin_post(): void {
		self::dispatch_from_post();
	}

	/**
	 * Handle forms that post back to admin.php?page=secure-core (no admin-post action param).
	 */
	public static function maybe_handle_inline_post(): void {
		if (!is_admin()) return;
		if (!isset($_SERVER['REQUEST_METHOD']) || strtoupper((string)$_SERVER['REQUEST_METHOD']) !== 'POST') return;

		$page = isset($_GET['page']) ? (string) $_GET['page'] : '';
		if ($page !== 'secure-core') return;

		if (!isset($_POST['action_id'])) return;

		self::dispatch_from_post();
	}

	private static function dispatch_from_post(): void {
		$action_id_raw = isset($_POST['action_id']) ? (string) $_POST['action_id'] : '';
		$action_id = trim($action_id_raw);

		$ref = wp_get_referer();
		if (!$ref) $ref = admin_url('admin.php?page=secure-core');

		if ($action_id === '' || !isset(self::$registry[$action_id])) {
			self::audit('action_failed', ['action_id' => $action_id, 'error' => 'unknown_action']);
			wp_safe_redirect($ref);
			exit;
		}

		// Nonce: support both old and "per-action" nonce fields.
		$nonce_ok = false;

		// Old/default: wp_nonce_field('secure_core_action', '_wpnonce')
		if (isset($_POST['_wpnonce']) && is_string($_POST['_wpnonce'])) {
			$nonce_ok = (bool) wp_verify_nonce(
				sanitize_text_field((string) $_POST['_wpnonce']),
				'secure_core_action'
			);
		}

		// Optional per-action nonce: wp_nonce_field('secure_core_action|{action_id}', '_wpnonce_sc_action')
		if (
			!$nonce_ok &&
			isset($_POST['_wpnonce_sc_action']) &&
			is_string($_POST['_wpnonce_sc_action'])
		) {
			$nonce_ok = (bool) wp_verify_nonce(
				sanitize_text_field((string) $_POST['_wpnonce_sc_action']),
				'secure_core_action|' . $action_id
			);
		}

		if (!$nonce_ok) {
			self::audit('action_failed', ['action_id' => $action_id, 'error' => 'bad_nonce']);
			wp_safe_redirect($ref);
			exit;
		}

		$def = self::$registry[$action_id];

		$cap = $def['cap'];
		if (!current_user_can($cap)) {
			self::audit('action_failed', ['action_id' => $action_id, 'error' => 'cap_denied', 'cap' => $cap]);
			wp_safe_redirect($ref);
			exit;
		}

		// Security Lock gate
		if (!empty($def['requires_unlock']) && class_exists('Secure_Core_Security_Lock')) {
			if (is_callable(['Secure_Core_Security_Lock', 'is_locked']) && Secure_Core_Security_Lock::is_locked()) {
				self::audit('action_blocked_locked', ['action_id' => $action_id]);
				wp_safe_redirect($ref);
				exit;
			}
		}

		self::audit('action_start', ['action_id' => $action_id]);

		$ok = false;
		$error = '';

		try {
			$res = call_user_func($def['handler']);
			$ok = ($res !== false);
		} catch (Throwable $e) {
			$ok = false;
			$error = $e->getMessage();
		}

		self::audit('action_done', [
			'action_id' => $action_id,
			'ok' => $ok ? true : false,
			'error' => $error,
		]);

		wp_safe_redirect($ref);
		exit;
	}

	/* ===========================
	 * Handlers
	 * =========================== */

	public static function handle_security_lock_unlock(): bool {
		$ttl = 1800; // default 30min
		if (isset($_POST['ttl_sec'])) $ttl = max(60, (int) $_POST['ttl_sec']);

		if (class_exists('Secure_Core_Security_Lock') && is_callable(['Secure_Core_Security_Lock', 'unlock'])) {
			Secure_Core_Security_Lock::unlock($ttl);
			return true;
		}
		return false;
	}

	public static function handle_security_lock_lock(): bool {
		if (class_exists('Secure_Core_Security_Lock') && is_callable(['Secure_Core_Security_Lock', 'lock'])) {
			Secure_Core_Security_Lock::lock();
			return true;
		}
		return false;
	}

	public static function handle_vault_set_secret(): bool {
		$key = isset($_POST['vault_key']) ? sanitize_text_field((string) $_POST['vault_key']) : '';
		$val = isset($_POST['vault_value']) ? (string) $_POST['vault_value'] : '';

		if ($key === '') {
			self::audit('vault_secret_set_failed', ['error' => 'empty_key']);
			return false;
		}

		// Prefer License/Vault API if available
		$candidates = [
			['Secure_Core_License', 'vault_set'],
			['Secure_Core_License', 'vault_put'],
			['Secure_Core_License', 'vault_set_secret'],
			['Secure_Core_License', 'set_vault_secret'],
		];

		foreach ($candidates as $cb) {
			if (is_callable($cb)) {
				call_user_func($cb, $key, $val);
				self::audit('vault_secret_set', ['key' => $key, 'len' => strlen($val)]);
				return true;
			}
		}

		// Fallback: store to dedicated option (best-effort)
		$opt_key = 'secure_core_vault_' . sanitize_key($key);
		update_option($opt_key, $val, false);
		self::audit('vault_secret_set', ['key' => $key, 'len' => strlen($val), 'fallback' => true, 'opt' => $opt_key]);
		return true;
	}

	public static function handle_license_refresh_token(): bool {
		$candidates = [
			['Secure_Core_License', 'refresh_token'],
			['Secure_Core_License', 'refresh'],
			['Secure_Core_License', 'refresh_entitlements'],
			['Secure_Core_License', 'entitlements_refresh'],
		];

		foreach ($candidates as $cb) {
			if (is_callable($cb)) {
				$res = call_user_func($cb);
				self::audit('license_refresh_token', ['ok' => $res !== false]);
				return $res !== false;
			}
		}

		self::audit('license_refresh_token', ['ok' => false, 'error' => 'no_callable']);
		return false;
	}

	public static function handle_integrity_run_now(): bool {
		$candidates = [
			['Secure_Core_Integrity_Pro', 'run_manual'],
			['Secure_Core_Integrity_Pro', 'run_now'],
			['Secure_Core_Integrity_Pro', 'run'],
		];

		foreach ($candidates as $cb) {
			if (is_callable($cb)) {
				$res = call_user_func($cb);
				return $res !== false;
			}
		}
		return false;
	}

	public static function handle_integrity_reset_baseline(): bool {
		$candidates = [
			['Secure_Core_Integrity_Pro', 'reset_self_baseline'],
			['Secure_Core_Integrity_Pro', 'reset_baseline'],
		];

		foreach ($candidates as $cb) {
			if (is_callable($cb)) {
				$res = call_user_func($cb);
				return $res !== false;
			}
		}
		return false;
	}

	public static function handle_rate_limit_reset_state(): bool {
		$deleted = null;

		$candidates = [
			['Secure_Core_Rate_Limit', 'reset_state'],
			['Secure_Core_Rate_Limit', 'state_reset'],
			['Secure_Core_Rate_Limit_Module', 'reset_state'],
			['secure_core_rate_limit_reset_state'],
		];

		foreach ($candidates as $cb) {
			if (is_callable($cb)) {
				$deleted = call_user_func($cb);
				break;
			}
		}

		// Fallback: delete known option key for state (if used)
		if ($deleted === null) {
			$deleted = 0;
			if (delete_option('secure_core_rate_limit_state')) $deleted++;
		}

		self::audit('rate_limit_state_reset', ['deleted_rows' => is_int($deleted) ? $deleted : 0]);
		return true;
	}

	public static function handle_rate_limit_reset_defaults(): bool {
		$defaults = [
			'enabled' => 1,
			'mode' => 'enforce',
			'window_sec' => 300,
			'max_attempts' => 5,
			'block_sec' => 900,
			'delay_ms' => 750,
		];

		$prev = get_option('secure_core_rate_limit');
		$prev_enabled = is_array($prev) && isset($prev['enabled']) ? (int) $prev['enabled'] : null;
		$prev_mode = is_array($prev) && isset($prev['mode']) ? (string) $prev['mode'] : '';

		update_option('secure_core_rate_limit', $defaults, false);

		// Nice UX: clear state too (if possible)
		$deleted = null;
		$candidates = [
			['Secure_Core_Rate_Limit', 'reset_state'],
			['Secure_Core_Rate_Limit_Module', 'reset_state'],
			['secure_core_rate_limit_reset_state'],
		];

		foreach ($candidates as $cb) {
			if (is_callable($cb)) {
				$deleted = call_user_func($cb);
				break;
			}
		}
		if (!is_int($deleted)) $deleted = 0;

		self::audit('rate_limit_defaults_reset', [
			'deleted_rows' => $deleted,
			'prev_enabled' => $prev_enabled,
			'prev_mode' => $prev_mode,
		]);

		return true;
	}

	private static function audit(string $event, array $ctx = []): void {
		if (class_exists('Secure_Core_Audit') && is_callable(['Secure_Core_Audit', 'log_event'])) {
			Secure_Core_Audit::log_event($event, $ctx);
		}
	}
}

// *** END OF FILE ***
