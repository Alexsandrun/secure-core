<?php
defined('ABSPATH') || exit;

/**
 * Modules registry (core-owned):
 * - register() collects module definitions
 * - boot_all() boots all modules exactly once per request
 * - core decides paid-ness via Secure_Core_Paid_Modules (never trust module flags)
 * - gates:
 *    1) Integrity gate (paid modules with integrity=true)
 *    2) License/Entitlements gate (paid modules)
 * - audits:
 *    module_boot, module_error, module_blocked_license, module_blocked_integrity
 */
final class Secure_Core_Modules {

	private static array $modules = [];
	private static bool $booted_all = false;
	private static array $booted = []; // module_id => status

	/**
	 * Register a module.
	 *
	 * Expected keys:
	 * - id (string) [required]
	 * - name (string)
	 * - boot_cb (callable) [required]
	 * - base_dir (string) root directory for integrity (Pro)
	 */
	public static function register(array $m): void {
		$id = isset($m['id']) ? (string)$m['id'] : '';
		$id = trim($id);
		if ($id === '') return;

		// Prevent duplicates
		if (isset(self::$modules[$id])) return;

		$m += [
			'name' => $id,
			'boot_cb' => null,
			'base_dir' => '',
			'tier' => 'free',
			'requires_entitlement' => false,
			'entitlement_id' => '',
			'requires_integrity' => false,
		];

		// Core decides paid module rules
		$paid = class_exists('Secure_Core_Paid_Modules') ? Secure_Core_Paid_Modules::get($id) : null;
		if ($paid) {
			$m['tier'] = (string)($paid['tier'] ?? 'pro');
			$m['requires_entitlement'] = true;
			$m['entitlement_id'] = (string)($paid['entitlement_id'] ?? $id);
			$m['requires_integrity'] = !empty($paid['integrity']);
		} else {
			$m['tier'] = 'free';
			$m['requires_entitlement'] = false;
			$m['entitlement_id'] = '';
			$m['requires_integrity'] = false;
		}

		self::$modules[$id] = $m;
	}

	public static function boot_all(): void {
		if (self::$booted_all) return;
		self::$booted_all = true;

		foreach (array_keys(self::$modules) as $id) {
			self::boot_one((string)$id);
		}
	}

	public static function boot_one(string $id): void {
		$id = trim($id);
		if ($id === '') return;

		if (isset(self::$booted[$id])) {
			return; // already attempted
		}

		if (empty(self::$modules[$id]) || !is_array(self::$modules[$id])) {
			self::$booted[$id] = 'missing';
			return;
		}

		$m = self::$modules[$id];

		// Gate 1: Integrity (paid + integrity enabled)
		if (!empty($m['requires_integrity'])) {
			$dir = (string)($m['base_dir'] ?? '');
			if ($dir === '' || !class_exists('Secure_Core_Integrity_Pro')) {
				self::$booted[$id] = 'blocked_integrity';
				self::audit('module_blocked_integrity', ['module' => $id, 'reason' => 'integrity_unavailable']);
				return;
			}
			$vr = Secure_Core_Integrity_Pro::verify_module_dir($id, $dir);
			$st = (string)($vr['status'] ?? 'fail');
			if ($st === 'fail') {
				self::$booted[$id] = 'blocked_integrity';
				self::audit('module_blocked_integrity', [
					'module' => $id,
					'reason' => (string)($vr['reason'] ?? 'fail'),
				]);
				return;
			}
			// st === 'unavailable' => allow boot but UI should show warning
		}

		// Gate 2: License/Entitlements (paid modules)
		if (!empty($m['requires_entitlement'])) {
			$ent_id = (string)($m['entitlement_id'] ?? '');
			$ok = ($ent_id !== '' && class_exists('Secure_Core_License') && Secure_Core_License::is_entitled($ent_id));
			if (!$ok) {
				self::$booted[$id] = 'blocked_license';
				self::audit('module_blocked_license', ['module' => $id, 'entitlement_id' => $ent_id]);
				return;
			}
		}

		// Boot
		$cb = $m['boot_cb'] ?? null;
		if (!is_callable($cb)) {
			self::$booted[$id] = 'no_cb';
			self::audit('module_error', ['module' => $id, 'reason' => 'no_boot_cb']);
			return;
		}

		try {
			call_user_func($cb);
			self::$booted[$id] = 'booted';
			self::audit('module_boot', ['module' => $id]);
		} catch (Throwable $e) {
			self::$booted[$id] = 'error';
			self::audit('module_error', [
				'module' => $id,
				'reason' => 'boot_exception',
			]);
		}
	}

	/**
	 * Status map for UI
	 * returns: [id => module_def + boot_status]
	 */
	public static function status_map(): array {
		$out = [];
		foreach (self::$modules as $id => $m) {
			if (!is_array($m)) continue;
			$st = self::$booted[$id] ?? 'not_booted';
			$m['boot_status'] = $st;
			$out[$id] = $m;
		}
		ksort($out);
		return $out;
	}

	private static function audit(string $event, array $ctx = []): void {
		if (class_exists('Secure_Core_Audit')) {
			Secure_Core_Audit::log_event($event, $ctx);
		}
	}
}

// *** END OF FILE ***
