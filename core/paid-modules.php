<?php
defined('ABSPATH') || exit;

/**
 * Core-owned paid modules map.
 * Single source of truth: Pro modules cannot "unset" license requirements.
 */
final class Secure_Core_Paid_Modules {

	public static function map(): array {
		return [
			// module_id => rules
			'vuln_monitor'  => ['tier' => 'pro',        'entitlement_id' => 'vuln_monitor',  'integrity' => true],
			'analytics_pro' => ['tier' => 'pro',        'entitlement_id' => 'analytics_pro', 'integrity' => true],
			'intel'         => ['tier' => 'enterprise', 'entitlement_id' => 'intel',         'integrity' => true],
		];
	}

	public static function get(string $module_id): ?array {
		$map = self::map();
		return $map[$module_id] ?? null;
	}

	public static function is_paid(string $module_id): bool {
		return self::get($module_id) !== null;
	}
}
