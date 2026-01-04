<?php
defined('ABSPATH') || exit;

/**
 * Module: Login Monitor (free)
 * - Logs login_success and login_failed into Audit (JSONL)
 * - Stores masked IP + ip_hash (no full IP storage in core by default)
 */

if (class_exists('Secure_Core_Modules')) {
	Secure_Core_Modules::register([
		'id' => 'login_monitor',
		'name' => 'Login Monitor',
		'base_dir' => __DIR__,
		'boot_cb' => function () {

			add_action('wp_login', function ($user_login, $user) {
				if (!class_exists('Secure_Core_Audit')) return;

				$uid = 0;
				if (is_object($user) && isset($user->ID)) {
					$uid = (int)$user->ID;
				}

				$ip = secure_core_remote_ip();
				Secure_Core_Audit::log_event('login_success', [
					'user_id' => $uid > 0 ? $uid : null,
					'user_login' => is_string($user_login) ? $user_login : '',
					'ip_mask' => $ip ? secure_core_ip_mask($ip) : '',
					'ip_hash' => $ip ? secure_core_ip_hash($ip) : '',
				]);
			}, 10, 2);

			add_action('wp_login_failed', function ($username) {
				if (!class_exists('Secure_Core_Audit')) return;

				$ip = secure_core_remote_ip();
				Secure_Core_Audit::log_event('login_failed', [
					'user_login' => is_string($username) ? $username : '',
					'ip_mask' => $ip ? secure_core_ip_mask($ip) : '',
					'ip_hash' => $ip ? secure_core_ip_hash($ip) : '',
				]);
			}, 10, 1);
		},
	]);
}

if (!function_exists('secure_core_remote_ip')) {
	function secure_core_remote_ip(): string {
		$ip = isset($_SERVER['REMOTE_ADDR']) ? (string)$_SERVER['REMOTE_ADDR'] : '';
		$ip = trim($ip);
		if ($ip === '') return '';
		if (filter_var($ip, FILTER_VALIDATE_IP) === false) return '';
		return $ip;
	}
}

if (!function_exists('secure_core_ip_mask')) {
	function secure_core_ip_mask(string $ip): string {
		if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
			$parts = explode('.', $ip);
			if (count($parts) === 4) {
				return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0';
			}
			return $ip;
		}

		if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
			$parts = explode(':', $ip);
			$keep = array_slice($parts, 0, 4);
			return implode(':', $keep) . '::';
		}

		return $ip;
	}
}

if (!function_exists('secure_core_ip_hash')) {
	function secure_core_ip_hash(string $ip): string {
		$salt = 'secure-core';
		if (class_exists('Secure_Core_License')) {
			$salt = Secure_Core_License::site_id();
		}
		return hash('sha256', $salt . '|' . $ip);
	}
}

// *** END OF FILE ***
