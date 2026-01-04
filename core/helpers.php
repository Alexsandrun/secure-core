<?php
defined('ABSPATH') || exit;

/**
 * Common helpers (keep tiny and dependency-free).
 */

function secure_core_canonical_host(): string {
	$host = (string) parse_url(home_url(), PHP_URL_HOST);
	$host = strtolower(trim($host));
	$host = rtrim($host, '.');

	// Remove leading www. to prevent false mismatches.
	if (strpos($host, 'www.') === 0) {
		$host = substr($host, 4);
	}

	return $host;
}

function secure_core_bool($v): bool {
	return filter_var($v, FILTER_VALIDATE_BOOLEAN);
}

function secure_core_safe_array($v): array {
	return is_array($v) ? $v : [];
}
