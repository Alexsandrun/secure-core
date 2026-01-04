<?php
/**
 * Plugin Name: Secure Core
 * Description: Secure Core (always-on security core) with modular architecture and Pro-ready entitlement gates.
 * Version: 0.1.1
 * Author: Secure Core
 * Text Domain: secure-core
 */

defined('ABSPATH') || exit;

// Prevent double-load in edge cases (cache layers, bridges, etc.)
if (defined('SECURE_CORE_LOADED')) {
	return;
}
define('SECURE_CORE_LOADED', true);

// Versioning
if (!defined('SECURE_CORE_VERSION')) {
	define('SECURE_CORE_VERSION', '0.1.1');
}

// Paths
if (!defined('SECURE_CORE_FILE')) {
	define('SECURE_CORE_FILE', __FILE__);
}
if (!defined('SECURE_CORE_BASENAME')) {
	define('SECURE_CORE_BASENAME', plugin_basename(__FILE__));
}
if (!defined('SECURE_CORE_DIR')) {
	define('SECURE_CORE_DIR', plugin_dir_path(__FILE__));
}
if (!defined('SECURE_CORE_URL')) {
	define('SECURE_CORE_URL', plugin_dir_url(__FILE__));
}

// Core bootstrap
$bootstrap = SECURE_CORE_DIR . 'core/bootstrap.php';
if (file_exists($bootstrap)) {
	require_once $bootstrap;
}

if (class_exists('Secure_Core_Bootstrap') && is_callable(['Secure_Core_Bootstrap', 'init'])) {
	Secure_Core_Bootstrap::init();

	// Best-effort audit "loaded" (do not fatal if audit isn't ready)
	if (class_exists('Secure_Core_Audit')) {
		Secure_Core_Audit::log_event('plugin_loaded', ['ver' => SECURE_CORE_VERSION]);
	}
} else {
	add_action('admin_notices', function () {
		if (!current_user_can('manage_options')) return;
		echo '<div class="notice notice-error"><p><strong>Secure Core:</strong> bootstrap missing or invalid (core/bootstrap.php).</p></div>';
	});
}

// *** END OF FILE ***
