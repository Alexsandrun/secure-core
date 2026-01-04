<?php
defined('ABSPATH') || exit;

/**
 * Deprecated loader.
 *
 * This file remains for backward compatibility only.
 * The actual boot sequence is handled by core/bootstrap.php (Secure_Core_Bootstrap).
 *
 * IMPORTANT:
 * - No side effects here.
 * - No requires/includes.
 */
final class Secure_Core_Loader {

	/**
	 * Back-compat entrypoint (no-op).
	 */
	public static function init(): void {
		// Intentionally empty.
	}
}

// *** END OF FILE ***
