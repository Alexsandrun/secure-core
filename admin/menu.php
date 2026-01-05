<?php
defined('ABSPATH') || exit;

/**
 * Admin UI (single page)
 * - Security Lock
 * - License/Vault
 * - Modules list
 * - Rate-limit (Login throttling)
 * - Recent login events
 * - Integrity schedule + run now + reset baseline
 * - Diagnostics
 */
final class Secure_Core_Admin_Menu {

	// UI options
	private const OPT_UI_INTEGRITY_ONLOAD = 'secure_core_ui_integrity_verify_on_load'; // 0/1

	// ----------------------------
	// Boot
	// ----------------------------
	public static function init(): void {
		add_action('admin_menu', [__CLASS__, 'register_menu']);
		add_action('admin_init', [__CLASS__, 'maybe_handle_ui_post']);
	}

	public static function register_menu(): void {
		add_menu_page(
			'Secure Core',
			'Secure Core',
			'manage_security',
			'secure-core',
			[__CLASS__, 'render_page'],
			'dashicons-shield-alt',
			65
		);
	}

	// ----------------------------
	// Page render
	// ----------------------------
	public static function render_page(): void {
		self::maybe_handle_ui_post();

		echo '<div class="wrap">';
		echo '<h1>Secure Core</h1>';

		self::card_security_lock();
		self::card_license();
		self::card_modules();
		self::card_rate_limit();
		self::card_recent_login_events();
		self::card_integrity_schedule();
		self::card_diagnostics();

		echo '</div>';
	}

	// ----------------------------
	// UI POST handler (only for sc_ui_action forms)
	// ----------------------------
	public static function maybe_handle_ui_post(): void {
		if ($_SERVER['REQUEST_METHOD'] !== 'POST') return;
		if (empty($_POST['sc_ui_action'])) return;

		$act = is_string($_POST['sc_ui_action']) ? (string)$_POST['sc_ui_action'] : '';

		if (empty($_POST['_wpnonce']) || !wp_verify_nonce((string)$_POST['_wpnonce'], 'secure_core_ui')) {
			self::notice('error', 'Invalid nonce (UI).');
			return;
		}

		if (!current_user_can('manage_security') && !current_user_can('manage_options')) {
			self::notice('error', 'Permission denied.');
			return;
		}

		if ($act === 'save_rate_limit') {
			$opt = [
				'enabled' => !empty($_POST['rl_enabled']) ? 1 : 0,
				'mode' => isset($_POST['rl_mode']) ? sanitize_text_field((string)$_POST['rl_mode']) : 'enforce',
				'window_sec' => isset($_POST['rl_window_sec']) ? (int)$_POST['rl_window_sec'] : 300,
				'max_attempts' => isset($_POST['rl_max_attempts']) ? (int)$_POST['rl_max_attempts'] : 5,
				'block_sec' => isset($_POST['rl_block_sec']) ? (int)$_POST['rl_block_sec'] : 900,
				'delay_ms' => isset($_POST['rl_delay_ms']) ? (int)$_POST['rl_delay_ms'] : 750,
			];

			$allowed_modes = ['enforce', 'monitor', 'safe_bypass'];
			if (!in_array($opt['mode'], $allowed_modes, true)) $opt['mode'] = 'enforce';

			$opt['window_sec'] = max(10, min(3600, $opt['window_sec']));
			$opt['max_attempts'] = max(1, min(200, $opt['max_attempts']));
			$opt['block_sec'] = max(0, min(86400, $opt['block_sec']));
			$opt['delay_ms'] = max(0, min(5000, $opt['delay_ms']));

			update_option('secure_core_rate_limit', $opt, false);
			self::notice('updated', 'Rate-limit settings saved.');
			return;
		}

		if ($act === 'save_integrity_onload') {
			$enabled = !empty($_POST['integrity_verify_on_load']) ? 1 : 0;
			update_option(self::OPT_UI_INTEGRITY_ONLOAD, $enabled, false);
			self::notice('updated', 'Integrity on-load toggle saved.');
			return;
		}

		if ($act === 'save_integrity_schedule') {
			$enabled = !empty($_POST['integrity_cron_enabled']) ? 1 : 0;

			$allowed = [
				3600  => '1h',
				21600 => '6h',
				43200 => '12h',
				86400 => '24h',
			];

			$interval = isset($_POST['integrity_interval']) ? (int)$_POST['integrity_interval'] : 86400;
			if (!isset($allowed[$interval])) $interval = 86400;

			$s = get_option('secure_core_integrity_schedule', []);
			$s = is_array($s) ? $s : [];
			$s['enabled'] = $enabled ? 1 : 0;
			$s['interval_sec'] = $interval;

			update_option('secure_core_integrity_schedule', $s, false);
			self::notice('updated', 'Integrity schedule saved.');
			return;
		}
	}

	// ----------------------------
	// Cards
	// ----------------------------
	private static function card_security_lock(): void {
		$state = get_option('secure_core_lock_state', []);
		$state = is_array($state) ? $state : [];

		$locked = !empty($state['locked']);
		$until_ts = isset($state['until_ts']) ? (int)$state['until_ts'] : 0;

		$can_manage = current_user_can('manage_security') || current_user_can('manage_options');

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Security Lock</h2>';

		echo '<p style="margin:6px 0;"><strong>Status:</strong> ' . ($locked ? '<span style="color:#b00;">LOCKED</span>' : '<span style="color:#0a7;">UNLOCKED</span>') . '</p>';

		if (!$locked && $until_ts > 0) {
			$left = $until_ts - time();
			if ($left < 0) $left = 0;
			echo '<p style="margin:6px 0; color:#666;">Unlock TTL: until <code>' . esc_html(gmdate('Y-m-d H:i:s', $until_ts)) . ' UTC</code> (~' . esc_html((string)ceil($left / 60)) . ' min left)</p>';
		} elseif ($locked) {
			echo '<p style="margin:6px 0; color:#666;">Privileged actions are blocked until you unlock.</p>';
		} else {
			echo '<p style="margin:6px 0; color:#666;">Privileged actions are allowed while unlocked.</p>';
		}

		if ($can_manage) {
			echo '<div style="display:flex; gap:10px; flex-wrap:wrap; margin:10px 0 0;">';

			// Unlock / extend unlock
			echo '<form method="post" style="margin:0; display:flex; gap:8px; align-items:center;">';
			echo '<input type="hidden" name="action_id" value="ACT.SECURITY_LOCK.UNLOCK" />';
			wp_nonce_field('secure_core_action', '_wpnonce');

			echo '<label style="display:flex; gap:6px; align-items:center;">';
			echo '<span style="color:#666;">TTL</span>';
			echo '<select name="ttl_sec">';
			$ttl = 1800;
			$options = [
				900 => '15 min',
				1800 => '30 min',
				3600 => '1 hour',
				14400 => '4 hours',
			];
			foreach ($options as $sec => $label) {
				echo '<option value="' . esc_attr((string)$sec) . '"' . selected($ttl, (int)$sec, false) . '>' . esc_html($label) . '</option>';
			}
			echo '</select>';
			echo '</label>';

			$btn = $locked ? 'Unlock' : 'Extend unlock';
			$cls = $locked ? 'button button-primary' : 'button';
			echo '<button class="' . esc_attr($cls) . '" type="submit">' . esc_html($btn) . '</button>';
			echo '</form>';

			// Lock now
			echo '<form method="post" style="margin:0;">';
			echo '<input type="hidden" name="action_id" value="ACT.SECURITY_LOCK.LOCK" />';
			wp_nonce_field('secure_core_action', '_wpnonce');
			echo '<button class="button" type="submit">Lock now</button>';
			echo '</form>';

			echo '</div>';
		} else {
			echo '<p style="margin:10px 0 0; color:#666;">You do not have permission to manage Security Lock.</p>';
		}

		echo '</div>';
	}

	private static function card_license(): void {
		$state = class_exists('Secure_Core_License') ? Secure_Core_License::state() : [];
		$state = is_array($state) ? $state : [];

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">License / Entitlements</h2>';

		$site_id = class_exists('Secure_Core_License') ? (string)Secure_Core_License::site_id() : '';
		$last = isset($state['last_refresh_ts']) ? (int)$state['last_refresh_ts'] : 0;

		echo '<p style="margin:6px 0;"><strong>Site ID:</strong> <code>' . esc_html($site_id) . '</code></p>';
		echo '<p style="margin:6px 0;"><strong>Last refresh:</strong> ' . ($last > 0 ? esc_html(gmdate('Y-m-d H:i:s', $last)) . ' UTC' : '—') . '</p>';

		echo '<div style="display:flex; gap:10px; flex-wrap:wrap; margin:10px 0 0;">';

		echo '<form method="post" style="margin:0;">';
		echo '<input type="hidden" name="action_id" value="ACT.LICENSE.REFRESH_TOKEN" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button" type="submit">Refresh token / entitlements</button>';
		echo '</form>';

		echo '</div>';
		echo '</div>';
	}

	private static function card_modules(): void {
		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Modules</h2>';

		$st = class_exists('Secure_Core_Modules') ? Secure_Core_Modules::status_map() : [];
		$st = is_array($st) ? $st : [];

		if (empty($st)) {
			echo '<p style="margin:6px 0; color:#666;">No modules registered.</p>';
			echo '</div>';
			return;
		}

		echo '<table class="widefat striped" style="margin-top:8px;">';
		echo '<thead><tr><th>Module</th><th>Tier</th><th>Status</th></tr></thead><tbody>';

		foreach ($st as $id => $info) {
			$info = is_array($info) ? $info : [];
			$name = isset($info['name']) ? (string)$info['name'] : (string)$id;
			$tier = isset($info['tier']) ? (string)$info['tier'] : '';
			$bs = isset($info['boot_status']) ? (string)$info['boot_status'] : '';

			echo '<tr>';
			echo '<td><code>' . esc_html((string)$id) . '</code><br/><span style="color:#666;">' . esc_html($name) . '</span></td>';
			echo '<td>' . esc_html($tier) . '</td>';

			$color = '#666';
			if ($bs === 'booted') $color = '#0a7';
			if (strpos($bs, 'error') !== false) $color = '#b00';

			echo '<td><span style="color:' . esc_attr($color) . ';">' . esc_html($bs) . '</span></td>';
			echo '</tr>';
		}

		echo '</tbody></table>';
		echo '</div>';
	}

	private static function rate_limit_opt(): array {
		$opt = get_option('secure_core_rate_limit', []);
		$opt = is_array($opt) ? $opt : [];
		return array_merge([
			'enabled' => 1,
			'mode' => 'enforce',
			'window_sec' => 300,
			'max_attempts' => 5,
			'block_sec' => 900,
			'delay_ms' => 750,
		], $opt);
	}

	private static function card_rate_limit(): void {
		$opt = self::rate_limit_opt();

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Rate-limit (Login throttling)</h2>';

		echo '<form method="post" style="margin:10px 0 12px;">';
		echo '<input type="hidden" name="sc_ui_action" value="save_rate_limit" />';
		wp_nonce_field('secure_core_ui', '_wpnonce');

		echo '<table class="form-table" role="presentation" style="margin-top:0;">';

		echo '<tr><th scope="row">Enabled</th><td>';
		echo '<label><input type="checkbox" name="rl_enabled" value="1" ' . checked(!empty($opt['enabled']), true, false) . ' /> Enable rate-limit</label>';
		echo '</td></tr>';

		echo '<tr><th scope="row">Mode</th><td>';
		echo '<select name="rl_mode">';
		$m = (string)$opt['mode'];
		echo '<option value="enforce" ' . selected($m, 'enforce', false) . '>enforce (block)</option>';
		echo '<option value="monitor" ' . selected($m, 'monitor', false) . '>monitor (log only)</option>';
		echo '<option value="safe_bypass" ' . selected($m, 'safe_bypass', false) . '>safe_bypass (min impact)</option>';
		echo '</select>';
		echo '</td></tr>';

		echo '<tr><th scope="row">Window (sec)</th><td><input type="number" name="rl_window_sec" value="' . esc_attr((string)$opt['window_sec']) . '" min="10" max="3600" /></td></tr>';
		echo '<tr><th scope="row">Max attempts</th><td><input type="number" name="rl_max_attempts" value="' . esc_attr((string)$opt['max_attempts']) . '" min="1" max="200" /></td></tr>';
		echo '<tr><th scope="row">Block (sec)</th><td><input type="number" name="rl_block_sec" value="' . esc_attr((string)$opt['block_sec']) . '" min="0" max="86400" /></td></tr>';
		echo '<tr><th scope="row">Delay (ms)</th><td><input type="number" name="rl_delay_ms" value="' . esc_attr((string)$opt['delay_ms']) . '" min="0" max="5000" /></td></tr>';

		echo '</table>';

		echo '<p><button class="button button-primary" type="submit">Save</button></p>';
		echo '<p class="description" style="margin-top:0; color:#666;">Reset actions below are handled by Actions runner (may require Unlock).</p>';
		echo '</form>';

		// Reset buttons (Actions runner)
		echo '<div style="display:flex; gap:10px; flex-wrap:wrap; margin:6px 0 10px;">';

		echo '<form method="post" style="margin:0;">';
		echo '<input type="hidden" name="action_id" value="ACT.RATE_LIMIT.RESET_STATE" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button" type="submit">Reset rate-limit state</button>';
		echo '</form>';

		echo '<form method="post" style="margin:0;">';
		echo '<input type="hidden" name="action_id" value="ACT.RATE_LIMIT.RESET_DEFAULTS" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button" type="submit">Reset rate-limit defaults</button>';
		echo '</form>';

		echo '</div>';

		// Recent rate-limit audit events
		$events = self::tail_audit_events(
			[],
			['rate_limit_attempt','rate_limit_delay_applied','rate_limit_hit','rate_limit_blocked','rate_limit_state_reset','rate_limit_defaults_reset'],
			10
		);

		self::render_events_table('Recent rate-limit events (audit)', $events);

		echo '</div>';
	}

	private static function card_recent_login_events(): void {
		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Recent login events (audit)</h2>';

		$events = self::tail_audit_events(
			[],
			['login_success','login_failed'],
			12
		);

		self::render_events_table('Recent login events', $events);

		echo '</div>';
	}

	private static function card_integrity_schedule(): void {
		$s = self::integrity_schedule();

		$enabled = !empty($s['enabled']);
		$interval = (int)($s['interval_sec'] ?? 86400);
		$last_run = (int)($s['last_run_ts'] ?? 0);

		$last_result = $s['last_result'] ?? [];
		$last_result = is_array($last_result) ? $last_result : [];

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Integrity</h2>';

		// Toggle integrity verify on load (UI option)
		$ui_onload = (int)get_option(self::OPT_UI_INTEGRITY_ONLOAD, 0);

		echo '<form method="post" style="margin:10px 0 12px;">';
		echo '<input type="hidden" name="sc_ui_action" value="save_integrity_onload" />';
		wp_nonce_field('secure_core_ui', '_wpnonce');

		echo '<label style="display:inline-flex; gap:8px; align-items:center;">';
		echo '<input type="checkbox" name="integrity_verify_on_load" value="1" ' . checked($ui_onload, 1, false) . ' />';
		echo '<span>Integrity verify on load (heavy)</span>';
		echo '</label>';

		echo '<p><button class="button" type="submit" style="margin-top:8px;">Save</button></p>';
		echo '<p class="description" style="margin-top:0; color:#666;">When disabled, UI shows cached last_result only.</p>';
		echo '</form>';

		// Schedule
		echo '<h3 style="margin:14px 0 6px;">Integrity schedule</h3>';
		echo '<form method="post" style="margin:10px 0 12px;">';
		echo '<input type="hidden" name="sc_ui_action" value="save_integrity_schedule" />';
		wp_nonce_field('secure_core_ui', '_wpnonce');

		echo '<table class="form-table" role="presentation" style="margin-top:0;">';

		echo '<tr><th scope="row">Enabled</th><td>';
		echo '<label><input type="checkbox" name="integrity_cron_enabled" value="1" ' . checked($enabled, true, false) . ' /> Enable WP-Cron runs</label>';
		echo '</td></tr>';

		echo '<tr><th scope="row">Interval</th><td>';
		echo '<select name="integrity_interval">';
		$opts = [
			3600  => '1 hour',
			21600 => '6 hours',
			43200 => '12 hours',
			86400 => '24 hours',
		];
		foreach ($opts as $sec => $label) {
			echo '<option value="' . esc_attr((string)$sec) . '" ' . selected($interval, (int)$sec, false) . '>' . esc_html($label) . '</option>';
		}
		echo '</select>';
		echo '</td></tr>';

		echo '<tr><th scope="row">Last run</th><td>' . ($last_run > 0 ? esc_html(gmdate('Y-m-d H:i:s', $last_run)) . ' UTC' : '—') . '</td></tr>';

		$lr_ts = isset($last_result['ts']) ? (int)$last_result['ts'] : 0;
		$lr_total = isset($last_result['total']) ? (int)$last_result['total'] : 0;
		$lr_ok = isset($last_result['ok']) ? (int)$last_result['ok'] : 0;
		$lr_fail = isset($last_result['fail']) ? (int)$last_result['fail'] : 0;
		$lr_un = isset($last_result['unavailable']) ? (int)$last_result['unavailable'] : 0;
		$lr_dur = isset($last_result['duration_ms']) ? (int)$last_result['duration_ms'] : 0;
		$lr_mode = isset($last_result['mode']) ? (string)$last_result['mode'] : '';

		echo '<tr><th scope="row">Last result</th><td>';
		if ($lr_ts > 0) {
			echo '<code>' . esc_html(gmdate('Y-m-d H:i:s', $lr_ts)) . ' UTC</code> ';
			echo 'total=' . esc_html((string)$lr_total) . ' ok=' . esc_html((string)$lr_ok) . ' fail=' . esc_html((string)$lr_fail) . ' unavailable=' . esc_html((string)$lr_un);
			echo ' dur_ms=' . esc_html((string)$lr_dur) . ' mode=' . esc_html($lr_mode);
		} else {
			echo '—';
		}
		echo '</td></tr>';

		echo '</table>';

		echo '<p><button class="button button-primary" type="submit">Save schedule</button></p>';
		echo '</form>';

		// Actions runner buttons
		echo '<div style="display:flex; gap:10px; flex-wrap:wrap; margin:6px 0 10px;">';

		echo '<form method="post" style="margin:0;">';
		echo '<input type="hidden" name="action_id" value="ACT.INTEGRITY.RUN_NOW" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button" type="submit">Run integrity now</button>';
		echo '</form>';

		echo '<form method="post" style="margin:0;">';
		echo '<input type="hidden" name="action_id" value="ACT.INTEGRITY.RESET_BASELINE" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button" type="submit">Reset integrity baseline</button>';
		echo '</form>';

		echo '</div>';

		echo '</div>';
	}

	private static function card_diagnostics(): void {
		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Diagnostics</h2>';

		$host = isset($_SERVER['HTTP_HOST']) ? (string)$_SERVER['HTTP_HOST'] : '';
		echo '<p style="margin:6px 0;"><strong>Host:</strong> ' . esc_html($host) . '</p>';

		echo '</div>';
	}

	// ----------------------------
	// Helpers
	// ----------------------------
	private static function integrity_schedule(): array {
		$s = get_option('secure_core_integrity_schedule', []);
		$s = is_array($s) ? $s : [];
		return array_merge([
			'enabled' => 0,
			'interval_sec' => 86400,
			'last_run_ts' => 0,
			'last_result' => [],
		], $s);
	}

	private static function tail_audit_events(array $must_have = [], array $events = [], int $limit = 10): array {
		$path = WP_CONTENT_DIR . '/uploads/secure-core/audit.log';
		if (!is_readable($path)) return [];

		$lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		if (!is_array($lines)) return [];

		$out = [];
		$events_map = [];
		foreach ($events as $e) $events_map[$e] = true;

		for ($i = count($lines) - 1; $i >= 0; $i--) {
			$line = trim((string)$lines[$i]);
			if ($line === '') continue;

			$row = json_decode($line, true);
			if (!is_array($row)) continue;

			foreach ($must_have as $k => $v) {
				if (!isset($row[$k]) || $row[$k] !== $v) continue 2;
			}

			if (!empty($events_map)) {
				$ev = isset($row['event']) ? (string)$row['event'] : '';
				if ($ev === '' || !isset($events_map[$ev])) continue;
			}

			$out[] = $row;
			if (count($out) >= $limit) break;
		}

		return array_reverse($out);
	}

	private static function render_events_table(string $title, array $rows): void {
		echo '<h3 style="margin:14px 0 6px;">' . esc_html($title) . '</h3>';

		if (empty($rows)) {
			echo '<p style="margin:6px 0; color:#666;">No events.</p>';
			return;
		}

		echo '<table class="widefat striped" style="margin-top:8px;">';
		echo '<thead><tr><th style="width:220px;">Time (ts)</th><th style="width:220px;">Event</th><th>Details</th></tr></thead><tbody>';

		foreach ($rows as $r) {
			$ts = isset($r['ts']) ? (string)$r['ts'] : '';
			$ev = isset($r['event']) ? (string)$r['event'] : '';
			$ctx = isset($r['ctx']) && is_array($r['ctx']) ? $r['ctx'] : [];

			$details = [];
			foreach ($ctx as $k => $v) {
				if (is_scalar($v)) $details[] = $k . '=' . $v;
			}

			echo '<tr>';
			echo '<td><code>' . esc_html($ts) . '</code></td>';
			echo '<td>' . esc_html($ev) . '</td>';
			echo '<td>' . esc_html(implode(' | ', $details)) . '</td>';
			echo '</tr>';
		}

		echo '</tbody></table>';
	}

	private static function notice(string $type, string $msg): void {
		add_action('admin_notices', function () use ($type, $msg) {
			echo '<div class="notice notice-' . esc_attr($type) . '"><p>' . esc_html($msg) . '</p></div>';
		});
	}
}

// *** END OF FILE ***
