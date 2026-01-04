<?php
defined('ABSPATH') || exit;

final class Secure_Core_Admin_Menu {

	private const OPT_UI_INTEGRITY_ONLOAD = 'secure_core_ui_integrity_verify_on_load';
	private const OPT_INTEGRITY_SCHEDULE  = 'secure_core_integrity_schedule';

	public static function init(): void {
		add_action('admin_menu', [__CLASS__, 'register_menu']);
	}

	public static function register_menu(): void {
		add_menu_page(
			'Secure Core',
			'Secure Core',
			'manage_security',
			'secure-core',
			[__CLASS__, 'render_page'],
			'dashicons-shield',
			58
		);
	}

	public static function render_page(): void {
		if (!current_user_can('manage_security')) {
			wp_die('Insufficient permissions.');
		}

		self::maybe_handle_ui_post();

		echo '<div class="wrap">';
		echo '<h1>Secure Core</h1>';

		self::card_security_lock();
		self::card_license();
		self::card_modules();
		self::card_integrity_schedule();
		self::card_diagnostics();

		echo '</div>';
	}

	private static function maybe_handle_ui_post(): void {
		if ($_SERVER['REQUEST_METHOD'] !== 'POST') return;
		if (empty($_POST['sc_ui_action'])) return;

		$act = is_string($_POST['sc_ui_action']) ? (string)$_POST['sc_ui_action'] : '';

		if (empty($_POST['_wpnonce']) || !wp_verify_nonce((string)$_POST['_wpnonce'], 'secure_core_ui')) {
			self::notice('error', 'Invalid nonce.');
			return;
		}

		if ($act === 'toggle_integrity_onload') {
			$val = !empty($_POST['integrity_verify_on_load']) ? 1 : 0;
			update_option(self::OPT_UI_INTEGRITY_ONLOAD, $val, false);
			self::notice('success', 'Saved.');
			return;
		}

		if ($act === 'save_integrity_schedule') {
			$s = self::integrity_schedule();
			$s['enabled'] = !empty($_POST['integrity_cron_enabled']) ? 1 : 0;

			$interval = isset($_POST['integrity_interval']) ? (int)$_POST['integrity_interval'] : 86400;
			$allowed = [3600, 21600, 43200, 86400];
			if (!in_array($interval, $allowed, true)) $interval = 86400;

			$s['interval_sec'] = $interval;

			update_option(self::OPT_INTEGRITY_SCHEDULE, $s, false);
			self::notice('success', 'Saved.');
			return;
		}
	}

	private static function ui_integrity_verify_onload(): bool {
		return (bool)get_option(self::OPT_UI_INTEGRITY_ONLOAD, 0);
	}

	private static function integrity_schedule(): array {
		$s = get_option(self::OPT_INTEGRITY_SCHEDULE, []);
		$s = is_array($s) ? $s : [];

		$s += [
			'enabled' => 0,
			'interval_sec' => 86400,
			'last_run_ts' => 0,
			'last_result' => [],
		];
		return $s;
	}

	private static function notice(string $type, string $msg): void {
		$type = in_array($type, ['success','error','warning','info'], true) ? $type : 'info';
		add_action('admin_notices', function () use ($type, $msg) {
			$class = 'notice notice-' . $type;
			echo '<div class="' . esc_attr($class) . '"><p>' . esc_html($msg) . '</p></div>';
		});
	}

	private static function card_security_lock(): void {
		$locked = (class_exists('Secure_Core_Security_Lock') && Secure_Core_Security_Lock::is_locked());

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:820px;">';
		echo '<h2 style="margin:0 0 8px;">Security Lock</h2>';
		echo '<p style="margin:6px 0;"><strong>Status:</strong> ' . ($locked ? '<span style="color:#b00;">LOCKED</span>' : '<span style="color:#0a7;">UNLOCKED</span>') . '</p>';
		echo '<p style="color:#666; margin:6px 0;">Privileged actions require unlock (handled by Actions runner).</p>';
		echo '</div>';
	}

	private static function card_license(): void {
		$state = class_exists('Secure_Core_License') ? Secure_Core_License::state() : [];
		$state = is_array($state) ? $state : [];

		$host = isset($state['site_host']) ? (string)$state['site_host'] : '';
		$host_now = parse_url(home_url(), PHP_URL_HOST);
		$host_mismatch = ($host && $host_now && strtolower((string)$host) !== strtolower((string)$host_now));

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">License</h2>';

		echo '<form method="post" style="margin-top:10px;">';
		echo '<input type="hidden" name="action_id" value="ACT.VAULT.SET_SECRET" />';
		echo '<input type="hidden" name="vault_key" value="license.key" />';
		wp_nonce_field('secure_core_action', '_wpnonce');

		echo '<table class="form-table" role="presentation" style="margin-top:0;">';
		echo '<tr>';
		echo '<th scope="row"><label for="license_key">License Key</label></th>';
		echo '<td>';
		echo '<input name="vault_value" id="license_key" type="password" class="regular-text" placeholder="paste license key" autocomplete="off" />';
		echo '<p class="description">Stored in Vault (encrypted when OpenSSL is available).</p>';
		echo '</td>';
		echo '</tr>';
		echo '</table>';

		echo '<p><button class="button button-primary" type="submit">Save License Key</button></p>';
		echo '</form>';

		echo '<hr />';

		echo '<form method="post" style="margin-top:10px;">';
		echo '<input type="hidden" name="action_id" value="ACT.LICENSE.REFRESH_TOKEN" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<p><button class="button" type="submit">Refresh Entitlements</button></p>';
		echo '</form>';

		if ($host_mismatch && !empty($state['host'])) {
			echo '<div style="margin-top:10px; padding:10px; background:#fff7e6; border:1px solid #f0d39b;">';
			echo '<strong>Note:</strong> Host mismatch detected. After migration, click “Refresh Entitlements”.';
			echo '</div>';
		}

		echo '</div>';
	}

	private static function card_modules(): void {
		$mods = class_exists('Secure_Core_Modules') ? Secure_Core_Modules::status_map() : [];
		$verify_onload = self::ui_integrity_verify_onload();

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Modules</h2>';

		echo '<form method="post" style="margin:10px 0 12px;">';
		echo '<input type="hidden" name="sc_ui_action" value="toggle_integrity_onload" />';
		wp_nonce_field('secure_core_ui', '_wpnonce');
		echo '<label style="display:inline-block; margin-right:14px;">';
		echo '<input type="checkbox" name="integrity_verify_on_load" value="1" ' . checked($verify_onload, true, false) . ' />';
		echo ' Integrity verify on load';
		echo '</label>';
		echo '<button class="button" type="submit">Save</button>';
		echo '<p class="description" style="margin:6px 0 0; color:#666;">Если выключено — показываем кэш Integrity (быстро). Если включено — возможна более высокая нагрузка при открытии этой страницы.</p>';
		echo '</form>';

		$integrity_cache = get_option('secure_core_integrity_cache', []);
		$integrity_cache = is_array($integrity_cache) ? $integrity_cache : [];

		echo '<table class="widefat striped">';
		echo '<thead><tr>';
		echo '<th>Module</th><th>Tier</th><th>License</th><th>Entitled</th><th>Integrity</th><th>Boot</th>';
		echo '</tr></thead><tbody>';

		$self = $integrity_cache['secure_core'] ?? null;
		if (is_array($self)) {
			$st = (string)($self['status'] ?? 'unknown');
			$rs = (string)($self['reason'] ?? '');
			$meta = isset($self['meta']) && is_array($self['meta']) ? $self['meta'] : [];
			$changed = isset($meta['changed']) && is_array($meta['changed']) ? $meta['changed'] : [];
			$missing = isset($meta['missing']) && is_array($meta['missing']) ? $meta['missing'] : [];

			echo '<tr>';
			echo '<td><strong>Secure Core (self)</strong><br><code>secure_core</code></td>';
			echo '<td>core</td>';
			echo '<td>no</td>';
			echo '<td><span style="color:#0a7;">yes</span></td>';

			echo '<td>' . esc_html($st);
			if ($rs !== '') echo '<br><span style="color:#666;">' . esc_html($rs) . '</span>';
			if (!empty($changed)) echo '<br><span style="color:#b00;">changed:</span> <code>' . esc_html(implode(', ', array_slice($changed, 0, 6))) . (count($changed) > 6 ? '…' : '') . '</code>';
			if (!empty($missing)) echo '<br><span style="color:#b00;">missing:</span> <code>' . esc_html(implode(', ', array_slice($missing, 0, 6))) . (count($missing) > 6 ? '…' : '') . '</code>';
			echo '</td>';

			echo '<td><code>always</code></td>';
			echo '</tr>';
		}

		if (!empty($mods)) {
			foreach ($mods as $id => $m) {
				$id = (string)$id;
				$name = (string)($m['name'] ?? $id);

				$paid = class_exists('Secure_Core_Paid_Modules') ? Secure_Core_Paid_Modules::get($id) : null;
				$tier = $paid ? (string)($paid['tier'] ?? 'pro') : (string)($m['tier'] ?? 'free');

				$requires_license = (bool)$paid;
				$ent_id = $paid ? (string)($paid['entitlement_id'] ?? $id) : '';
				$entitled = !$requires_license ? true : (class_exists('Secure_Core_License') ? Secure_Core_License::is_entitled($ent_id) : false);

				$integrity_status = 'n/a';
				$integrity_reason = '';

				if ($paid && !empty($paid['integrity'])) {
					$c = $integrity_cache[$id] ?? null;
					if (is_array($c)) {
						$integrity_status = (string)($c['status'] ?? 'unknown');
						$integrity_reason = (string)($c['reason'] ?? 'cached');
					} else {
						$integrity_status = 'cached:none';
						$integrity_reason = 'not_checked_yet';
					}
				}

				$boot_status = (string)($m['boot_status'] ?? 'unknown');

				echo '<tr>';
				echo '<td><strong>' . esc_html($name) . '</strong><br><code>' . esc_html($id) . '</code></td>';
				echo '<td>' . esc_html($tier) . '</td>';
				echo '<td>' . ($requires_license ? 'yes' : 'no') . '</td>';
				echo '<td>' . ($entitled ? '<span style="color:#0a7;">yes</span>' : '<span style="color:#b00;">no</span>') . '</td>';
				echo '<td>' . esc_html($integrity_status);
				if ($integrity_reason !== '') echo '<br><span style="color:#666;">' . esc_html($integrity_reason) . '</span>';
				echo '</td>';
				echo '<td><code>' . esc_html($boot_status) . '</code></td>';
				echo '</tr>';
			}
		}

		echo '</tbody></table>';
		echo '</div>';
	}

	private static function card_integrity_schedule(): void {
		$s = self::integrity_schedule();

		$enabled = !empty($s['enabled']);
		$interval = (int)($s['interval_sec'] ?? 86400);
		$last_run = (int)($s['last_run_ts'] ?? 0);

		$last_result = $s['last_result'] ?? [];
		$last_result = is_array($last_result) ? $last_result : [];

		$locked = (class_exists('Secure_Core_Security_Lock') && Secure_Core_Security_Lock::is_locked());

		$allowed = [
			3600  => '1 час',
			21600 => '6 часов',
			43200 => '12 часов',
			86400 => '24 часа',
		];

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Integrity по расписанию</h2>';

		echo '<form method="post" style="margin:10px 0 12px;">';
		echo '<input type="hidden" name="sc_ui_action" value="save_integrity_schedule" />';
		wp_nonce_field('secure_core_ui', '_wpnonce');

		echo '<label style="display:inline-block; margin-right:14px;">';
		echo '<input type="checkbox" name="integrity_cron_enabled" value="1" ' . checked($enabled, true, false) . ' />';
		echo ' Включить проверку Integrity по расписанию';
		echo '</label>';

		echo '<label style="display:inline-block; margin-right:14px;">Интервал: ';
		echo '<select name="integrity_interval">';
		foreach ($allowed as $sec => $label) {
			echo '<option value="' . esc_attr((string)$sec) . '" ' . selected($interval, $sec, false) . '>' . esc_html($label) . '</option>';
		}
		echo '</select></label>';

		echo '<button class="button" type="submit">Save</button>';
		echo '<p class="description" style="margin:6px 0 0; color:#666;">Cron tick — hourly, но реальный запуск срабатывает только когда наступит время по выбранному интервалу.</p>';
		echo '</form>';

		echo '<div style="margin:0 0 12px; display:flex; gap:10px; align-items:center; flex-wrap:wrap;">';

		echo '<form method="post" style="margin:0;">';
		echo '<input type="hidden" name="action_id" value="ACT.INTEGRITY.RUN_NOW" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button button-primary" type="submit">Run Integrity now</button>';
		echo '</form>';

		$reset_disabled = $locked ? 'disabled="disabled"' : '';
		$reset_title = $locked ? ' title="Unlock required"' : '';
		$reset_onsubmit = $locked ? 'return false;' : "return confirm('Reset Secure Core baseline? Next run will create a new baseline.');";

		echo '<form method="post" style="margin:0;" onsubmit="' . esc_attr($reset_onsubmit) . '">';
		echo '<input type="hidden" name="action_id" value="ACT.INTEGRITY.RESET_BASELINE" />';
		wp_nonce_field('secure_core_action', '_wpnonce');
		echo '<button class="button" type="submit" ' . $reset_disabled . $reset_title . '>Reset baseline</button>';
		echo '</form>';

		if ($locked) {
			echo '<span style="color:#b00;">Unlock required to reset baseline.</span>';
		} else {
			echo '<span style="color:#666;">Self-check baseline: reset after updates when expected files changed.</span>';
		}

		echo '</div>';

		echo '<hr />';

		echo '<p style="margin:6px 0;"><strong>Последний запуск:</strong> ';
		echo $last_run ? esc_html(gmdate('Y-m-d H:i', $last_run) . ' UTC') : '<span style="color:#666;">ещё не запускалось</span>';
		echo '</p>';

		if (!empty($last_result)) {
			$ts = (int)($last_result['ts'] ?? 0);
			$total = (int)($last_result['total'] ?? 0);
			$ok = (int)($last_result['ok'] ?? 0);
			$fail = (int)($last_result['fail'] ?? 0);
			$un = (int)($last_result['unavailable'] ?? 0);

			echo '<p style="margin:6px 0;"><strong>Результат:</strong> ';
			if ($ts) echo '<code>' . esc_html(gmdate('Y-m-d H:i', $ts) . ' UTC') . '</code> — ';
			echo 'total=' . esc_html((string)$total) . ', ok=' . esc_html((string)$ok) . ', fail=' . esc_html((string)$fail) . ', unavailable=' . esc_html((string)$un);
			echo '</p>';
		} else {
			echo '<p style="margin:6px 0; color:#666;">Результата пока нет.</p>';
		}

		echo '</div>';
	}

	private static function card_diagnostics(): void {
		$diag = class_exists('Secure_Core_Diag') ? Secure_Core_Diag::snapshot() : [];
		$diag = is_array($diag) ? $diag : [];

		echo '<div class="postbox" style="padding:12px 16px; margin-top:12px; max-width:980px;">';
		echo '<h2 style="margin:0 0 8px;">Diagnostics</h2>';

		if (empty($diag)) {
			echo '<p style="color:#666;">Diagnostics module missing.</p>';
			echo '</div>';
			return;
		}

		echo '<table class="widefat striped" style="max-width:980px;">';
		echo '<thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>';

		foreach ($diag as $k => $v) {
			$k = (string)$k;
			$val = is_scalar($v) ? (string)$v : wp_json_encode($v);
			echo '<tr><td><code>' . esc_html($k) . '</code></td><td>' . esc_html($val) . '</td></tr>';
		}

		echo '</tbody></table>';
		echo '</div>';
	}
}

// *** END OF FILE ***
