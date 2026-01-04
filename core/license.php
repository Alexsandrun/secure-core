<?php
defined('ABSPATH') || exit;

/**
 * Entitlements / licensing (offline verification).
 * - Token SCET (RS256) verified locally using PUBLIC_KEYS
 * - site_id binding is strict
 * - site_host binding is "soft" for stability (warn/UI), hard binding enforced at server download URLs.
 */
final class Secure_Core_License {

	private const OPT_SITE_ID = 'secure_core_site_id';
	private const OPT_TOKEN   = 'secure_core_entitlements_token';
	private const OPT_STATE   = 'secure_core_entitlements_state';

	private const GRACE_SECONDS = 14 * DAY_IN_SECONDS;

	/**
	 * kid => RSA public key (PEM).
	 * TODO: replace with your real public keys (keep 2 keys for smooth rotation).
	 */
	private const PUBLIC_KEYS = [
		'k1' => "-----BEGIN PUBLIC KEY-----\n...YOUR_RSA_PUBLIC_KEY...\n-----END PUBLIC KEY-----\n",
		// 'k2' => "-----BEGIN PUBLIC KEY-----\n...NEXT_PUBLIC_KEY...\n-----END PUBLIC KEY-----\n",
	];

	public static function site_id(): string {
		$id = get_option(self::OPT_SITE_ID, '');
		if (is_string($id) && preg_match('/^[a-f0-9-]{20,64}$/i', $id)) {
			return $id;
		}
		$id = function_exists('wp_generate_uuid4') ? wp_generate_uuid4() : bin2hex(random_bytes(16));
		add_option(self::OPT_SITE_ID, $id, '', false);
		return $id;
	}

	public static function token(): string {
		$t = get_option(self::OPT_TOKEN, '');
		return is_string($t) ? $t : '';
	}

	public static function state(): array {
		$s = get_option(self::OPT_STATE, []);
		return is_array($s) ? $s : [];
	}

	public static function is_entitled(string $entitlement_id): bool {
		$token = self::token();
		if ($token === '') {
			return false;
		}

		$claims = self::verify_token($token);
		if (!$claims) {
			return self::is_within_grace();
		}

		if (($claims['site_id'] ?? '') !== self::site_id()) {
			return false;
		}

		$exp = (int)($claims['exp'] ?? 0);
		$now = time();
		if ($exp > 0 && $now > $exp) {
			return self::is_within_grace($exp);
		}

		$ent = $claims['ent'] ?? [];
		return is_array($ent) && in_array($entitlement_id, $ent, true);
	}

	/**
	 * Verify SCET token signature and return claims.
	 * Returns null on any failure.
	 */
	public static function verify_token(string $token): ?array {
		$parts = explode('.', $token);
		if (count($parts) !== 3) return null;

		[$h64, $p64, $s64] = $parts;

		$header_json  = self::b64url_decode($h64);
		$payload_json = self::b64url_decode($p64);
		$sig          = self::b64url_decode($s64, true);

		if ($header_json === null || $payload_json === null || $sig === null) return null;

		$header  = json_decode($header_json, true);
		$payload = json_decode($payload_json, true);
		if (!is_array($header) || !is_array($payload)) return null;

		if (($header['typ'] ?? '') !== 'SCET') return null;
		if (($header['alg'] ?? '') !== 'RS256') return null;
		if ((int)($header['ver'] ?? 0) !== 1) return null;

		$kid = (string)($header['kid'] ?? 'k1');
		$pub_pem = self::PUBLIC_KEYS[$kid] ?? '';
		if ($pub_pem === '') return null;

		if (($payload['iss'] ?? '') !== 'secure-core') return null;
		if ((int)($payload['ver'] ?? 0) !== 1) return null;

		if (!self::verify_rs256($h64 . '.' . $p64, $sig, $pub_pem)) {
			return null;
		}

		// Soft host check for UX only (do not hard-block).
		self::update_host_mismatch_flag($payload);

		return $payload;
	}

	public static function store_token(string $token): array {
		$claims = self::verify_token($token);
		if (!$claims) {
			return ['ok' => false, 'error' => 'ERR_TOKEN_INVALID'];
		}
		if (($claims['site_id'] ?? '') !== self::site_id()) {
			return ['ok' => false, 'error' => 'ERR_SITE_ID_MISMATCH'];
		}

		$exp = (int)($claims['exp'] ?? 0);
		$now = time();

		update_option(self::OPT_TOKEN, $token, false);

		$state = [
			'last_ok_ts' => $now,
			'exp_ts' => $exp,
			'grace_until_ts' => $exp > 0 ? ($exp + self::GRACE_SECONDS) : ($now + self::GRACE_SECONDS),
			'status' => 'ok',
			'host_mismatch' => 0,
			'last_error' => '',
		];
		update_option(self::OPT_STATE, $state, false);

		return ['ok' => true];
	}

	private static function update_host_mismatch_flag(array $payload): void {
		$token_host = isset($payload['site_host']) ? strtolower((string)$payload['site_host']) : '';
		if ($token_host === '') return;

		$local = function_exists('secure_core_canonical_host') ? strtolower(secure_core_canonical_host()) : '';
		if ($local === '') return;

		$state = self::state();
		$state['host_mismatch'] = ($token_host !== $local) ? 1 : 0;
		update_option(self::OPT_STATE, $state, false);
	}

	private static function verify_rs256(string $data, string $sig, string $pub_pem): bool {
		if (!function_exists('openssl_verify') || !function_exists('openssl_pkey_get_public')) {
			return false;
		}
		$pub = openssl_pkey_get_public($pub_pem);
		if (!$pub) return false;
		return openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256) === 1;
	}

	private static function is_within_grace(int $exp = 0): bool {
		$state = self::state();
		$now = time();

		if ($exp > 0) {
			return $now <= ($exp + self::GRACE_SECONDS);
		}

		$grace_until = (int)($state['grace_until_ts'] ?? 0);
		return $grace_until > 0 && $now <= $grace_until;
	}

	private static function b64url_decode(string $in, bool $binary = false): ?string {
		$in = str_replace(['-', '_'], ['+', '/'], $in);
		$pad = strlen($in) % 4;
		if ($pad) $in .= str_repeat('=', 4 - $pad);

		$out = base64_decode($in, true);
		if ($out === false) return null;
		return $out;
	}
}
