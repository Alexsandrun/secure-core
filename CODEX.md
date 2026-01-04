## Security Lock v1 UI
- Actions via admin-post:
  - `secure_core_unlock` (nonce action: `secure_core_unlock`)
  - `secure_core_lock` (nonce action: `secure_core_lock`)
- Capability: `manage_options` (temporary)
- Audit v0: writes JSONL to `wp-content/uploads/secure-core/audit.log`

## Audit v0
- Stored as JSONL: `wp-content/uploads/secure-core/audit.log`
- Writer: `Secure_Core_Audit::write(event, context)`
- Current audit events (currently): `action_start`, `action_done`, `action_blocked_locked`
- Action names used so far: `lock_unlock`, `lock_lock`
- Uploads hardening: `wp-content/uploads/secure-core/.htaccess` denies direct access to `.log`/`.jsonl`
- `Secure_Core_Audit::write(event, ctx, actor_id=0)` supports actor override (if actor_id>0, it becomes `actor`)


## Admin UI: Audit Health
- Page: Secure Core
- Shows audit file path and whether it is writable


## Security Actions Runner v0
- File: `core/actions.php`
- Entry: `Secure_Core_Actions::run(action, nonce_action, fn, ctx)`
- Guards:
  - `current_user_can('manage_options')`
  - `check_admin_referer(nonce_action)`
  - blocks dangerous actions when Security Lock is LOCKED (except `lock_unlock`, `lock_lock`)
- Audit events: `action_start`, `action_done`, `action_blocked_locked`
- `action_start` context merges fields: `{ action, ...ctx }` (no nested `ctx` key)
- When blocked by LOCKED: returns 403 and shows an Unlock (30 min) button (nonce-protected)

## Modules Registry v0
- File: `core/modules.php`
- API:
  - `Secure_Core_Modules::register(key, boot_fn)`
  - `Secure_Core_Modules::boot_all()` (once per request)
- Audit: `module_boot`, `module_error`
