# Changelog

## 2.0.0
Renamed to **Site Login Guard** and prepared for WordPress.org.

**Rename and migration**
- New name, slug and text domain `site-login-guard`, main file `site-login-guard.php`, prefixes `SLGUARD_` (classes/constants) and `slguard_` / `_slguard_` (options, tables, transients, user meta, hooks, form fields, cookie, JS globals).
- One-time, idempotent, multisite-aware migration on activation and on the DB-version check: `siteguard_options` → `slguard_options`, `siteguard_github_token` → `slguard_github_token`, `{prefix}siteguard_log/ips` → `{prefix}slguard_log/ips`, user meta `_sg_*` → `_slguard_*` (TOTP secret, method, last step, backup codes, fail counters). 2FA enrolments and backup codes keep working.
- Activating Site Login Guard deactivates SiteGuard Security and shows a one-time notice. Legacy data stays until uninstall; `uninstall.php` removes new and legacy names.
- `SITEGUARD_DISABLE` still works next to the new `SLGUARD_DISABLE`. Filters renamed: `siteguard_2fa_required` → `slguard_2fa_required`, `siteguard_update_repo` → `slguard_update_repo`.
- Requires WordPress 6.2 (uses `%i` table placeholders).

**Builds**
- `bin/build.sh github|wporg`: GitHub build keeps the Releases updater and `Update URI`; the WordPress.org build strips the updater class, its require, the Updates tab, the token option, the header and the readme Updates section. The updater require is guarded with `file_exists()`.
- The GitHub updater only installs the release asset `site-login-guard-<ver>-github.zip` (no zipball fallback) and always lands it in `site-login-guard/`. Releases also carry the `siteguard-security-1.1.1.zip` bridge for sites still on 1.1.0.

**Security**
- S1: a successful login no longer resets the IP failure counter; it only forgives failures made against that same account in the current streak.
- S2: IPv6 addresses are counted and locked per /64.
- S3: per-account throttle (default 10 failures/hour from any IP → 15 min), never applied to whitelisted IPs or networks the user logged in from before.
- S4: turning off or changing your own 2FA, replacing the authenticator or regenerating backup codes needs your password or a current authenticator code.
- S5: in-login enrolment secret now lives only inside the 10-minute challenge, and the account email is told when an authenticator is enrolled.
- S6: email notices when 2FA is turned on, off, changed or reset, and when a backup code is used (option, on by default).
- S7: CAPTCHA checks the token's hostname and (v3/Turnstile) action; new "If the provider is down" option (default: let administrator logins through).
- S8: noisy log events are collapsed per IP + event + minute (hit counter); log table capped (default 100 000 rows).
- S9: unlock, unlock all, blacklist, run cleanup, clear logs, repair and check-for-updates are POST forms with nonce + capability.
- S10: the 2FA form carries an HMAC tied to the challenge.
- S11: the 2FA cookie uses the `__Secure-` prefix on HTTPS.
- S12: wrong 2FA codes trigger an escalating cool-down (15 min, doubling, max 24 h).
- S13: CSV export also neutralises cells starting with TAB or CR.
- S14: optional (off by default) block of REST `/wp/v2/users` and `?author=` scans for visitors who are not logged in.

**Fixes**
- F1: "Clear logs" works again (the `case` label was missing since 1.0.0).
- F2: the profile screen no longer writes a pending authenticator key to user meta on every view (short-lived transient, saved only on POST with a correct code).
- F3: the "Resend code" form is no longer nested in `<p id="nav">`.
- F4: dashboard status pills are no longer double-escaped.
- F5: Cloudflare ranges are filterable (`slguard_cloudflare_ranges`) with an optional weekly refresh from cloudflare.com that validates every CIDR before storing.

**WordPress.org readiness**
- Every script and style is enqueued (no inline `<script>`, `<style>` or `onclick`); CAPTCHA settings passed with `wp_add_inline_script`.
- All user-facing strings translated with translators comments; `load_plugin_textdomain()` and `Domain Path` removed.
- Output escaped at the point of output (`wp_kses` with an explicit allow-list for form snippets); every `phpcs:ignore` names its sniff.
- readme.txt in the official format, with an External services section (Google reCAPTCHA, Cloudflare Turnstile, Cloudflare IP list).
- Privacy policy text plus personal data exporter and eraser for the login log.

**Frontend**
- 2FA code input: `autocomplete="one-time-code"`, `inputmode="numeric"`, `pattern`, `maxlength`, `enterkeyhint`, visible label, `aria-describedby` to the instructions, `aria-invalid` + linked error; separate attributes for backup codes; no `autocomplete="off"` on the form.
- Accessible names on QR codes, `aria-label` on the admin tab bar and `aria-current="page"` on the active tab, a `<dialog>` instead of `confirm()`.
- Comment-form CAPTCHA script loads on the first interaction with the form.

## 1.1.0
- Warning in wp-admin when the site is behind Cloudflare but IP detection is still REMOTE_ADDR: SiteGuard was recording the Cloudflare edge IP, so lockouts hit an IP shared by many real visitors and Login Logs / IP lists showed the wrong address. One click switches to CF-Connecting-IP. The same check covers a private proxy / load balancer sending X-Forwarded-For.
- The setting never changes on its own: activation and updates only show the suggestion. Sites already set correctly see no change, and proxy headers are still only trusted from Cloudflare or your trusted proxies.
- Dashboard: Your IP now shows the IP SiteGuard uses and how it was detected, plus the connecting address (REMOTE_ADDR) when it differs.

## 1.0.3
- Repository is now public: updates work without a GitHub token (token field kept as optional).

## 1.0.2
- Dashboard → Updates → **Check again** now also refreshes the GitHub release check.

## 1.0.1
- Test release for the GitHub updater (no functional change).

## 1.0.0
- First release.
- Brute-force lockout per IP with extended lockouts, admin email alerts, atomic counters (safe under concurrent requests).
- Login log with filters, search, CSV export and daily pruning.
- IP whitelist / blacklist (single, range, CIDR, IPv6). Proxy headers only trusted from Cloudflare or configured proxies.
- Custom login messages, generic "username or password incorrect" option.
- CAPTCHA: reCAPTCHA v2 / v3, Cloudflare Turnstile on wp-login, WooCommerce and comments.
- Two-factor: authenticator app, email code, backup codes, required per role (with in-login enrollment), SSO safety net, XML-RPC blocking with application-password support.
- Updates from GitHub Releases inside wp-admin.
