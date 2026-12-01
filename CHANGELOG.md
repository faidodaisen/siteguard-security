# Changelog

## 1.1.1
Bridge release: SiteGuard Security is renamed to **Site Login Guard** (slug `site-login-guard`). The 1.x updater can only update files in `siteguard-security/`, so this version moves you over:
- Downloads `site-login-guard-<version>-github.zip` from the latest GitHub release of this repository (token under SiteGuard → Updates still used for private forks), installs it into `wp-content/plugins/site-login-guard/` with a silent upgrader and activates it (network-wide when SiteGuard was network-active).
- Site Login Guard's activation copies settings, logs, lockouts and every user's 2FA set-up, then deactivates SiteGuard Security.
- Runs on an admin page load (administrators who can install plugins, once, behind a lock) and from a WP-cron event. If the download, install or activation fails, SiteGuard Security stays active and protecting, an admin notice shows the error and a manual-install link, the error is logged, and it retries at most once per 6 hours (backing off to 24 hours). The site is never left without either plugin active.
- With `DISALLOW_FILE_MODS` only the notice is shown. `SITEGUARD_DISABLE` still turns everything off (the bridge included).
- The GitHub updater now only installs this plugin's own asset (`siteguard-security.zip` / `siteguard-security-<ver>.zip`) and no longer falls back to the source zipball, so it can never unpack the renamed plugin into `siteguard-security/`.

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
