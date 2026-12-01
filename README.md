# Site Login Guard

WordPress login protection by Fido Design. Free, no account, no upsell. Formerly **SiteGuard Security** (renamed in 2.0.0 because "SiteGuard" is another vendor's brand).

- Brute-force lockout per IP (IPv6 per /64) plus a per-account throttle, login logs, IP whitelist / blacklist
- CAPTCHA: Google reCAPTCHA v2 / v3, Cloudflare Turnstile (wp-login, WooCommerce, comments)
- Two-factor: authenticator app (TOTP), email code, backup codes, required per role
- Two builds: a GitHub build that updates itself from this repository's Releases, and a WordPress.org build without the updater

Requires WordPress 6.2+ and PHP 7.4+.

## Install on a client site

1. Download `site-login-guard-<version>-github.zip` from the latest [release](../../releases/latest).
2. WP Admin → Plugins → Add New → Upload Plugin.
3. New releases then show up in **Dashboard → Updates** and **Plugins** like any other plugin (checked every 6 hours, or press **Site Login Guard → Updates → Check now**).

### Moving from SiteGuard Security 1.x

Sites that update through the 1.x GitHub updater get the bridge release **1.1.1** first (branch `bridge-1.1.1`). It stays the active, protecting plugin, downloads `site-login-guard-<ver>-github.zip` from this repository, installs it into `wp-content/plugins/site-login-guard/` and activates it; the activation below does the rest. Manual route:


Upload and activate Site Login Guard while SiteGuard Security is still active. On activation it copies:

- the `siteguard_options` settings (and the GitHub token, if any) to `slguard_options`;
- the `{prefix}siteguard_log` and `{prefix}siteguard_ips` rows to `{prefix}slguard_log` / `{prefix}slguard_ips`;
- every user's 2FA data (`_sg_tfa_method`, `_sg_totp_secret`, `_sg_totp_last_step`, `_sg_backup_code`, `_sg_2fa_fails`) to `_slguard_*`. Backup codes keep working (same HMAC scheme).

It then deactivates SiteGuard Security and shows a one-time notice. Legacy data is left in place (so a rollback is possible) and removed when Site Login Guard is deleted. The migration is idempotent and multisite-aware, and also runs on the DB-version check, so network-activated sites and sites created later are covered.

The kill switch `SITEGUARD_DISABLE` is still honoured next to the new `SLGUARD_DISABLE`.

Renamed hooks: the `siteguard_2fa_required` filter is now `slguard_2fa_required`; `siteguard_update_repo` is now `slguard_update_repo`.

## Release order for the rename (do not change)

The 1.1.0 updater installs the first `.zip` asset of the release with the highest tag, and GitHub does not keep asset upload order. The published layout is therefore:

- **v2.0.0**: one asset only, `siteguard-security-1.1.1.zip`. Sites on 1.1.0 pick this release and update to the bridge.
- **v1.1.1**: `siteguard-security-1.1.1.zip` plus `site-login-guard-2.0.0-github.zip`. The bridge looks for `site-login-guard-*-github.zip` in any release, so it finds the 2.0.0 package here.

Rules:

1. Never attach a second `.zip` to the release with the highest tag while any site may still run 1.1.0.
2. Before tagging 2.0.1 or later, confirm no site still runs 1.1.0. Otherwise it would install `site-login-guard-*.zip` into the old folder and the plugin would be deactivated.
3. The release workflow attaches only `site-login-guard-<ver>-github.zip`.

## Builds

```bash
bash bin/build.sh github   # dist/site-login-guard-<version>-github.zip (keeps the GitHub updater + Update URI)
bash bin/build.sh wporg    # dist/site-login-guard-<version>-wporg.zip  (updater stripped)
```

Both are built from `git archive HEAD` (commit first). The wporg build removes `includes/class-slguard-updater.php`, every block between `@slguard-updater-start` / `@slguard-updater-end`, the `Update URI` header and the readme `== Updates ==` section, and fails if anything updater-related is left.

## Release a new version

1. Bump the version in **three** places (the release workflow refuses mismatches):
   - `site-login-guard.php` header `Version:`
   - `define( 'SLGUARD_VERSION', ... )` in the same file
   - `readme.txt` → `Stable tag:`
2. Add a `## x.y.z` section to `CHANGELOG.md` (it becomes the release notes).
3. Commit, then tag and push:
   ```bash
   git tag v2.0.1
   git push origin main --tags
   ```
4. GitHub Actions lints on PHP 7.4–8.4, runs `tests/test-*.php`, builds both zips, attaches the GitHub zip to the release and keeps the wporg zip as a workflow artifact.

No token is needed (public repository). A token under **Site Login Guard → Updates** (or `SLGUARD_GITHUB_TOKEN`) is optional, only for GitHub's hourly API limit or a private fork.

## Tests

```bash
php tests/test-ip.php    # IP detection, IPv6 /64 keys, Cloudflare list validation
php tests/test-csv.php   # CSV formula guard
wp eval-file tests/wp/test-lockout.php   # inside a site with the plugin active: S1/S2/S3 lockout regression
```

## Emergency off switch

`define( 'SLGUARD_DISABLE', true );` (or the old `SITEGUARD_DISABLE`) in `wp-config.php`, or rename the plugin folder, turns every login check off. Settings are kept.
