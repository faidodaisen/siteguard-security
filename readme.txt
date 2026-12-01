=== Site Login Guard ===
Contributors: fidodesign
Tags: security, login, two-factor, brute force, captcha
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Login protection: brute-force lockout, login log, IP lists, CAPTCHA and two-factor authentication (app, email, backup codes).

== Description ==

Site Login Guard keeps the WordPress login safe without an account, an upsell or a cloud service. Everything runs on your own site; the only outside service is the CAPTCHA provider you choose (optional).

**Brute-force protection**

* Lockout per IP address (IPv6 counted per /64 network): max retries, lockout minutes, extended lockout after repeated lockouts, automatic reset. Counters are atomic, so they hold up under many PHP workers.
* A successful login only clears the failures made against that same account, so an attacker cannot reset the counter by logging in to an account of their own.
* Per-account throttle: many failures against one account from many IPs lock that account's password step for a while, but never from IPs where the owner logged in before.
* Application-password failures over REST and XML-RPC are counted too.
* Optional admin email on lockout.

**Login log**

* Success, failed, lockout, blocked, CAPTCHA fail, 2FA fail, backup code used and email failures, with filter, search and CSV export (spreadsheet-formula safe).
* Floods are collapsed (one row per IP and event per minute) and the table has a size limit.
* Daily cleanup in batches.

**IP lists and detection**

* Whitelist and blacklist: single IP, range (a - b), CIDR, IPv6. Whitelist wins.
* IP detection: REMOTE_ADDR (default), Cloudflare (header trusted only from Cloudflare's ranges), X-Forwarded-For / X-Real-IP (trusted only from your proxies). Warns when a site behind Cloudflare or a proxy still reads REMOTE_ADDR, with a one-click fix.

**CAPTCHA**

* Google reCAPTCHA v2 / v3 or Cloudflare Turnstile on wp-login (login, register, lost password), WooCommerce (login, register, lost password, checkout login) and comments.
* Checks the hostname and (v3 / Turnstile) the action of every token. You choose what happens if the provider is unreachable.
* On comment forms the provider script only loads when a visitor starts using the form.

**Two-factor authentication**

* Authenticator app (TOTP with QR set-up), email code and 10 one-time backup codes.
* Required per role (super admins included on multisite); in-login set-up when only the app is allowed.
* Turning 2FA off or changing it needs your password or a current code; users get an email when their 2FA changes or a backup code is used.
* Covers wp-login, WooCommerce, AJAX login forms, the interim "session expired" login, and SSO / social / magic-link plugins. Exempt a trusted integration with the `slguard_2fa_required` filter.
* XML-RPC password logins are refused for 2FA users; application passwords keep working.

**Also**

* Optional: block the REST users list and `?author=` scans for visitors who are not logged in.
* Privacy: suggested privacy policy text, plus personal data export and erase for the login log.
* Multisite: per-site settings, tables and cron; network activation and new sites handled.
* Emergency off switch: `define( 'SLGUARD_DISABLE', true );` in wp-config.php.

**Moving from SiteGuard Security**

Site Login Guard is the new name of the "SiteGuard Security" plugin by Fido Design. On activation it copies the old settings, logs, lockouts and every user's two-factor set-up (authenticator keys and backup codes keep working), switches the old plugin off and tells you once.

== External services ==

This plugin only contacts outside services when you turn the matching feature on.

**Google reCAPTCHA** (when the CAPTCHA provider is reCAPTCHA v2 or v3 and both keys are filled in)

* What it is for: telling humans from bots on the forms you choose (login, registration, lost password, comments, WooCommerce).
* When: the form page loads the script `https://www.google.com/recaptcha/api.js` from Google (for comment forms only after the visitor starts using the form). Google's script may collect browser and interaction data while the visitor is on the page. When the form is submitted, your site sends the CAPTCHA token, your secret key and the visitor's IP address to `https://www.google.com/recaptcha/api/siteverify`.
* Google Terms of Service: https://policies.google.com/terms
* Google Privacy Policy: https://policies.google.com/privacy

**Cloudflare Turnstile** (when the CAPTCHA provider is Turnstile and both keys are filled in)

* What it is for: the same bot check, by Cloudflare.
* When: the form page loads `https://challenges.cloudflare.com/turnstile/v0/api.js` (for comment forms only after the visitor starts using the form). When the form is submitted, your site sends the token, your secret key and the visitor's IP address to `https://challenges.cloudflare.com/turnstile/v0/siteverify`.
* Cloudflare Website Terms of Use: https://www.cloudflare.com/website-terms/
* Cloudflare Privacy Policy: https://www.cloudflare.com/privacypolicy/

**Cloudflare IP ranges** (only when "Refresh Cloudflare IP ranges weekly" is ticked; off by default)

* What it is for: keeping the list of Cloudflare addresses whose CF-Connecting-IP header is trusted up to date.
* When: once a week your site downloads `https://www.cloudflare.com/ips-v4` and `https://www.cloudflare.com/ips-v6`. Nothing about your site or visitors is sent apart from the normal HTTP request.
* Cloudflare Website Terms of Use: https://www.cloudflare.com/website-terms/
* Cloudflare Privacy Policy: https://www.cloudflare.com/privacypolicy/

== Installation ==

1. In wp-admin go to Plugins → Add New, search for "Site Login Guard" and click Install, or upload the zip under Plugins → Add New → Upload Plugin.
2. Activate the plugin. Brute-force protection and the login log start right away with safe defaults.
3. Open **Site Login Guard** in the admin menu to review the Brute Force, IP Lists, CAPTCHA and Two-Factor tabs.
4. Each user sets up two-factor authentication under **Users → Profile**.

If your site is behind Cloudflare or a reverse proxy, follow the yellow notice (or set "Detect IP from" on the Brute Force tab) so lockouts hit the visitor's IP, not the proxy's.

== Frequently Asked Questions ==

= I locked myself out. How do I get back in? =

Add `define( 'SLGUARD_DISABLE', true );` to wp-config.php (the old `SITEGUARD_DISABLE` also works), or rename the plugin folder over FTP/SFTP. Every login check stops; settings stay. Remove the line once you are back in.

= I lost the phone with my authenticator app. =

Use one of your backup codes, or choose "Email me a code instead" if email codes are allowed. Otherwise another administrator can reset your 2FA from your user profile.

= What happens if Google or Cloudflare is down? =

Pick it on the CAPTCHA tab: refuse every submission, let administrator logins through (default), or let everything through. This only applies when the provider cannot be reached; a missing or invalid token is always refused, and brute-force lockouts still apply.

= Does it work with WooCommerce? =

Yes: CAPTCHA and two-factor cover the My Account login, registration, lost password and checkout login.

= Does it work on multisite? =

Yes. Settings, lockouts and logs are per site; two-factor set-up is per user and therefore network-wide.

= Can I keep using the REST API or XML-RPC apps? =

Yes, with application passwords (Users → Profile). XML-RPC password logins are refused for users with 2FA because XML-RPC cannot ask for a code.

== Screenshots ==

1. Dashboard: failed and successful logins, lockouts, current IP detection and locked IPs.
2. Brute Force settings, including the per-account throttle and IP detection.
3. Two-factor code screen on wp-login.php.
4. Setting up an authenticator app on the profile screen.
5. Login log with filters and CSV export.

== Changelog ==

= 2.0.0 =
* Renamed from "SiteGuard Security" to "Site Login Guard" (slug and text domain site-login-guard). Settings, logs, lockouts and 2FA set-ups are copied over automatically; the old plugin is deactivated.
* Security: a successful login no longer resets the IP failure counter; IPv6 counted per /64; new per-account throttle; 2FA changes need your password or a current code; security emails for 2FA changes and backup-code use; CAPTCHA hostname/action checks and a fail-open choice; flood-proof log; POST-only admin actions; HMAC on the 2FA form; __Secure- cookie on HTTPS; escalating cool-down for wrong codes; CSV export also guards TAB/CR.
* New: optional user-enumeration block, optional weekly Cloudflare range refresh, privacy exporter/eraser.
* Fixed: "Clear logs" did nothing; the profile page no longer writes a pending key on every view.
* Accessibility and autofill: one-time-code inputs, labelled QR codes, aria-current tabs, a dialog instead of confirm().
* All scripts and styles are enqueued; CAPTCHA on comments loads on first interaction.
* Requires WordPress 6.2.

= 1.1.0 =
* Warning when the site is behind Cloudflare or a proxy but IP detection is still REMOTE_ADDR, with a one-click fix.

= 1.0.0 =
* First release.

== Upgrade Notice ==

= 2.0.0 =
New name (Site Login Guard) and important security fixes. Your settings and every user's two-factor set-up are migrated automatically. Requires WordPress 6.2.

== Updates ==

This copy updates itself from GitHub Releases (https://github.com/faidodaisen/siteguard-security). It checks every 6 hours and offers new versions in Dashboard → Updates and Plugins. No account or token is needed. The WordPress.org build does not include this updater.
