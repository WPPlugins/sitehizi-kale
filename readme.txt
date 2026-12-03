=== SiteHızı Kale ===
Contributors: sitehizi
Tags: security, malware scanner, two-factor authentication, login security, cloudflare
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.9.130
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware and integrity scanning, login protection with two-factor authentication, hardening switches and a Cloudflare settings audit.

== Description ==

SiteHızı Kale is a WordPress security plugin built for small business sites and stores. Every protection is a switch you can turn on and off, and every switch explains in plain words what it does and what it may affect. The admin interface is in Turkish.

All features of the plugin are free and work without an account.

= Scanning =

* Scans core, plugin, theme and upload files for known malware patterns, web shells, cloaked SEO spam and injected redirects.
* Compares WordPress core and WordPress.org plugin files against their official checksums and lists every modified file.
* Scans the database for injected scripts, hidden links and suspicious scheduled tasks, and lets you remove a suspicious scheduled task.
* Detects files that removed plugins and old malware leave behind.
* Each finding explains what was found and what to do next. The plugin does not change or delete your site's files; you decide how to clean them (for example by reinstalling the plugin or restoring a backup).

= Login protection =

* Brute force lockout with progressive bans.
* Two-factor authentication (TOTP, works with Google Authenticator and similar apps) with one-time backup codes. Codes cannot be reused and attempts are limited per user.
* Optional "require 2FA for administrators" policy with a grace period.
* Hidden login address, admin session protection, optional Cloudflare Turnstile on login, comments and WooCommerce checkout.

= Hardening =

Block PHP execution in uploads, disable file editing and plugin installation from the dashboard, hide the user list and version number, disable XML-RPC, security headers, HSTS, protect sensitive files, an IP block list and a crawl-bot brake that blocks vulnerability scanners.

= Vulnerable plugins =

Optional and off by default: checks installed plugins and themes against a public vulnerability database and lists the affected ones on the Health screen with what to do and a link to WordPress' own update screen. The plugin does not change WordPress' update or automatic update behaviour.

= Store protection (WooCommerce) =

Detects and slows down fake-order and card-testing waves, and helps you review and remove fake orders.

= Cloudflare =

If your site uses Cloudflare, you can connect an API token to audit SSL mode, WAF and bot settings, find exposed origin IP addresses, apply recommended rules and switch on an "under attack" mode.

== External services ==

The plugin works without any account. Some optional features talk to the services below. Nothing is sent and nothing is downloaded until you turn the related feature on, click the related button or enter the related credentials.

= Cloudflare =

* Public IP ranges: to recognise the real visitor IP behind Cloudflare the plugin uses a built-in copy of Cloudflare's public IP ranges. The current lists (www.cloudflare.com/ips-v4 and ips-v6) are downloaded, at most once a day, only while a Cloudflare token is connected or after you click "Ölç" on the Cloudflare screen. No data about your site is sent.
* Cloudflare API (api.cloudflare.com): only after you enter a Cloudflare API token. The token is used to read and change your zone settings, DNS records and firewall rules, and to read traffic statistics, when you open the Cloudflare screen, apply a recommendation and in a daily audit while the token is connected.
* Cloudflare DNS over HTTPS (cloudflare-dns.com): your domain name and its subdomains are resolved to check your DNS, email (SPF, DKIM, DMARC) and origin exposure. This runs while a Cloudflare token is connected, or after you click "Ölç" on the Cloudflare screen to check whether your site is behind Cloudflare. That measurement repeats once a day until you click "Günlük ölçümü durdur".
* Trace endpoint (www.cloudflare.com/cdn-cgi/trace): used once when you turn on "under attack" mode, to learn your server's outgoing IP address so it is not blocked.
* Turnstile (challenges.cloudflare.com): only if you enter Turnstile keys and turn it on. The Turnstile script is loaded on the protected forms and the visitor's answer token and IP address are sent to Cloudflare for verification.

Terms: https://www.cloudflare.com/website-terms/ — Privacy: https://www.cloudflare.com/privacypolicy/

= Certificate transparency logs (Cert Spotter, crt.sh) =

Used to find subdomains that may reveal your server's IP address: by the origin exposure check while a Cloudflare token is connected, and by the DNS record list after you click "Ölç" on the Cloudflare screen. Your domain name is sent to api.certspotter.com (operated by SSLMate) and, if that fails, to crt.sh (operated by Sectigo).

* Cert Spotter terms: https://sslmate.com/terms — privacy: https://sslmate.com/privacy
* crt.sh / Sectigo legal: https://www.sectigo.com/legal — privacy: https://www.sectigo.com/privacy-policy

= AI crawler IP lists =

Optional and off by default. Only if you tick "Bot IP adreslerini doğrula" on the AI crawlers screen ("Yapay zekâ botları"), the plugin verifies that a visitor claiming to be a known crawler really comes from that company: it downloads that company's public IP range file at most once a day and caches it. The request is a plain download from your server, so the company sees your server's IP address; no data about your site or your visitors is sent. Turning the option off stops the downloads and deletes the cached lists. While it is off, crawler visits are counted by name only.

* OpenAI (openai.com/gptbot.json, searchbot.json, chatgpt-user.json) — terms: https://openai.com/policies/terms-of-use/ — privacy: https://openai.com/policies/privacy-policy/
* Perplexity (www.perplexity.ai/perplexitybot.json, perplexity-user.json) — terms: https://www.perplexity.ai/hub/legal/terms-of-service — privacy: https://www.perplexity.ai/hub/legal/privacy-policy
* Google (developers.google.com crawler IP range files) — terms: https://policies.google.com/terms — privacy: https://policies.google.com/privacy
* Microsoft Bing (www.bing.com/toolbox/bingbot.json) — terms: https://www.microsoft.com/en-us/legal/terms-of-use — privacy: https://privacy.microsoft.com/en-us/privacystatement
* Apple (search.developer.apple.com/applebot.json) — terms: https://www.apple.com/legal/internet-services/terms/site.html — privacy: https://www.apple.com/legal/privacy/

= Vulnerability database (analiz.sitehizi.com) =

Used by "Bilinen Açık Kontrolü" (known vulnerability check, off by default) and by the vulnerability section of the Health screen. While the switch is on, or while the site is connected to a sitehizi.com panel account (see below), the slug, type (plugin or theme) and version of each installed plugin and theme are sent to https://analiz.sitehizi.com/ twice a day to check them against a public vulnerability database. Your site address and content are not sent.

Terms: https://sitehizi.com/kullanim-kosullari/ — Privacy: https://sitehizi.com/gizlilik-politikasi/

= sitehizi.com panel (panel.sitehizi.com) =

Only used if you paste a site token from a sitehizi.com panel account on the "Bağlantı" screen. While connected:

* a daily check-in is sent with the site token and the installed plugin version;
* the panel checks your domain from outside for blocklist reputation and for hidden or unwanted links (the plugin sends the site token and a short list of your public page paths);
* the IP address of a new administrator login is sent to look up its country for the session protection warning;
* during the Cloudflare origin exposure check, candidate IP addresses and host names are sent so the panel can test them from outside;
* if you click "Bu dosya ne?" on a finding, the content of that file is sent for an AI explanation.

You can remove the connection at any time on the same screen.

Terms: https://sitehizi.com/kullanim-kosullari/ — Privacy: https://sitehizi.com/gizlilik-politikasi/

= sitehizi.com analysis tool (analiz.sitehizi.com) =

Only used if you create a connection key on the "Bağlantı" screen and enter the notification address of the analysis tool. Then new malware findings, the health score and vulnerable component warnings are sent to that address, signed with the key. If you also create an SEO fix connection code, SEO fixes you approve in the analysis tool (meta description, page title, image alt text, currency code in structured data, internal links to redirected pages) are received through a signed REST endpoint and stored as post meta or output rules; post content is not changed.

Terms: https://sitehizi.com/kullanim-kosullari/ — Privacy: https://sitehizi.com/gizlilik-politikasi/

= Signed rule channel =

Only used if you enter a rule channel address on the "Bağlantı" screen. Signed scanner rule sets are downloaded from that address; a rule set whose signature does not verify is never used. No data about your site is sent.

= WordPress.org =

During a scan, the official checksums of WordPress core (api.wordpress.org) and of plugins hosted on WordPress.org (downloads.wordpress.org) are downloaded to compare your files with them.

For the "Sağlık" screen, a daily background task asks the public plugin directory API (api.wordpress.org/plugins/info/) for the last update date and closed status of each installed plugin, sending only its slug, so plugins that are closed or no longer maintained can be flagged. Each answer is kept for seven days. This is the same kind of request WordPress itself makes when checking for updates.

Privacy: https://wordpress.org/about/privacy/

== Installation ==

1. Install and activate the plugin.
2. Open "SiteHızı Kale" in the admin menu and run the first scan.
3. Turn on the protections you want under "Koruma". Each switch can be turned off again at any time.
4. Optional: set up two-factor authentication for your account under "Koruma → Kimlik Doğrulama".

== Frequently Asked Questions ==

= Does it work without a sitehizi.com account? =

Yes. Scanning, login protection, two-factor authentication, hardening and the Cloudflare audit all work on their own.

= I locked myself out. What can I do? =

Add `define('KALE_GUVENLI_MOD', true);` to wp-config.php: the login protections pause until you remove the line.

= Where does the AI crawlers screen read its data from? =

By default only from requests that reach WordPress. For a complete count you can enter the full path of your server's access log on that screen (or define `GHKALE_AIB_LOG_PATH` in wp-config.php). The plugin does not search the server for log files.

= Does the plugin delete or change my files? =

No. Findings are listed with an explanation; cleaning is up to you. The hardening switches only write marked blocks to .htaccess (directory listing, sensitive files, PHP in uploads), and each block is removed when you turn the switch off.

== Screenshots ==

1. Overview: what needs attention first, in order, and the protection checklist.
2. Scan results: each finding explains what it is and what to do next.
3. Hardening switches: every protection can be turned on and off and says what it does.
4. Two-factor authentication setup for your own account.
5. Health: administrator accounts and the vulnerability check (off until you turn it on).

== Third-party libraries ==

* qrcode-generator 1.4.4 by Kazuhiko Arase, MIT license — https://github.com/kazuhikoarase/qrcode-generator
* Figtree, Fraunces, Public Sans and IBM Plex Mono fonts, SIL Open Font License 1.1 — bundled locally, not loaded from Google.

== Changelog ==

= 0.9.130 =
* First release on WordPress.org.
