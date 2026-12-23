=== Addon Guard for Elementor ===
Contributors: vodafonv
Tags: elementor, security, audit, hardening, addons
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Audit Elementor addons and widget usage, find unused or vulnerable addons, and apply safe opt-in hardening.

== Description ==

Read-only audit first, opt-in hardening second. No frontend scripts, no firewall, no malware heuristics.

https://youtu.be/pWVp7y_lGQc

* Elementor addon inventory (version, status, available update)
* Widget usage map: which widget is used on which page
* Optional (opt-in) check against Wordfence Intelligence vulnerability data (your own free API key)
* Blocks new script payloads in Elementor data saved by users without unfiltered_html (opt-in)
* Opt-in hardening: hide risky widgets from non-admins, safe file types in uploads of the classic Elementor Pro Form widget (extension and real file content are checked)
* Site Health tests: vulnerable or unused Elementor addons, script protection, form uploads folder (uses only data already stored by the plugin)

== Known limitations ==

* Elementor 4 atomic forms: the upload protection is written for the classic Elementor Pro Form widget. Do not rely on it for atomic forms.
* The widget usage scan does not count atomic forms and atomic containers. Atomic widgets, such as headings and form fields, are counted.
* "Hide risky widgets" removes HTML, Shortcode and Code Highlight from the widget panel only. It does not stop a user from pasting or importing such a widget. To reject scripts, turn on script blocking.
* Script blocking checks users without the unfiltered_html capability. On a single site WordPress gives this capability to Editors, so their saves are not checked.

== Privacy ==

* When script blocking is on, each blocked save is logged with the user ID, page ID, time, and what was blocked. The latest 20 entries are kept for up to 30 days on your site and are never sent anywhere.
* The log works with the WordPress "Export Personal Data" and "Erase Personal Data" tools. Erasing removes the user ID and keeps the event.
* Deleting the plugin deletes the log, the settings and the saved API key.

== External services ==

This plugin can optionally connect to the Wordfence Intelligence Vulnerability Data Feed (by Defiant Inc.) to show known vulnerabilities in installed Elementor addons.

* The feature is OFF by default. It runs only after an administrator enables it and enters their own free API key from wordfence.com.
* What is sent: an HTTPS GET request to https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner with the API key in the Authorization header. No site data, plugin list, user data or URLs are sent — the full public feed is downloaded and matched locally.
* The request identifies itself only as "Addon-Guard-for-Elementor" with the plugin version. As with any request, Wordfence sees the IP address of your server.
* When: once a week via WP-Cron, or when an administrator clicks "Update vulnerability data" or "Update now". After a temporary failure it is repeated up to three times: after 15 minutes, 1 hour and 6 hours.
* Terms: https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/
* Privacy policy: https://www.wordfence.com/privacy-policy/

Vulnerability data is Copyright Defiant Inc. and used under the Defiant licence; CVE records are Copyright The MITRE Corporation.

== Screenshots ==

1. Overview: known vulnerabilities, available updates, blocked script saves, what to do first and how much of each addon is actually used.
2. Addons: every Elementor addon with version, usage, known vulnerabilities and a recommendation, plus widgets left behind by removed addons.
3. Widget usage: which widgets your content uses, which addon registers them and on which pages.
4. Hardening: opt-in protections with a plain explanation of what each one changes, and the vulnerability check settings.
5. Blocked save attempts: a 30-day chart and the latest attempts with user, page and what was blocked.

== Changelog ==

= 1.0.1 =
* Important fix: with "Hide risky widgets" on, HTML, Shortcode and Code Highlight widgets disappeared for visitors, and a page saved by a non-administrator lost them. The widgets now stay on the page and are only hidden from the editor panel. Widgets already lost may be restored from Elementor's revision history.
* Fix: script blocking now also finds javascript: links and event handlers in Elementor 4 atomic elements.
* Fix: the site address is no longer sent to Wordfence in the user agent of the vulnerability data request.
* Fix: a failed vulnerability data download is repeated after 15 minutes, 1 hour and 6 hours instead of a week later. An empty answer no longer replaces the stored data.
* Fix: the daily scan is planned on every site of a network, and network deactivation and uninstall clean every site.
* Fix: PHP 8 error when the page address contained a malformed tab parameter.
* Privacy: entries of the blocked saves log are deleted after 30 days and work with the WordPress export and erase tools.
* Readme: known limitations, including Elementor 4 atomic forms.

= 1.0.0 =
* First public release.
* Overview tab: known vulnerabilities, available updates, what to do first, widgets used vs. loaded.
* Addon audit with usage, recommendations and orphaned widgets.
* Widget usage scan across Elementor content.
* Opt-in hardening: block scripts from users without unfiltered_html, hide risky widgets from non-admins, safe form uploads (Elementor Pro).
* Optional vulnerability check against the Wordfence Intelligence feed.
* Blocked save log with a 30-day chart.
* Site Health tests.

== Upgrade Notice ==

= 1.0.1 =
Fixes "Hide risky widgets" removing HTML, Shortcode and Code Highlight widgets from pages. Update before using this option.
