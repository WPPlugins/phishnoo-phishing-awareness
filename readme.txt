=== Phishnoo Phishing Awareness ===
Contributors: phishnooeva
Tags: phishing, security awareness, security, dashboard
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Local checker for suspicious links and messages, a guide to spotting and reporting phishing, and a dashboard widget.

== Description ==

[Phishnoo](https://phishnoo.com/) Phishing Awareness helps the administrators and editors of a WordPress site recognise and report phishing. Everything it needs for its main features runs on your own website.

**Check a suspicious link or message**

Paste a link or the text of a suspicious email or chat message. The plugin looks for common warning signs and explains each one in plain language:

* Links that use an "@" sign to hide the real destination
* Links that use a numeric IP address instead of a domain name
* Punycode (xn--) or mixed-alphabet domains that can imitate familiar names
* Link shorteners that hide where a link goes
* Hosts with many subdomains or several hyphens
* Words often used on fake sign-in pages, such as "login", "verify" or "password"
* Links that forward to another address given in their parameters
* Links that point directly to executable, archive or HTML files
* Visible link text that shows a different domain than the link actually opens
* Pressure tactics, requests for passwords or payment details, gift card or bank-detail requests, unexpected attachments, generic greetings and requests for secrecy

The result is a checklist, not a verdict. The pasted text is analysed on your own server. It is not sent anywhere, and links are never opened or visited.

**Dashboard widget**

A dashboard widget shows a daily awareness tip, links to the checker and the guide, and, if you have loaded it, the latest stored sample data.

**How to spot and report phishing**

A short, practical guide on the settings page covers the warning signs to look for, what to do when unsure, and how to report suspicious messages to your IT or security team.

**Optional Phishnoo Sandbox data**

The plugin can show sample security awareness data from the free [Phishnoo Sandbox](https://api.phishnoo.nl/docs/), a developer service that returns synthetic data from a fictional demo company:

* The Human Firewall Score from Deep Reporting, on a 100-point scale
* Aggregate results of an example phishing exercise (recipients, reported, clicked)
* Assigned versus completed training
* With an optional sandbox key: the demo company name and the latest example threat reports

The sandbox is not connected to real Phishnoo customer accounts. The plugin contacts the sandbox only when an administrator presses a load button. No sandbox key is needed for the keyless demo.

The plugin adds nothing to the public side of your website.

= Links =

* [Phishnoo website](https://phishnoo.com/)
* [Plugin documentation](https://api.phishnoo.nl/docs/wordpress/)
* [Phishnoo Sandbox API & MCP docs](https://api.phishnoo.nl/docs/)

== Installation ==

1. In WordPress, go to Plugins > Add New Plugin, search for "Phishnoo Phishing Awareness" and install it, or upload the plugin zip under Plugins > Add New Plugin > Upload Plugin.
2. Activate the plugin.
3. Go to Settings > Phishnoo Awareness to use the checker and read the guide. The dashboard widget appears on the WordPress Dashboard.

== Frequently Asked Questions ==

= Does the checker send the links or messages I paste to Phishnoo? =

No. The checker runs entirely on your own WordPress server. The pasted text is not stored and is not sent to Phishnoo or any other service, and the plugin never opens the links it checks.

= Does the plugin tell me whether a link is safe? =

No. It lists common warning signs and explains them, which helps you decide what to look at more closely. A message without warning signs can still be phishing, so report anything suspicious to your IT or security team.

= Does the plugin contact external servers? =

Only when an administrator presses "Load keyless demo data" or "Load data with saved key" on the settings page. See the External services section below for details.

= Do I need a Phishnoo account or a sandbox key? =

No. The checker, the guide and the dashboard widget work without any account or key. The keyless demo also works without a key. A sandbox key is optional and only adds the demo company name and example threat reports.

= Is the sandbox data real customer data? =

No. The Phishnoo Sandbox returns synthetic data from a fictional demo company. It is not connected to customer systems.

= Does the plugin change anything on the public website? =

No. It only adds a page under Settings and a widget on the admin Dashboard.

== External services ==

This plugin can connect to the Phishnoo Sandbox, a free developer service operated by Phishnoo that provides synthetic security awareness data from a fictional demo company. The connection is optional. It is made only when an administrator chooses to load sample data, and it is not needed for the checker, the guide or the dashboard widget.

**Keyless demo (button "Load keyless demo data")**

* Service: Phishnoo Sandbox keyless demo MCP endpoint, [https://api.phishnoo.nl/mcp/chatgpt](https://api.phishnoo.nl/mcp/chatgpt)
* What is sent: three read requests that name the sample data to return (the Human Firewall Score, example exercise results and training progress). The plugin does not send the pasted text, user accounts, email addresses or site content. As with any web request, the service receives the server's IP address and a user agent string that includes the site address.
* When: only when an administrator presses the button.

**Sandbox key (button "Load data with saved key")**

* Service: Phishnoo Sandbox REST API, [https://api.phishnoo.nl/v1/](https://api.phishnoo.nl/v1/) (routes /me, /scores, /campaigns, /progress and /threats)
* What is sent: the sandbox key saved in the settings, as an authorization header, with read requests for the sample data. The plugin does not send the pasted text, user accounts, email addresses or site content. As with any web request, the service receives the server's IP address and a user agent string that includes the site address.
* When: only when an administrator has saved a sandbox key and presses the button.

The loaded sample data is stored in the WordPress database so it can be shown on the settings page and the dashboard widget until an administrator clears it. The saved sandbox key is stored in the WordPress database and is deleted when the plugin is uninstalled.

Phishnoo privacy policy: [https://phishnoo.com/privacy/](https://phishnoo.com/privacy/)
Phishnoo terms: [https://phishnoo.com/terms/](https://phishnoo.com/terms/)
Phishnoo Sandbox privacy notice: [https://api.phishnoo.nl/privacy](https://api.phishnoo.nl/privacy)
Phishnoo Sandbox terms: [https://api.phishnoo.nl/terms](https://api.phishnoo.nl/terms)

== Screenshots ==

1. The checker lists warning signs found in a pasted message.
2. The settings page with the optional Phishnoo Sandbox sample data.
3. The dashboard widget with the daily awareness tip.

== Changelog ==

= 1.0.1 =
* Added documentation and website links.

= 1.0.0 =
* First release: local checker for suspicious links and messages, guide on spotting and reporting phishing, dashboard widget, and optional Phishnoo Sandbox sample data.

== Privacy ==

The plugin does not track users and does not collect personal data. Text pasted into the checker is processed on your server for that request only and is not saved.
