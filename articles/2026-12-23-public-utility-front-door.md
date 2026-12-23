# A Public Utility Became the Front Door: 32 Hours Inside W3C

The hot story today is not a zero-day in a firewall. It is a free web page that checks your HTML. W3C disclosed on 21 December that an attacker broke into its internal infrastructure through the Nu HTML Checker, the open-source software behind its public validator, spent about 32 hours moving through internal systems, and copied the directory that stores hashed account passwords. The maintainers shipped the fix, version 26.12.22, on 22 December. Every W3C account password has been reset. If you run this checker as a web service, and plenty of teams do inside CI pipelines and developer portals, this is your patch window, not a curiosity about somebody else's breach.

## Under the Hood

The flaw is tracked as GHSA-h42g-x9f9-rgvr, rated critical at CVSS 9.8, and it has no CVE identifier. Hold that thought, because it matters later. When the checker runs as a web service, through nu.validator.servlet.Main, vnu.war or the Docker image, its schema and preset request parameters accepted arbitrary schema URLs, data: URLs included. The checker fetched and compiled whatever schema the request named. A Schematron schema gets compiled to XSLT and executed by the bundled Saxon 9.1, which has reflexive Java extension functions enabled. So an XPath expression in an attacker supplied schema could call Java methods directly, java.lang.Runtime.exec() included, and run commands as the user the checker runs as. Calls to unparsed-text() could read local files, because Saxon resolves them without the URI resolver the checker installs.

Exposure depends on how you packaged it, and the advisory is precise about this. The Saxon 9.1 bundled in vnu.jar, vnu.war, the vnu-jar npm package and the Docker image allows the Java calls, and so do Saxon-PE and Saxon-EE. That is full unauthenticated command execution for anyone who can send the service a request. The Maven artifact, nu.validator:validator, declares Saxon-HE, which refuses the reflexive calls, but unparsed-text() still reads any file the service account can read. The command-line checker is not affected by itself, because its schema option takes input from the person running it. But a wrapper service that hands untrusted schema URLs to the CLI, or to SimpleDocumentValidator, inherits the whole problem.

At W3C the sequence is the part I keep rereading. On 19 December the attacker used the flaw to run commands on the validator servers. From there, over the next 32 hours, they moved to other internal systems using SSH keys and system passwords found along the way, including credentials the configuration and backup systems rely on. That gave read access to many servers, the configuration management system and source code repositories. W3C treats everything readable as exposed: the hashed account credentials directory, internal databases with member and participant records, a number of staff and board mailboxes copied or read, internal documents and support tickets including Member-only and Board material, plus source code, configuration and the credentials servers use to talk to each other. The attacker searched the stolen mail for payment, banking and cryptocurrency terms, which W3C reads as a financial motive. There is no evidence so far of misuse, no evidence email was sent from W3C systems, and specifications and published documents were verified unchanged.

Discovery came from an alert about an access token W3C had not created, on 20 December. Access was cut off the same day, with no attacker activity seen after 16:40 UTC. W3C shut down the validator and, as a precaution, the CSS, Internationalization, Feed, RDF and Link checkers too. The validator stays offline until the fix is in and the service runs in a more isolated environment. Version 26.12.22 closes the route properly: the service accepts only schemas it preloads at startup from its presets file and built-in checkers, Schematron support is removed from the bundled jing, and Saxon is no longer bundled or declared as a dependency.

## The Defender's Blind Spot

W3C said the quiet part itself: the attack spread because a single compromised public service could reach too much of the internal network, and because some long-standing credentials gave broad access. That sentence describes half the estates I have ever reviewed. The blind spot is how we classify these services. A validator is a utility. It feels harmless, almost civic. It goes in the asset inventory, if it goes anywhere, as a low criticality web tool. Nobody asks what network it can reach, what keys sit on its host, or why a service whose whole job is parsing untrusted input from the internet shares trust with configuration management and backups.

Three failures stack up here, and only one is the bug. First, a parser of hostile input was reachable to internal systems. Any service that fetches arbitrary URLs by design, which this checker does, should not be able to reach internal services at all. Second, credentials were findable and powerful: SSH keys and system passwords on or near the compromised hosts, including backup and configuration credentials, the two systems that can rebuild or reconfigure everything else. Third, the vulnerability has no CVE. Every scanner, ticketing workflow and patch SLA keyed on CVE identifiers is blind to GHSA-h42g-x9f9-rgvr until a human reads the advisory. If your vulnerability management cannot ingest GitHub Security Advisories, this class of flaw never enters your queue.

## The Actionable Fix

Upgrade any checker web service to 26.12.22 or later today, and treat a previously reachable server as possibly compromised, which is the maintainers' own advice. Check access logs for schema or preset values that are not from your presets file, remembering that POST bodies do not appear in most access logs, so a clean search proves little. Rotate every credential the checker account could read. If you cannot upgrade immediately, take the service away from untrusted clients, or put a reverse proxy in front that rejects any request whose schema or preset parameter is not exactly a presets file value, covering multipart POST bodies as well as query strings, because the checker's own form posts both fields that way.

Then fix the architecture that made one bug worth 32 hours. Put internet-facing parsers, validators, converters and preview services in an isolated segment with no route to internal systems, no standing credentials, and egress only to what the job needs. Move secrets into a dedicated manager with short-lived, scoped tokens, and audit long-standing SSH keys the way you audit privileged accounts. Add GHSA feeds to vulnerability intake next to CVE and KEV. And if you hold a W3C account, set a new password through their recovery page and change it anywhere you reused it, then treat any urgent payment or bank detail change apparently from W3C as suspect until confirmed by voice.

## Detection: IOCs, Sigma and KQL

There are no published attacker IPs or hashes to hunt, so detection is behavioural. Hunt for checker hosts making outbound requests to schema URLs outside your presets, Java processes spawning shells or system commands, the checker account reading SSH keys or configuration files, and new access tokens created outside your normal provisioning path. That last one is what caught this intrusion, a day late. Make it a minutes-level alert.

```yaml
title: Java Checker Service Spawns Shell Or Reads SSH Keys
logsource: {product: linux, category: process_creation}
detection:
  selection_parent:
    ParentImage|endswith: '/java'
    ParentCommandLine|contains: ['nu.validator', 'vnu.jar', 'vnu.war']
  selection_child:
    Image|endswith: ['/sh', '/bash', '/curl', '/wget', '/ssh', '/scp']
  selection_read:
    CommandLine|contains: ['id_rsa', 'id_ed25519', '.ssh/', 'unparsed-text']
  condition: selection_parent and (selection_child or selection_read)
level: critical
```

```kusto
// Hunt from 1 Dec 2026: non-preset schema or preset values hitting a checker
CommonSecurityLog
| where TimeGenerated >= datetime(2026-12-01)
| where RequestURL has_any ("schema=", "preset=", "data:text", "schematron")
| where RequestURL !has_any ("preset=https://validator.w3.org", "preset=http://validator.w3.org")
| project TimeGenerated, SourceIP, DestinationHostName, RequestURL, RequestMethod
| order by TimeGenerated asc
```

Adapt the preset allowlist to your own presets file, and remember the multipart blind spot: if your proxy does not log POST fields, add that logging before you trust an empty result. Pair it with an inventory sweep for vnu.jar, vnu.war, the vnu-jar npm package and the validator Docker image below 26.12.22 anywhere in your estate, including the forgotten instance somebody stood up for a documentation pipeline in 2023.

Sources: W3C, "Security incident of 19-20 December 2026," 21 December 2026 (https://www.w3.org/blog/2026/security-incident-of-19-20-december-2026/); Nu HTML Checker advisory GHSA-h42g-x9f9-rgvr (https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr); The Hacker News coverage, 22 December 2026 (https://thehackernews.com/2026/12/hacker-breaches-w3c-via-critical-html.html).

If your HTML validator can reach your backup credentials, what exactly is it validating, your markup or your segmentation?

- Xyberah Research Team


More detection research from Xyberah: the [IOC and Sigma Library](https://xyberah.com/research/ioc-sigma/) collects searchable rules from this daily series, and the [free defender tools](https://xyberah.com/tools/) include Sigma and KQL builders you can use in your own hunts.
