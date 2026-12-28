# The Ticket Desk Was the Way In: Halo2Shell Turns a Slack Flag Into SYSTEM

On Sunday evening, a researcher published working exploit code that takes a HaloPSA server from an anonymous web request to NT AUTHORITY\SYSTEM, with no login, no API key and no admin session. Halo Service Solutions applied firewall rules across its hosted platform, then took every hosted instance offline as a precaution at 22:37 UTC on 27 December. By 00:03 UTC on 28 December it said the original flaw was patched and the fix validated, but it kept instances offline because the researcher had published more findings, some of which Halo has since confirmed are valid. A beta release with the fixes was expected in the early hours of 28 December, with a stable release to follow. No CVE has been assigned. No attacks have been confirmed. Halo says its firewall logs show no evidence of breach, and Huntress says it has not seen exploitation in its partners' environments. Read that last sentence carefully. It covers a vendor's hosted logs and one security firm's customers. It says nothing about the self-hosted server sitting on the internet in your estate, and that server is the whole story.

## Under the Hood

HaloPSA is the ticketing, billing and client communication platform that managed service providers and internal IT teams run their service desks on. It does not push scripts to endpoints the way a remote monitoring tool does. It does something quieter and, in the wrong hands, worse. It integrates with nearly everything the IT team runs, and it stores the credentials those integrations need: Microsoft 365, remote monitoring platforms, documentation tools, payment systems. Compromise the ticket desk and you do not just own a database of tickets. You own the keys to every client the provider manages, plus a trusted email address to phish them from.

The chain, which researcher Sean Bales calls Halo2Shell and tested against HaloPSA 2.250.112, is a lesson in how small trust decisions stack. Step one: an unauthenticated POST to /api/Tickets carrying HaloPSA's Slack-import flags, with _importtype set to slack, slips past the check that normally limits what anonymous callers can do. An import path built for convenience becomes an authentication boundary that is not one. Step two: a caller-supplied sqllookup value runs attacker-controlled SQL as the IIS application pool's database login, with read and write access to the HaloPSA database. Step three: that database access mints an administrator API key, registered as an API application named HALOPSA-OP-*, and can optionally reset an administrator password. Step four: with the admin key, the exploit stages files through HaloPSA's email storage and injects a WebKit payload into an email template preview, POST /api/EmailTemplate/preview. HaloPSA renders that preview with its bundled wkhtmltoimage.exe, and the payload gets the renderer to launch cmd.exe and a staged PowerShell script. Step five: the IIS app pool's SeImpersonatePrivilege is abused to escalate to SYSTEM, a reverse shell opens, and the exploit deletes its own staged files.

Notice what is missing from that list. No memory corruption. No exotic bypass. A flag that widens anonymous access, a lookup that trusts caller input, an API key minted from database write access, a template preview that renders attacker HTML with a bundled binary, and a service account holding a privilege it should never have had. Every step is a design decision somebody shipped. Halo's firewall guidance also covers POST /api/kbarticle/vote, which suggests a second entry point with the same flaw, found at 22:19 UTC on 27 December. Halo has not published a complete list of affected versions, so the honest position for self-hosted operators is the one Field Effect stated: treat all self-hosted deployments as potentially vulnerable until the affected versions are confirmed. This is also the second public unauthenticated exploit chain against a core MSP platform in two months, after the Able2Shell chains against N-able N-central in November, from the same researcher. The pattern is not bad luck. It is a target class.

## The Defender's Blind Spot

The first blind spot is treating the PSA as a business application instead of a credential vault with a web front end. Asset inventories list it under ticketing. Attackers list it under initial access to dozens of downstream tenants at once. If your risk register scores HaloPSA by the sensitivity of tickets, you have scored the wrong asset. Score it by everything its integrations can reach, because that is what an admin API key buys.

The second blind spot is anonymous functionality nobody remembers enabling. Slack ticket import, knowledge base voting, email template preview: each is a small feature with a plausible business reason, and each widens the unauthenticated surface. Halo now plans to disable anonymous access and unauthenticated functions when instances come back online, which tells you where the vendor thinks the risk lives. If you cannot list every endpoint your service desk exposes without a login, and say why each one exists, the list an attacker builds will be longer than yours.

The third blind spot is detection that only watches processes. Huntress made this point plainly: the early stages of this chain, database access, the admin API key and the password reset, start no processes at all. Endpoint telemetry cannot rule them out. Only IIS logs and HaloPSA's API application list can. An attacker who stops after taking the database or minting a key leaves a clean process tree and a permanent way back in. Worse, the exploit deletes its staged files, and the password reset is optional, so a tidy server proves nothing. And patching does not remove access gained before the patch: rogue API applications, changed passwords, dropped files and persistence all survive an upgrade.

The fourth blind spot is the hosted shutdown creating false comfort. Halo taking its own instances offline protects hosted customers. It does nothing for self-hosted ones, including the test and UAT servers everyone forgets, the ones without Halo in the name, still answering on the internet with production credentials copied in for testing. That is where this exploit will be used first, if it is used, because that is where nobody is watching on a holiday weekend.

## The Actionable Fix

First, if you self-host HaloPSA, take it offline now and keep it offline until Halo's fixed version is installed. Stop the site and its services, block it from the internet and from the internal network, and include test and UAT instances. That is Halo's guidance and Huntress agrees with it. If you genuinely cannot take it down yet, apply Halo's WAF rules as a stopgap: block POST requests to /api/tickets and /api/kbarticle/vote carrying an _importtype of slack, extra_actions or sqllookup, plus bodies too large to inspect. Treat the WAF as a timer, not a fix. Attackers tweak public exploits to slip past pattern rules, and this code is public.

Second, preserve evidence before you change anything. Snapshot the server and copy the IIS logs before rebooting, patching or cleaning up, because the exploit deletes its own files. Then hunt: API applications you did not create, especially HALOPSA-OP-* or any unfamiliar application with administrator privileges; administrator password changes nobody requested; IIS requests with the user agent Halo2Shell/1.0; an anonymous POST /api/Tickets followed by POST /api/EmailTemplate/preview; unusual files in attachment directories, including staged scripts under Attachments\SentItems; and any wkhtmltoimage.exe process spawning a command interpreter. Search from 20:35 UTC on 27 December, when the code was published, and earlier if your logs allow, because a public release date is not proof nobody had it sooner.

Third, if you find any sign of compromise, isolate the server and engage incident response. Rebuild any machine where code execution on Windows is confirmed. From a clean machine, rotate every password, API key and secret stored in HaloPSA, including Microsoft 365, RMM and documentation integrations, and review those platforms for sign-ins, admin accounts and app consents you did not initiate. Warn clients to verify unexpected password resets, payment changes and software installs arriving from your ticketing email by phone, using a number they already have. An attacker with your ticket desk sends phishing from an address your clients already trust.

Fourth, fix the class, not just the instance. Inventory every anonymous endpoint on every management platform you run and disable the ones without a named business owner. Run the IIS app pool with least privilege and remove SeImpersonatePrivilege where it is not required. Segment the PSA server so it cannot reach client management planes directly, scope integration credentials to the minimum each integration needs, and alert on new API applications and admin password resets as security events, not administration. If you outsource IT, ask your provider today whether they use HaloPSA, whether it is self-hosted, and what they have done since Sunday evening. Their answer is your risk assessment.

## Detection: IOCs, Sigma and KQL

The indicators below come from static analysis of the published exploit code, via Huntress. None have been observed in the wild, and all of them are easy for an attacker to change, so hunt the behaviour, not just the strings: anonymous POST /api/Tickets with _importtype, extra_actions or sqllookup in the body; POST /api/kbarticle/vote with the same fields; POST /api/EmailTemplate/preview shortly after; an API application named HALOPSA-OP-* with the description HALOPSA operator temporary API key; the process tree w3wp.exe to wkhtmltoimage.exe to cmd.exe to powershell.exe; staged scripts matching Attachments\SentItems\r-*.ps1; a helper matching h-*.exe with a --reverse argument; powershell.exe -WindowStyle Hidden -EncodedCommand running as SYSTEM; outbound TCP 4444; and the user agent Halo2Shell/1.0 in IIS logs.

```yaml
title: HaloPSA Anonymous Ticket Request With Import Flags
logsource: {product: iis, service: web}
detection:
  selection:
    cs-method: POST
    cs-uri-stem|contains: /api/Tickets
  keywords:
    - _importtype
    - sqllookup
    - extra_actions
  condition: selection and keywords
level: critical
```

```kusto
// IIS worker spawning the HaloPSA template renderer, then a shell
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName =~ "wkhtmltoimage.exe"
| join kind=inner (
    DeviceProcessEvents
    | where FileName in~ ("cmd.exe", "powershell.exe")
    | where InitiatingProcessFileName =~ "wkhtmltoimage.exe"
  ) on DeviceId
| project Timestamp, DeviceName, FileName, ProcessCommandLine
```

Pair those with a daily report of new HaloPSA API applications and administrator password resets, reviewed by a human, because the quiet stages of this chain are the ones that persist. A clean process hunt with an unreviewed API application list is not a clean bill of health. It is an unasked question.

Sources: Huntress, "Public Halo2Shell Exploit Gives Unauthenticated Attackers SYSTEM Access on HaloPSA Servers," 27 December 2026 (https://www.huntress.com/blog/halo2shell-halopsa); The Hacker News, "Halo Takes Its Entire Hosted PSA Platform Offline After a No-Login Exploit for HaloPSA Goes Public," 28 December 2026 (http://thehackernews.com/2026/12/halo-takes-its-entire-hosted-psa.html); Halo Service Solutions status incident, "Zero day vulnerability found in the /api/tickets endpoint," updates 27 to 28 December 2026. No CVE assigned and no exploitation confirmed at the time of writing; affected version list not yet published by the vendor.

Your ticket desk holds the keys to every client you manage and answers anonymous requests on the internet. Which of those two facts did your last risk assessment actually score?

- Xyberah Research Team

---

More from Xyberah Research: [free defender tools](https://xyberah.com/tools/) for checking your exposed surface, and [AI Penetration Testing](https://xyberah.com/products/ai-penetration-testing/) for testing the anonymous endpoints attackers reach first.
