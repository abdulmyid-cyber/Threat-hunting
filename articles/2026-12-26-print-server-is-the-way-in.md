# The Print Server Is the Way In: PaperCut Zero-Days, No Patch Until Monday

On 24 December, PaperCut told customers something no vendor wants to say two days before Christmas: attackers are already exploiting multiple unpatched flaws in PaperCut NG and MF, the print management servers sitting in schools, universities and offices everywhere, and the fix will not ship until 23:00 UTC on Monday 28 December. There is no patch to install this weekend. There are no CVE numbers yet. Even the latest builds, 26.0.7 and 25.0.14, are vulnerable. PaperCut's advice until Monday is blunt: block all inbound internet access to the server, including through a reverse proxy, even if that breaks a payment gateway or a web top-up page. If your PaperCut Application Server can be reached from the internet this morning, that is the job. Everything else can wait an hour.

## Under the Hood

PaperCut published its advance notice on 24 December after confidential briefings from security intelligence groups and Anthropic's security research lab. The description matters: complex, AI-generated, multi-step attack chains, already being developed and used against NG/MF, with targeted exploitation of servers reachable from the internet. PaperCut says the timing looks deliberate, aimed at the holiday period when staffing is thin and change freezes are thick. It does not know who the attackers are, and it has not published technical details, CVE identifiers or severity scores. Those arrive with the fixed releases, 26.0.8 and 25.0.15, on 28 December. The bulletin will also cover additional flaws found in PaperCut's own internal review, and the notice does not say whether those have been exploited too.

Two details turn a bad notice into an operational problem. First, being fully patched does not help. Servers on 26.0.7 or 25.0.14, the current releases from the 10 December bulletin, still need Monday's update. Any dashboard showing green because PaperCut was patched two weeks ago is showing you the wrong thing. Second, version 24 and earlier will never get a fix. PaperCut says a backport is not technically feasible and recommends moving to version 26 now, then applying 26.0.8 when it lands. If you are running an old PaperCut because it works and nobody wants to touch printing, Monday is not your patch day. Monday is the day your upgrade project becomes urgent.

PaperCut Hive, Pocket, Mobility Print and Print Deploy are not affected. This is specifically the self-hosted NG and MF Application Server, the one connected to your directory, your copiers, your release stations and, in many estates, a payment system. History says attackers know this target well. As of 24 December, CISA's Known Exploited Vulnerabilities catalog already lists five earlier PaperCut NG/MF flaws, two of them known to have been used in ransomware campaigns. PaperCut has not said whether this campaign is connected to any of them. It does not need to be. The pattern is established: an internet-facing print server is a known, repeatable way into networks that think printing is a facilities problem.

## The Defender's Blind Spot

The blind spot is ownership. PaperCut is usually bought by print services, run by a managed print provider, or inherited by an IT team that sees it as office plumbing. Security teams inventory firewalls, VPNs and identity systems, then forget the print server that somebody published to the internet years ago so a payment gateway, a top-up page or a remote admin could reach it. It rarely appears in the external attack surface review. It often sits on a flat network with directory bind credentials, user identities and trusted connections to devices across every floor. Attackers do not see plumbing. They see an authenticated, directory-connected server with a web interface and a holiday staffing gap.

The second blind spot is believing a reverse proxy or a non-standard port counts as protection. PaperCut explicitly includes servers published through a reverse proxy in its block-it advice, and warns that hiding the address or moving ports does not protect the server. Turning off unused features does not remove the exposure either. The chain is multi-step and undisclosed, so any mitigation based on guessing which feature is involved is fiction. Reachability is the control. If untrusted people can reach the Application Server, including from student, guest or BYOD networks inside your own building, treat it as exposed.

The third blind spot is waiting for a CVE before acting. There is no CVE, no CVSS score and no KEV entry for these flaws yet, so a vulnerability queue sorted by score will rank this below almost everything else on your desk. That ranking is backwards. A vendor-confirmed, actively exploited zero-day chain with no patch outranks a scored flaw with a patch available. If your process needs a number before it moves, the process is the vulnerability.

## The Actionable Fix

First, find every Application Server today, including test servers, site servers and any instance a managed print provider runs for you. Record the version from the About page, the owner, and every path by which the internet can reach it: firewall rules, NAT and port forwards, reverse proxy and load balancer configs, cloud security groups. Default PaperCut web ports are 9191 and 9192, but check 80 and 443 too, because proxies hide things. Test from outside your network against your own public addresses, and do not trust an internal diagram drawn before the last office move.

Second, block inbound internet access now and accept the service impact in writing. Remove the port forwards and proxy routes, restrict the server to the internal networks that genuinely need it, and put remote administration behind a VPN limited to named administrators. If a payment gateway or top-up page depends on that exposure, that dependency gets a named owner and a four-day plan, not an exception. PaperCut's own hardening guidance says the Application Server web interfaces should never be exposed directly to the internet. Monday's patch does not change that sentence. Keep the block after patching and make somebody argue, with evidence, for reopening it.

Third, hunt before you patch, because a patch does not remove an account or a plugin an attacker already added. Work through PaperCut's signs of compromise: admin or user accounts nobody recognises, accounts added and then removed, unexpected changes to administrator privileges, scan actions, Site Servers or settings nobody can explain, unfamiliar plugin files in the server/lib-ext directory, a missing, truncated or modified server.log, unexplained service restarts, outbound connections from the Application Server to addresses you do not know, and any security tool alert involving the server. Preserve logs and the install folder before you change anything. If you find signs, PaperCut's advice is to secure current backups, wipe and rebuild the Application Server, restore from a clean backup taken before the suspicious activity, and start incident response. Rotate the credentials the server holds, including directory bind accounts and payment gateway keys.

Fourth, book the upgrade now. Name who installs 26.0.8 or 25.0.15 shortly after 23:00 UTC on 28 December, who confirms it, and who covers if that person is on leave. PaperCut warns that automated tools now turn a published fix into a working attack within 24 to 48 hours, so the release itself starts a second clock. If a provider runs your PaperCut, get the commitment and the confirmation in writing. If you are on version 24 or earlier, start the move to version 26 this week or take the server off every untrusted network. There is no third option coming.

## Detection: IOCs, Sigma and KQL

No attacker IPs, hashes or network signatures have been published, and anyone selling you a list today is guessing. The indicators are behavioural, and they are good ones. Hunt for PaperCut account creation followed by deletion or privilege change, new files in server/lib-ext, gaps or truncation in server.log followed by a restart, and outbound connections from the Application Server to anything that is not a copier, your directory, a print provider or PaperCut licensing. Pull firewall and proxy logs from at least 1 December. If you run EDR on the server, look for the PaperCut service starting shells, script interpreters or download tools.

```yaml
title: PaperCut Application Server Spawns Shell or Script Interpreter
logsource: {category: process_creation, product: windows}
detection:
  selection_parent:
    ParentImage|contains: ['papercut', 'pc-server']
  selection_child:
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe', '\certutil.exe', '\curl.exe']
  condition: selection_parent and selection_child
level: critical
```

```kusto
// Hunt from 1 Dec 2026: inbound internet traffic to PaperCut, and odd outbound from it
CommonSecurityLog
| where TimeGenerated >= datetime(2026-12-01)
| where DestinationPort in (9191, 9192) and not(ipv4_is_private(SourceIP))
| project TimeGenerated, SourceIP, DestinationHostName, DestinationPort, RequestURL, RequestMethod
| order by TimeGenerated asc
```

Adapt the process rule to your platform and service names, and pair it with a file integrity alert on server/lib-ext and server.log. Keep both after Monday. The next PaperCut chain will also arrive before its CVE does, and the detection that saves you is the one watching the server's behaviour, not the one waiting for a signature. Sweep your external surface for PaperCut fingerprints at the same time, including subsidiaries and acquired sites. The forgotten print server in a branch office still holds directory credentials for that branch.

Sources: PaperCut, "Advance notice: PaperCut NG/MF security update scheduled for Tuesday, 29 December 2026," 24 December 2026, as summarised by Tenable; Tenable Research Special Operations, "Frequently Asked Questions About PaperCut NG/MF Zero-Day Vulnerabilities," 24 December 2026, updated 25 December 2026 (https://www.tenable.com/blog/frequently-asked-questions-about-papercut-ngmf-zero-day-vulnerabilities); The Hacker News reporting on PaperCut active exploitation, 24 December 2026.

If the server that manages your printing can be reached by the whole internet and the patch does not exist until Monday, what exactly is your plan for the weekend?

- Xyberah Research Team

---

More from Xyberah Research: the [KEV Tracker](https://xyberah.com/research/kev-tracker/) for exploited flaws that cannot wait for a score, and [free defender tools](https://xyberah.com/tools/) for checking your exposed surface.
