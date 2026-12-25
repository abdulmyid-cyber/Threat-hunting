# The Security Tool Was the Intruder: Trellix HX, a CVSS 10.0, and No Login Required

Yesterday, 24 December, European cybersecurity agencies warned that three critical flaws in Trellix HX appliances are under active exploitation. Read that sentence again slowly. HX is the endpoint detection and response console, formerly FireEye HX, the box you bought to watch every laptop and server for intruders. Attackers found a way into that box itself, with no login, and Trellix confirmed zero-day exploitation on 5 December after reports from a small number of customers. The worst flaw scores CVSS 10.0, the maximum. If your HX controller, or worse your HX-DMZ appliance, is reachable from the internet this morning, stop reading and go check which Security Content version it is running. Then come back.

## Under the Hood

Three flaws, all in the HX Console, all exploitable over the network without authentication, all listed in the European Union Known Exploited Vulnerabilities catalog since 16 December. CVE-2026-13403, CVSS 10.0, is a server-side request forgery flaw in a PDF generation endpoint that an unauthenticated attacker can use to execute arbitrary commands on the console. CVE-2026-107105, CVSS 9.2, is an authentication bypass where crafted data sent to the console circumvents authorization controls and allows arbitrary file uploads into the security content update directory, with no restrictions. CVE-2026-107101, also 9.2, is an authentication bypass through host header injection that exposes protected information.

Look at that second one again, because it is the one that should keep an EDR owner awake. The security content update directory is where trusted detection content lives before it is pushed down to your fleet. Arbitrary file upload into that directory is not just appliance compromise. It is a position inside your trust chain, upstream of every enrolled endpoint that takes content and instructions from that controller. Add command execution on the console and protected information disclosure, and an attacker does not need to evade your EDR. They can sit where the EDR sits, see what it sees, and potentially decide what it stops seeing.

The Netherlands National Cyber Security Centre, NCSC-NL, put it plainly in advisory NCSC-2026-0568: the vulnerabilities can be exploited without authentication, and it is known from reliable sources that they were exploited. Trellix, in its own advisory, said it released updates to remediate a zero-day vulnerability after reports of active exploitation, and that an unauthenticated user could gain control of an internet-facing HX appliance. Note what is not public: which CVE or combination was used in the real attacks, who the attackers are, and what they did after entry. Trellix has not published indicators of compromise on the advisory page. Customers have to contact Trellix to get them.

The fix timeline matters. Trellix released Hotfix 22 for manual installation on 7 December, began automatically deploying an update to online HX appliances on 12 December, and distributed Security Content packages 999.108 and 999.208 on 14 December. The HX-DMZ appliance, the variant most likely to face the internet because its job is to talk to agents outside the network, got its own hotfix later, on 16 December, with Security Content 999.110 and 999.210. That is eleven days after exploitation was confirmed. The CVE records list HX Console 10.0.5 and earlier as affected, so running the newest console version did not save you. What saves you is the Security Content version and the hotfix level, which is a different number in a different screen, and exactly the kind of detail that gets missed in a holiday change freeze.

One more uncomfortable fact. As of the reporting on 24 December, none of the three flaws was in the CISA Known Exploited Vulnerabilities catalog, even though the EU catalog had listed all three on 16 December and the vendor itself had confirmed exploitation on 5 December. If your patch priority queue is driven only by CISA KEV, this one sat invisible in your queue for weeks while it was being exploited. That is not a criticism of CISA. It is a criticism of any process with a single source of truth for the word exploited.

## The Defender's Blind Spot

The blind spot is that we treat security appliances as part of the furniture of defence, not as part of the attack surface. Firewalls, VPN gateways, EDR consoles, backup servers, identity appliances: we patch them on vendor cadence, expose their management interfaces for convenience, and exclude them from the asset inventory we scan because they are, in our heads, the scanners. Attackers do not share that mental model. A security console is a privileged server with fleet-wide reach, rich telemetry about your estate, trusted channels to every endpoint, and often a management port somebody opened to the internet so agents or admins could reach it. It is close to the ideal first target.

The second blind spot is version theatre. Teams will report that HX is on 10.0.5, the latest, and close the ticket. The vulnerable thing here is not only the console release. It is the Security Content level and the hotfix state, and for HX-DMZ a separate required hotfix that does not arrive by the same automatic route. If your vulnerability scanner checks a banner and your change record checks a release number, neither one proves the appliance is fixed. Only reading the actual Security Content version on the actual appliance proves it.

The third blind spot is trusting the compromised box to clear itself. Trellix guidance points customers to request IOCs and check environments for signs of exploitation, and to rotate PKI keys and redeploy agents if compromise is found. That last step tells you how deep this goes. If the controller's trust material is in question, the agents that trust it are in question. Running a health check on a console that an attacker may control, and believing the green tick, is the appliance equivalent of asking the intruder whether he is still in the building.

## The Actionable Fix

First, verify, do not assume. On every HX appliance, confirm the running Security Content version against the Trellix minimums: 999.108 or 999.208 or higher for HX Primary on the 10.0.x line and 5.3.3, 999.109 or 999.209 or higher for HX Primary 5.3.0 to 5.3.2, and 999.110 or 999.210 or higher for HX-DMZ. For HX-DMZ, Trellix instruction is blunt: disconnect the appliance from the network and apply HX-DMZ HF1. Do that before the meeting about doing that.

Second, shrink the exposure that made this exploitable. Limit direct internet access to the controller, restrict WebUI and SSH access to trusted IP ranges, and limit access to management port 3000. NCSC-NL makes the architectural point: shielding the management interface and its endpoints on a separate management network limits external accessibility and therefore exposure. An EDR console management plane has no business being reachable from general user networks, let alone the open internet. If remote agents need a path in, that path belongs on a hardened DMZ component with the smallest possible surface, and that component gets patched first, not last.

Third, hunt with vendor help, because the IOCs are not public. Contact Trellix, obtain the current indicators, and check your environment, ideally with offline disk image review rather than trusting checks run on the appliance itself. If you find evidence of compromise, rotate PKI keys and redeploy agents as Trellix directs, and treat the telemetry gap seriously: assume the attacker may have seen your detections, your asset list and your investigations. Review what content was pushed to endpoints during the exposure window and whether any agent was told, in effect, to look away.

Fourth, fix the process that let an exploited CVSS 10.0 wait. Add the EU KEV catalog and vendor confirmed exploitation notices to your patch triggers alongside CISA KEV. Put security appliances in the same external attack surface inventory as every other internet-facing system, with an owner and a patch SLA measured in days for unauthenticated flaws. And record the fix evidence that actually matters: Security Content version, hotfix level, exposure state, hunt result. Not just the release number.

## Detection: IOCs, Sigma and KQL

There are no public attacker IPs or hashes for this one, and anyone publishing a list of them today is guessing. The indicators are behavioural. Hunt for unauthenticated requests to the HX Console from untrusted sources, especially requests touching PDF generation functions, file uploads into security content paths outside a change window, and requests with anomalous Host headers that do not match your console hostname. Correlate with appliance outbound connections you cannot explain, new local accounts, content packages you did not schedule, and agent check-in patterns that change after 5 December. Get the Trellix IOC set and run it across network logs, not only on the box.

```yaml
title: Unauthenticated HX Console PDF or Upload Request From Untrusted Source
logsource: {category: webserver}
detection:
  selection_host:
    cs-host|contains: ['hx', 'trellix']
  selection_path:
    cs-uri-stem|contains: ['pdf', 'upload', 'security-content', 'content']
  selection_method:
    cs-method: ['POST', 'PUT']
  filter_trusted:
    c-ip|cidr: ['10.0.0.0/8'] # replace with your management ranges
  condition: selection_host and selection_path and selection_method and not filter_trusted
level: critical
```

```kusto
// Hunt from 1 Dec 2026: HX console requests from outside management ranges
CommonSecurityLog
| where TimeGenerated >= datetime(2026-12-01)
| where DestinationHostName has_any ("hx", "trellix") or DestinationPort == 3000
| where not(ipv4_is_private(SourceIP))
| project TimeGenerated, SourceIP, DestinationHostName, DestinationPort, RequestURL, RequestMethod
| order by TimeGenerated asc
```

Tune both rules to your real console hostnames, paths and management ranges, then keep them. The point is not this one CVE. The point is that any unauthenticated write or command shaped request to a security console from outside the management network should page a human, every time, whatever the CVE of the week is. Also sweep your external surface for HX and HX-DMZ fingerprints, port 3000 exposure, and consoles in subsidiaries or acquired estates that nobody in central security owns. The forgotten EDR console in a branch office still holds keys to that branch.

Sources: The Hacker News, "Attackers Exploit 3 Critical Trellix HX Flaws, Including a CVSS 10.0 Command Execution Flaw," 24 December 2026 (https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html); NCSC-NL advisory NCSC-2026-0568 on Trellix HX Console vulnerabilities, December 2026, as reported by The Hacker News; Trellix security advisory for HX appliances, December 2026, as reported by The Hacker News.

If the tool that watches your endpoints was reachable by the internet with no login, who was watching the watcher?

- Xyberah Research Team

---

More from Xyberah Research: [Attack Surface Management](https://xyberah.com/products/attack-surface-management/) for finding exposed consoles before attackers do, and the [IOC and Sigma Library](https://xyberah.com/research/ioc-sigma/) for detection rules from daily research.
