# Patching Is Not Cleanup: 81 Government Webshells in 13 Hours

I have sat in too many patch meetings where the slide turns green and everyone exhales. Etherscan's disclosure yesterday is the antidote to that feeling. On 14 December it confirmed attackers had exploited some of its servers through NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705), and said the quiet part out loud: patch, rotate keys, then investigate. In that order. If your IIS estate was exposed on 9 December, you do not have a patching task. You have a breach hunt.

## Under the Hood

Microsoft fixed NemesIIS on 8 December. It is a code-injection flaw in classic ASP.NET on .NET Framework — a crafted request path gets attacker-controlled text into source generated during dynamic compilation, and code runs inside the IIS worker process. No login, no click, CVSS 9.8. IIS2Bleed is the slower knife: an out-of-bounds read in HTTP.sys that can leak `web.config`, including the ASP.NET machineKey. Steal that key and you can forge authentication cookies and ViewState and walk back in after the patch, smiling.

Now the part that should change how we plan. Infrawatch reconstructed a campaign, apparently driven by the ARTEX agentic framework or a fork, that went from Microsoft's patch to working webshells on 81 U.S. government servers in under 13 hours, with SYSTEM on 31 of them. The operator's own register listed 144 shells across 92 servers; 123 answered its tests. The agent's task counter advanced by 928 in that window — more than a task a minute, in parallel, while a human defender was probably still waiting for a change window. It built 23 WAF-evading variants of the public proof of concept, dropped a roughly 1.5 KB shell, escalated with EfsPotato and PrintSpoofer, and pulled machine keys. Huntress, meanwhile, counted at least 3,374 impacted servers by 11 December, and ransomware crews have since joined the queue. Two more IIS problems sit on top: the out-of-band CVE-2026-105519 Forms-authentication bypass Microsoft shipped on 10 December, which the .NET update does not fix. Three updates, three different packages, one very tired web team.

## The Defender's Blind Spot

Our mental model still assumes a grace period: patch Tuesday, test Wednesday, deploy next week, feel virtuous. An agent does not respect that calendar. It diffs the patch, wraps the PoC, retries variants until your WAF blinks, and plants persistence before your scanner has even refreshed its plugin feed. Worse, our closure criteria are wrong. "KB installed, server rebooted" says nothing about a shell named `g<10 hex>.aspx` sitting in the webroot, nothing about a stolen machineKey, nothing about database secrets already copied off a county land-records server. Patching closes the door. It does not check who is already inside, and it certainly does not change the locks they copied keys for. Etherscan understood this. Plenty of patch dashboards still do not.

## The Actionable Architecture Fix

Treat any internet-facing classic ASP.NET server that was unpatched between 8 and 10 December as compromised until proven otherwise. Install all three fixes — the .NET Framework update for NemesIIS, the December Windows update for IIS2Bleed, and the 10 December out-of-band update for CVE-2026-105519 — and reboot; verify build numbers, not intentions. Then hunt: diff webroots against a known-good build, rotate machineKeys and every credential the app pool could read, and invalidate sessions. Architecturally, get classic ASP.NET off the internet edge or behind an identity-aware proxy with virtual patching you can push in minutes, and give the app-pool identity nothing worth stealing. Least privilege is boring right up until it is the only thing between a webshell and SYSTEM.

## Detection: IOCs, Sigma and KQL

Reported indicators include the exploit user-agent `nemesiis-cve-2026-142748-poc`, shell contact with the bare user-agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` and nothing after it, response header `X-NemesIIS`, body markers `NEMESIIS-R`, `NEMESIIS-EXEC` and `NEMESIIS-FILE`, shell filenames matching `g[0-9a-f]{10}\.aspx` or `*.q7x` at about 1.5 KB, and `%TEMP%\drv[0-9]{4}.log` / `mrsx[0-9]{4}.logs` host artifacts.

```yaml
title: IIS Worker Process Spawns Shell or Writes ASPX to Webroot
logsource: {product: windows, category: process_creation}
detection:
  selection:
    ParentImage|endswith: '\w3wp.exe'
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\net.exe', '\whoami.exe']
  condition: selection
level: high
```

```kusto
DeviceProcessEvents
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("cmd.exe","powershell.exe","net.exe","whoami.exe")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessCommandLine
```

Pair that with a file-creation hunt for new `.aspx`, `.ashx` and `.q7x` files under webroots since 8 December, and IIS logs searched for the markers above. A clean patch report with no hunt attached is, frankly, fan fiction.

Sources: The Hacker News on Etherscan's 14 December disclosure; Infrawatch research via Cybersecurity News on the ARTEX campaign and indicators; Microsoft/CISA guidance on CVE-2026-105519.

If an agent can go from patch to 81 backdoors before your CAB meeting ends, what exactly is your patch SLA protecting — the servers, or the meeting?

— Abdul Rahman
