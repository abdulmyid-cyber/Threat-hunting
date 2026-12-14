# Your Dev Server Was Never "Just Local": Vite, Havoc, and the Secrets Sitting Next to It

Every security team I know has had this argument with engineering, usually at 6 p.m. on a Friday: "It's only a dev server." Then somebody adds `--host` so a colleague can preview a build, a reverse proxy gets pointed at it for a demo, and nobody removes either. Today, 14 December, is CISA's federal deadline for CVE-2026-140097 in Vite. Attackers have already turned exposed dev servers into Havoc implants. "Only a dev server" is doing a lot of dishonest work in that sentence.

## Under the Hood

The bug itself is almost embarrassingly classic, which is why I like it as a teaching case. Vite's dev server creates internal virtual modules — `__vite-browser-external:` for Node built-ins the browser can't use, `__vite-optional-peer-dep:` for missing optional peers — and appends a suffix derived from the requested module. That suffix, attacker-controlled if you can reach the server, was embedded into generated JavaScript without proper escaping. CWE-116, improper output encoding. One crafted, unauthenticated request to `/@id/__vite-browser-external:` or the optional-peer equivalent, and the identifier stops being data and becomes code the server trusts. CVSS 4.0 scores it 9.1: network-reachable, no privileges, no user interaction. The one real precondition is exposure — the dev server has to be bound beyond loopback with `--host` or `server.host`. In my experience that precondition is met far more often than asset inventories admit.

The timeline should sting a little. Vite shipped fixes on 9 November and published advisory GHSA-p4f5-76q4-ffq7 on 10 November. VulnCheck dates first exploitation to 1 December — early payloads reading environment variables, a fuller backdoor by 2 December, scanning at scale from 5 December, from more than 700 source IPs. Unit 42 published an intrusion on 10 December, and CISA added the flaw to Known Exploited Vulnerabilities on 11 December with forensic triage required and today's deadline. A month between fix and federal deadline, and the attackers still found enough exposed servers to bother industrialising it.

What Unit 42 saw after entry is not script-kiddie noise. Recon first — `whoami`, `hostname` — then an egress test with curl and PowerShell to 167.254.242[.]39 on port 80. Then `cellbudget.exe`, a Rust loader masquerading as a battery utility, which hides encrypted shellcode inside a fake battery-chemistry TSV dataset. Steganography in a spreadsheet-shaped file, because of course. That launches Havoc Demon in memory, beaconing roughly every 30 seconds over 443 with traffic shaped to look like Kubernetes API requests to verify.windows-upgrade[.]app/api/v1/pods, pulling down `shell.dll` and hollowing it into `dllhost.exe`. There was also `80.exe`, a kernel-driver dropper. This is a proper post-exploitation chain aimed at a build tool.

## The Defender's Blind Spot

Here is the part patch reports will miss. We classify dev environments as low criticality because they don't hold production data. Attackers classify them by what they can reach: `.env` files, cloud and AI API keys, npm and Git tokens, SSH keys, kubeconfigs, a developer's authenticated sessions, and a network position inside whatever VPN or VPC the workstation sits on. The earliest payloads reading environment variables tell you the attackers understand this perfectly. They didn't need your production database. They needed the keys taped to the monitor next to it.

Our tooling reinforces the blind spot. EDR coverage on developer workstations is often lighter or tuned to ignore Node spawning shells, because builds do weird things all day. Dev servers don't appear in vulnerability scanners scoped to "internet-facing production assets," and a temporary `--host` binding or a forgotten tunnel never makes it into the CMDB at all. So the exposure is invisible to the systems meant to find it, on the machines holding the most portable secrets in the company. Patching Vite closes the injection. It does nothing about the process that already ran, the env vars already read, or the SSH key a backdoor may have dropped. CISA requiring forensic triage, not just a version bump, is the tell.

## Detection: What to Hunt Today

Start with the requests, in Vite, reverse-proxy, and WAF logs alike:

- GETs to `/@id/__vite-browser-external:` or `/@id/__vite-optional-peer-dep:` — especially suffixes containing backticks, encoded newlines, `import`, `@fs`, `glob`, or `child_process`
- Requests to `/@fs/` reaching outside the project root, and any dev-server traffic from non-developer source IPs or ASNs
- Node/Vite processes spawning `whoami`, `hostname`, `curl`, PowerShell, or `certutil.exe`; downloads of `cellbudget.exe`, `shell.dll`, or `80.exe`
- Egress to 167.254.242[.]39:80, or beacon-like 443 traffic to verify.windows-upgrade[.]app with `/api/v1/pods` paths from a workstation
- New SSH authorised keys, Docker socket abuse or root-escalation attempts, and reads of `.env`, cloud credential files, or token stores by the dev-server process

A starter Sigma rule for the request pattern:

```yaml
title: Vite Dev Server Virtual-Module Injection Attempt
logsource: {category: webserver}
detection:
  selection:
    cs-uri-stem|contains:
      - '/@id/__vite-browser-external:'
      - '/@id/__vite-optional-peer-dep:'
  suspicious_suffix:
    cs-uri-query|contains: ['child_process', '@fs', 'glob', '%0a', '`']
  condition: selection and suspicious_suffix
level: high
```

And in KQL, if proxy or WAF logs land in Sentinel:

```kusto
CommonSecurityLog
| where RequestURL contains "__vite-browser-external" or RequestURL contains "__vite-optional-peer-dep"
| where RequestURL contains "child_process" or RequestURL contains "@fs" or RequestURL contains "%0a"
| project TimeGenerated, SourceIP, DestinationIP, RequestURL, DeviceAction
```

Tune to your log schema, but do not tune the rule away because "dev traffic is noisy." That noise is the point.

## The Fix I Would Actually Fund

Today: upgrade to the fixed release for your line — Vite 6.4.6 (4.x and 5.x have no fix; move up), 7.3.8, 8.1.7, 8.2.5, or 8.3.7, and vite-plus 1.5.1 — then restart the dev server, because a running process doesn't care what your lockfile says. Bind to loopback by default, kill forgotten tunnels and demo proxies, and hunt before you declare victory. If a vulnerable server was network-exposed, rotate what it could see: env secrets, cloud and AI keys, registry and Git tokens, SSH keys. Rebuild the host if you find Havoc indicators; a kernel-driver dropper is not a "clean and monitor" situation.

Architecturally, treat developer endpoints as tier-zero-adjacent, because the credentials on them already are. Short-lived, scoped tokens instead of long-lived keys in `.env`. Egress allowlisting that notices a workstation suddenly talking like a Kubernetes client. Dev servers in ephemeral, isolated environments rather than on the same box as a person's entire digital life. None of this is exotic. It is just admitting what the attackers already know.

So, honestly: how many Vite dev servers in your estate are reachable right now, bound to something other than loopback, holding keys you'd have to rotate by tonight — and would your inventory even tell you?

#CyberSecurity #ZeroDay #Vite #SupplyChainSecurity #DevSecOps #ThreatIntelligence #SOC #IncidentResponse #CISO
