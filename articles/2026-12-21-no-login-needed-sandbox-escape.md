# No Login Needed. The Sandbox Was the Only Lock on the Door.

Monday is zero-day day in my rotation, and this one earns it. ServiceNow has patched CVE-2026-138442, a 9.3 sandbox escape in its AI Platform that lets an unauthenticated user run arbitrary code on an instance — and says it detected limited exploitation before the fix landed. Hosted instances are already updated. If yours is self-hosted or partner-run, nobody has patched it for you. That sentence is the whole article, really.

## Under the Hood

ServiceNow published the CVE on 17 December, in a December batch (KB3241765) with two lesser flaws: an 8.7 cross-site scripting issue, CVE-2026-129922, and a 6.9 access-control flaw, CVE-2026-133518. Only the sandbox escape carries the exploitation note. The CVE record is blunt: the flaw "could enable an unauthenticated user to bypass script sandbox restrictions and execute arbitrary code on the affected instance," limited exploitation was detected prior to remediation, and affected customers were notified directly.

The weakness class is CWE-470, unsafe reflection — externally controlled input influencing which classes or code the software selects. Think about what that means on this platform. ServiceNow runs server-side JavaScript everywhere: business rules, script includes, scheduled jobs, UI actions. The sandbox is what stops a script from reaching the Java underneath and doing whatever it likes. Reflection is the classic way out, because if attacker input can name a class, the sandbox is no longer deciding what code runs. The attacker is.

What we do not have matters too. No endpoint, no request pattern, no public proof of concept, no dates for the attacks, no count of affected customers. CISA's own assessment attached to the record on 18 December marks exploitation as none known, automatable, technical impact total — which sits awkwardly next to ServiceNow saying it saw limited exploitation. I would plan around the vendor's version. Vendors do not add "we saw exploitation" to a CVE record for decoration.

The fix list is where teams will trip. It is not enough to be on "Zurich Patch 12." For several branches only build W46 and later carries the fix: Zurich Patch 12, 12m, 12a and 13 at W46+; Australia Patch 5a, 5b, 6, 6m, 7 and 8 at W46+, plus Patch 5c and Patch 9; Brazil Patch 2 at W46+, plus Patch 2m. The CVE record also names Yokohama Patch 13 Hot Fix 5a and Zurich Patch 10 Hot Fix 4b as fix points that the public advisory list does not name. If you are on one of those branches, get that in writing from ServiceNow rather than assuming. There is no workaround on offer. Patch, or restrict who can reach the instance until you can.

## The Defender's Blind Spot

Here is the blind spot I keep walking into. We treat workflow platforms as ticket systems. Attackers treat them as what they are: a database of your incidents, assets, HR cases, approvals and credentials-adjacent data, wrapped in a scripting engine, integrated with everything, and usually reachable by far more people than your crown-jewel systems are.

Worse, the patching model splits in a way nobody tracks. Hosted customers got this fix silently. Self-hosted and partner-managed instances — often the larger, more regulated, more interesting targets — wait for a change window. In every estate review I do, someone says "ServiceNow patches itself" and someone else quietly owns a self-hosted instance that has not seen a patch in two quarters. Both people are in the same meeting. Neither knows about the other.

And because it is "just tickets," the instance rarely feeds the SIEM properly, rarely sits behind the same access controls as the systems it describes, and almost never appears in the zero-day triage list next to the VPN and the firewall. A 9.3 unauthenticated code execution flaw in the system that documents your entire IT estate should not need a Monday article to get attention. Yet here we are.

## The Actionable Fix

First, inventory honestly: every instance, including test, staging and the partner-run one nobody mentions, with its exact patch and weekly build number. Compare against KB3241765, not against the family name. Second, if you are self-hosted and below a fixed build, treat patching as an emergency change, not a January item — exploitation preceded the fix, and the Christmas freeze is exactly when I would run this. Third, ask ServiceNow directly whether your instance was among those notified, and get the answer recorded. Fourth, hunt before you patch, or at least snapshot the evidence first: new admin users, new script includes and scheduled jobs, unexpected outbound connections, and integration credentials used from odd places. Patching closes the door. It does not tell you who already walked through it.

## Detection: IOCs, Sigma and KQL

ServiceNow has published no IOCs, hashes or request patterns, so this is behavioural hunting. Adapt the table and field names to however your instance audit and transaction logs land in your SIEM. The signals that matter: unauthenticated requests followed by script execution errors, new or modified script includes, business rules and scheduled jobs outside change windows, role grants, and outbound traffic from the instance to destinations that are not your known integrations.

```yaml
title: Workflow Platform Script Artefact Created Outside Change Window
logsource: {product: servicenow, service: audit}
detection:
  selection_table:
    Table|contains: ['sys_script_include', 'sys_script', 'sysauto_script', 'sys_user_has_role']
  selection_action:
    Action|contains: ['insert', 'update']
  filter_change:
    ChangeTicket|exists: true
  condition: selection_table and selection_action and not filter_change
level: high
```

```kusto
// Hunt from 1 Dec 2026: script artefacts, role grants, odd outbound from instance
ServiceNowAudit_CL
| where TimeGenerated >= datetime(2026-12-01)
| where TableName has_any ("sys_script_include", "sys_script", "sysauto_script",
                           "sys_user_has_role", "sys_user")
| where Action has_any ("insert", "update", "delete")
| summarize Events = count(), Tables = make_set(TableName),
            Actors = make_set(UserName), Sources = make_set(SourceIP)
    by bin(TimeGenerated, 1h)
| order by TimeGenerated asc
```

Pair that with a simple question for your platform owner: show me the build number, not the release name. If they cannot, you have found your first finding.

Sources: ServiceNow CVE-2026-138442 record via Cloudflare Radar Zero Wire, published 17 December 2026, limited exploitation noted, fixed builds listed (https://radar.cloudflare.com/zero-wire/cves/CVE-2026-138442); SecurityReview, "ServiceNow reports limited exploitation of critical AI Platform sandbox escape," 21 December 2026 (https://securityreview.com/news/servicenow-reports-limited-exploitation-of-critical-ai-platform-sandbox-escape).

Your firewall gets a 9.3 patched in hours and your ticket system gets a change window in January — so tell me, which one does the attacker think is the perimeter?

— Xyberah Research Team
