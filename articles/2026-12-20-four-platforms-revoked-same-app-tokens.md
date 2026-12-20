# Four Platforms Just Revoked the Same App's Tokens. That Is the Incident.

Atlassian, Salesforce, ServiceNow and Zendesk do not move together for fun. This weekend all four disabled the same integration — Exalate, the tool that syncs Jira issues to Salesforce cases, ServiceNow tickets, Zendesk and half the rest of your estate — and revoked its access tokens. Exalate's 19 December update says sync is down, maintenance runs through today, 20 December, and there is still no confirmed restoration timeline. If your teams are asking when tickets will flow again, they are asking the second question. The first is what a ticket-sync tool was holding that made four platform owners reach for the kill switch at once.

## Under the Hood

Here is the timeline Exalate itself has published, and it is more candid than most. On 16 December an unauthorised party got into part of the Exalate Cloud hosting environment. An alert that evening was first assessed as a service outage — a sentence I have read in too many postmortems, usually right before the expensive part. At 07:29 CET on 17 December they called it a security incident and closed the access routes they had identified.

The scope notice is where it stops being an outage story. Database access ran from 19:27 CET on 16 December to 05:47 CET on 17 December. Between 22:59 and 03:03, a full backup of the customer's node was created on Exalate's systems at the intruder's instruction. Read that again. Not a query. Not a scrape. A backup, the one operation that conveniently packages everything. Exalate says it has found no evidence the backup was copied out, and no evidence data was modified or deleted. It is also, correctly, telling customers to treat their data as at risk. Both things can be true, and the second is the one you plan around.

What was in that node? Not just the tickets that happened to sync that night. For every synchronised issue, the node keeps the last version sent and the last version received, with whatever fields your sync rules exchange, for as long as the issue stays synchronised. Reporters, assignees, commenters, personal data inside the content, attachment names and authors, your connection settings, and your sync scripts. Attachment files normally delete after processing — unless the sync was pending or failed, in which case they may still be sitting there. Even uninstalling does not save you: a stopped node is archived and its data deleted 180 days later unless you ask for earlier deletion. Evaluations count too.

Then the credentials. For Jira Cloud it is the app installation's shared secret. For other platforms, OAuth tokens and client secrets, API keys, personal access tokens — whatever you configured. Exalate is blunt about encryption: at-rest encryption does not protect against access with valid database credentials, which the intruder had, and stored credentials, though encrypted, should be treated as exposed. Anyone holding them has the integration's permissions to read and modify whatever it can reach, until revocation. That is why the platforms revoked first and asked questions later. Atlassian even disabled Table Grid, which does not run on Exalate Cloud, from 18 December — guilt by publisher, and honestly, the right call.

Exalate has shipped security fixes in Classic 5.39.1, is rolling them to Cloud nodes, blocked the addresses used, and is replacing hosting credentials. A light root-cause analysis is promised for 21 December, a deeper one for 30 December. How they got in is not being shared yet. Self-hosted installations were not in the accessed environment — a detail worth remembering later in this piece.

## The Defender's Blind Spot

Sunday is CISO strategy day in my rotation, and this is a strategy failure I see in almost every estate I review. We govern integrations by what they do, not by what they can do. A sync tool gets filed under "productivity." It is approved by the Jira admin, connected by whoever had the token handy, and scoped to whatever made the demo work — often read and write across projects that include security incidents, HR cases, customer escalations and legal tickets, because nobody wants to be the person who broke the sync by scoping it properly.

Then we draw our architecture diagrams with the integration as a thin arrow between two boxes. Arrows do not get breached in our threat models. But that arrow is a standing credential, held by a third party, with a copy of your data at rest on their node, and — here is the part that should embarrass us — usually no log feed into your SIEM and no owner in your asset inventory. Your IdP gets conditional access. Your VPN gets an SLA. Your sync tool gets a renewal invoice.

The cruellest detail is the audit gap Exalate points out themselves: Jira's audit log records changes, not reads. So if someone used that integration credential to read your issues, your own logs may show a clean sheet. "We checked, nothing happened" is not a finding. It is an absence of instrumentation wearing a finding's clothes.

## The Actionable Fix

If you run Exalate Cloud, follow the vendor's current instructions, not the earlier ones: do not uninstall the app from Jira Cloud, Zendesk or ServiceNow, or the package from Salesforce — you cannot reinstall while it is disabled. For Azure DevOps, GitHub, Freshdesk and Freshservice connections, rotate credentials per the status page updates. Request the indicators of compromise from Exalate's Trust Center — they are under NDA, which is annoying but not a reason to skip it — and get the list of issues stored for your node, which they will provide. Then make the controller decision properly: Exalate has not notified a data protection authority on your behalf, and names, emails and ticket content are personal data. That assessment is yours, and the clock is not theoretical.

Strategically, I want three things in every estate after this weekend. First, an integration inventory that records, for every connected app, the credential type, the scopes, the data it stores at rest, and a named owner — if you cannot produce it in an hour, you do not have it. Second, least privilege with teeth: dedicated integration users, project-scoped, read-only where the sync allows, IP restrictions where the platform supports them, and short-lived tokens over personal access tokens that outlive employees. Third, a revocation runbook you have actually rehearsed. Four platforms just showed you the move. Can you do the same for your other twenty integrations on a Saturday, or would you spend the weekend finding out who owns them?

## Detection: IOCs, Sigma and KQL

Exalate has published no public IPs or hashes; the IOCs sit in its Trust Center under NDA, and its legitimate egress addresses are in its documentation. So hunt behaviourally: your integration user acting from anywhere that is not Exalate's published egress range, bulk reads or exports, off-hours activity, and any change activity from 16 December onward you cannot tie to a sync. Remember that reads may not be logged at all — which is itself a detection requirement to fix.

```yaml
title: Integration Service Account Acting From Unexpected Source
logsource: {product: saas, service: audit}
detection:
  selection_user:
    Actor|contains: ['exalate', 'integration', 'sync']
  selection_action:
    Action|contains: ['export', 'bulk', 'download', 'backup', 'search']
  filter_egress:
    SrcIp|startswith: ['<exalate-egress-prefix>']
  condition: selection_user and selection_action and not filter_egress
level: high
```

```kusto
// Adapt table/column names to your Jira, Salesforce or ServiceNow audit ingestion.
// Hunt: integration user activity from 16 Dec 2026, especially off-hours or bulk.
SaaSAuditLogs
| where TimeGenerated >= datetime(2026-12-16)
| where Actor has_any ("exalate", "integration", "sync")
| where Action has_any ("export", "bulk", "download", "backup", "update", "delete")
    or hourofday(TimeGenerated) !between (5 .. 20)
| summarize Events = count(), Actions = make_set(Action), Sources = make_set(SourceIP)
    by Actor, bin(TimeGenerated, 1h)
| order by TimeGenerated asc
```

Pair it with the identity question nobody asks about sync tools: when did this credential last rotate, who can revoke it, and how long would that take at 2 a.m.? If the answer involves finding someone on leave, you have your remediation ticket.

Sources: Exalate status page, security incident affecting Exalate Cloud, update 19 December 2026, 12:15 CET (https://status.exalate.com/incidents/l5vdzxzzg0pr); Exalate Cloud security incident FAQ, including scope windows, stored-data and credential details, and 21/30 December RCA dates (https://community.exalate.com/t/exalate-cloud-security-incident-frequently-asked-questions/8659).

Your crown-jewel database has encryption, monitoring and an owner. The sync tool holding a copy of your tickets and a credential into four platforms has a renewal date — so tell me, which one is actually your perimeter?

— Abdul Rahman
