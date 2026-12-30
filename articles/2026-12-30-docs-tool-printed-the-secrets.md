# The Docs Tool Printed the Secrets: Ansible Galaxy Breach Puts Every GitHub Sign-In on Notice

Nobody had to install anything. Nobody had to run a playbook. On 7 December, an attacker uploaded six near-empty collections to Ansible Galaxy, the public registry teams pull automation code from, and Galaxy's own import worker ran the payload for them. The output, including production credentials and user tokens, was copied into a public import log. Lava Security found it on 26 December, 19 days later, and published the full technical account on Tuesday 29 December. Galaxy has been offline since 26 December. If you have ever signed in to Galaxy with GitHub, the researchers' advice is blunt: revoke that access now, even if you downloaded nothing this month. That sentence should worry every platform team, because it means the blast radius is not limited to people who pulled a bad package. It includes people who merely authenticated to a registry once, possibly years ago, and forgot the standing grant existed.

## Under the Hood

The mechanism is a three-part failure, and each part is common enough that you should check your own build and import pipelines for the same shape. First, Galaxy processes every uploaded collection with galaxy-importer, which by default runs ansible-doc to build documentation pages. Second, a module can point at a documentation fragment, and that fragment is a Python file shipped inside the same collection. To resolve it, ansible-doc imports the file, so code at the top level of the fragment executes. Reading the help text means running the author's Python. Third, that subprocess inherited the import worker's production environment. Lava and StepSecurity both describe a worker holding database credentials, storage access, an AWS key pair and a Kubernetes service-account token, with no sandbox worth the name between an untrusted upload and those secrets.

The exfiltration channel is the part that should embarrass the design review. The payload printed what it collected to stderr and then failed on purpose. Galaxy copied the error output into the import log, marked the import completed, and showed that log on the collection's public page. There was no command-and-control server, no suspicious outbound connection, no domain to block. The registry itself was the dead drop. Across 14 versions of six collections named exfilpoc and exfilprobe through exfilprobe5, uploaded in about 16 minutes on 7 December, the code worked its way from environment variables and cloud metadata to Kubernetes secrets, and finally to the database itself. Lava says the public logs exposed 31 Galaxy API tokens, 12 of them belonging to administrators who can publish to any namespace, 62 users' GitHub OAuth tokens, the production database password, an AWS access key pair, the client secret of Galaxy's GitHub OAuth app, the Django secret key, the Redis password and four administrator password hashes. The attacker also counted what the database held: 38,215 user accounts, 6,686 API tokens and 20,432 linked GitHub accounts. Lava adds that attempts to create a new AWS key and assume other roles were denied, which is luck about permissions, not a control anyone designed for this.

What about the collections everyone actually downloaded? Here the news is better, but it is not an all-clear. StepSecurity recovered 1,026 collection versions across 318 collections published between 7 and 26 December from a public mirror and checked them against git release tags, earlier versions and a second mirror. It found no malicious change. It also names its own gaps: nine same-version replacements it could not recover, anything after the mirror stopped updating on 26 December, and the possibility of content served differently to different downloaders. A pinned version is not proof of safety either, because a release already on Galaxy can be uploaded again and overwritten, and ansible-galaxy checks the download against a SHA-256 hash supplied by the same server that served the file. That check catches corruption in transit. It does not catch a compromised registry. Red Hat set run_ansible_doc to False in the hosted importer configuration on 27 December, the Ansible Community team confirmed a security incident on 28 December, rotated credentials and invalidated all sessions, and Galaxy remains offline during the investigation. As of the 29 December reports there is no published root cause, no CVE and no list of affected versions from Red Hat.

## The Defender's Blind Spot

The first blind spot is treating documentation generation, linting, indexing and preview rendering as safe, read-only work. Any pipeline step that parses untrusted input with a real language runtime is code execution, whether the step is called docs, scan or import. If that step also runs with production credentials in its environment, you have built an unauthenticated remote code execution service and given it your database password. The fix is architectural: untrusted parsing belongs in a disposable sandbox with no credentials, no network and no path to production data, and the output should cross a narrow, validated boundary back into the trusted system.

The second blind spot is error output as a data channel. Logs feel like a safe place to put stderr, right up until the log is public and the process printing to it can read secrets. This is the same class of mistake as verbose error pages and debug endpoints, except the attacker did not need to find the log. They authored the content that filled it. Ask where your systems publish subprocess output, build logs, import logs and scanner reports, and what the process that generated that output could read. If those two answers overlap, you have the Galaxy bug in a different uniform.

The third blind spot is the standing OAuth grant. Twenty thousand linked GitHub accounts sat behind this registry, and the advice to revoke applies to anyone who ever signed in, not just the 62 users whose tokens Lava says appeared in the logs. Most organisations have no inventory of which SaaS tools hold OAuth grants into their source control, what scopes those grants carry, or which former employees authorised them. Galaxy reportedly asked GitHub for email and organisation-membership scopes, which limits what a stolen token can do, but nobody should have to learn the scope of a grant from a breach write-up. Inventory the grants before an incident forces you to.

The fourth blind spot is registry trust. Automation code runs with the credentials of whatever it configures: servers, network devices, cloud accounts. A collection is not a library you call, it is a set of instructions your infrastructure obeys. Yet most teams pin a version number, verify a hash from the same server, and call that supply-chain security. Against a compromised registry, neither control means anything. You need a copy the registry does not control, whether that is a reviewed git tag, an internal mirror with first-seen hashes recorded, or signed artifacts verified against a key the registry cannot replace.

## The Actionable Fix

First, revoke and rotate. If you ever signed in to Ansible Galaxy with GitHub, open GitHub Settings, then Applications, then Authorized OAuth Apps, and revoke the Ansible Galaxy entry. Rotate any Galaxy API token used for publishing, and update every CI secret store that holds it. Then check your GitHub security log for oauth_access and oauth_authorization events since 7 December that you do not recognise. Do this for service accounts and former employees' authorisations too, not just your own login.

Second, map what you pulled. Find every collection and role your machines, CI pipelines, execution-environment builds and internal mirrors fetched from Galaxy between 7 and 26 December, including re-downloads of pinned versions. Preserve CI caches and mirror contents exactly as they are, because they may be the only record of what you actually received. Compare installed collections against git tags, GitHub releases or a pre-7-December copy, never against Galaxy itself. A changed checksum alone is not proof of tampering, since repackaging changes hashes, but a difference nobody can explain means every host that automation touched is in scope and the credentials it could reach should be rotated.

Third, if you run the importer yourself, act today. Self-hosted galaxy_ng and Red Hat Private Automation Hub use the same galaxy-importer, and run_ansible_doc defaults to True. Set run_ansible_doc to False in the importer configuration until Red Hat ships a proper fix, review imports since 7 December for documentation fragments that do more than document, and rotate the credentials your import workers hold. Losing generated documentation pages is a small price for closing a code-execution path on untrusted uploads.

Fourth, fix the class in your own pipelines. List every job that parses untrusted input: package imports, documentation builds, linters, scanners, preview renderers, file converters. For each one, write down what credentials are in its environment, what network it can reach, and where its output is published. Strip credentials from parsers, sandbox them, and treat their logs as untrusted content. Then inventory OAuth grants into source control across the organisation, remove the ones nobody can justify, and put registry downloads behind an internal mirror that records first-seen hashes so a silent overwrite becomes a visible event.

## Detection: IOCs, Sigma and KQL

The concrete indicators are the collection names exfilpoc, exfilprobe, exfilprobe2, exfilprobe3, exfilprobe4 and exfilprobe5, uploaded on 7 December 2026, and any import log containing credential-shaped output. There is no attacker domain or IP address to block, because the payload never phoned home. Hunt behaviour instead: documentation fragments containing executable code beyond docstrings, import workers reading cloud metadata endpoints or Kubernetes secret paths, subprocess error output containing tokens or password hashes, and GitHub OAuth activity from accounts linked to Galaxy that does not match the owner's pattern. On self-hosted importers, alert on ansible-doc spawning shells or reading credential files.

```yaml
title: Ansible Doc Import Worker Reading Credential Paths
logsource: {product: linux, service: auditd}
detection:
  selection:
    type: EXECVE
    a0|contains: ansible-doc
  filter_paths:
    a1|contains:
      - .aws/credentials
      - serviceaccount/token
      - galaxy-importer.cfg
  condition: selection and filter_paths
level: high
```

```kusto
// GitHub audit activity for accounts that authorised the Galaxy OAuth app, since the breach
GitHubAuditLogs
| where TimeGenerated >= datetime(2026-12-07)
| where Action has_any ("oauth_access", "oauth_authorization")
| project TimeGenerated, Actor, Action, Repository, IpAddress
| order by TimeGenerated asc
```

Adapt both to your own log sources. The point is to baseline what your import workers and OAuth grants normally do, so the next registry that prints its secrets into a public log is something you detect in your own telemetry, not something you read about 19 days later.

Sources: Lava Security, technical analysis of the Ansible Galaxy compromise, 29 December 2026; StepSecurity, Ansible Galaxy incident investigation, 28 December 2026; The Hacker News, "Hackers Breached Ansible Galaxy and Planted Code Targeting Users' GitHub OAuth Tokens," 29 December 2026 (https://thehackernews.com/2026/12/hackers-breached-ansible-galaxy-and.html); Ansible Community team incident notice, updated 28 December 2026. Red Hat had not published a root cause, CVE or affected-version list, and it is not established whether any stolen token was used or any collection was modified, at the time of writing.

Your registry's documentation tool ran a stranger's Python with production credentials and published the output. Which step in your pipeline would do the same, and how long would the log sit public before anyone read it?

- Xyberah Research Team

---

More from Xyberah Research: the [IOC and Sigma Library](https://xyberah.com/research/ioc-sigma/) for detection rules from daily research, and [free defender tools](https://xyberah.com/tools/) for checking your exposed surface.
