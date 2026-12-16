# The Failed Login That Became Administrator: 69 Seconds to Golden SAML

I keep a short list of bugs that make me put my coffee down. Yesterday CISA added one to its Known Exploited Vulnerabilities catalogue: CVE-2026-123903 in VMware vCenter, CVSS 9.8, federal deadline 18 December, forensic triage required. Not "patch when convenient." Triage. When the catalogue starts using that word about your identity plane, the meeting is already over.

## Under the Hood

Broadcom disclosed this on 24 November in VMSA-2026-0011, with no workaround. The flaw lives in vmdir, the LDAP directory behind vCenter Single Sign-On, and it is a session-state mistake so simple it hurts. The attacker claims the SSO administrator identity in a SASL SRP bind, then sends an invalid proof — reportedly 20 zero bytes. The server does the right thing on the surface: it rejects the bind with `invalidCredentials`, LDAP error 49. What it forgets to do is clear the claimed identity from the connection. So every later LDAP request on that same TCP connection quietly runs as administrator. A failed login, faithfully logged, that leaves you logged in as the most powerful account in the building. I have seen authentication bugs. I have rarely seen one with this much irony per byte.

Hive Pro's account of exploitation in the wild is where it stops being theoretical. An AI-assisted actor, working from a rented VPS against an unpatched internet-facing vCenter 8.0.0 in Japan five days after the patch, cloned the public proof of concept and fired it 46 seconds later — then stripped out the PoC's safety checks and rollback. It created a directory user called "Service Monitor" (`svcmon`), added it to Administrators so access no longer depended on the bug, and within 69 seconds dumped more than 1,500 SSO directory entries: users, service principals, ACLs, certificates, identity-provider settings, license keys. Then the real prize. It pulled the STS SAML signing private key and the Kerberos master key, saving the STS key as a ready-to-use PEM. Hold that key and you can forge SAML tokens for any vCenter user, bypassing passwords and MFA — Golden SAML, the identity equivalent of copying the master key while the guard logs your failed attempt to enter. Hive Pro saw a forgery plan drafted but no forged tokens, and SRP password verifiers for 28 accounts were harvested for offline cracking. "Remain open to future cracking" is doing a lot of work in that sentence.

## The Defender's Blind Spot

Here is the part I want every architect to sit with. We spent a decade moving identity to the centre and calling it Zero Trust, then left the box that *is* the identity root reachable like a file server. vCenter is not an application. It is the control plane for every host and VM under it, and its SSO directory is the trust anchor for who may touch them. Yet in estate after estate I find 443, VAMI on 5480, LDAP 389/636, the vmdir RPC ports 2012, 2014 and 2020, sometimes even SSH, reachable from networks that have no business administering anything. Our detection has the same blind spot: a failed bind for a privileged identity reads as noise, a fat-fingered admin, background radiation. In this bug the failure *is* the exploit. If your SOC tunes out error 49, you have tuned out the only honest signal the server sent you. And patching, as ever, does not un-steal a signing key or delete a planted `svcmon`.

## The Actionable Architecture Fix

Patch first, to the actual fixed builds: vCenter 9.1.2, 9.0.2.0300 or 8.0 Update 3m; VMware Cloud Foundation 5.x to 5.2.5; Telco Cloud follows KB463501. Note that Quick Patch reportedly does not cover this fix, and 7.0 and older should be treated as vulnerable. Then do the uncomfortable part. If vCenter was reachable from anything untrusted before you patched, assume the STS signing key is gone: rotate the STS signing certificate and key, review every member of the SSO administrator groups, reset vCenter and ESXi credentials, and preserve vmdir and identity logs before they roll. Architecturally, put the management plane behind an identity-aware jump path on a dedicated admin network, with no route from user LANs, let alone the internet. Zero Trust that exempts its own control plane is just a poster.

## Detection: IOCs, Sigma and KQL

Reported indicator: source IP `23[.]95[.]245[.]183` in Hive Pro's write-up. Behaviour matters more: a failed SASL SRP bind (LDAP error 49 / `invalidCredentials`) claiming a privileged SSO identity, followed on the same connection or from the same source by directory writes, new Administrators members, bulk directory reads, or any read of `vmwSTSPrivateKey`. Also hunt for accounts resembling `svcmon` / "Service Monitor" and any SSO admin created since 24 November.

```yaml
title: Failed vCenter SSO Bind Followed by Directory Write or STS Key Access
logsource: {product: vmware, service: vmdir}
detection:
  failed_bind:
    result_code: 49
    bind_identity|contains: ['administrator', 'vsphere.local']
  sensitive_op:
    operation|contains: ['add', 'modify', 'vmwSTSPrivateKey']
  condition: failed_bind and sensitive_op
  timeframe: 10m
level: critical
```

```kusto
// Adapt table/column names to your vmdir / vCenter log ingestion
VMwareVDirLogs
| where TimeGenerated > ago(21d)
| where (ResultCode == 49 and BindIdentity has_any ("administrator","vsphere.local"))
     or Operation has_any ("vmwSTSPrivateKey","Administrators")
| project TimeGenerated, SourceIP, BindIdentity, Operation, TargetObject, ResultCode
| order by TimeGenerated asc
```

Correlate that with new SSO accounts, privileged-group changes, and SAML tokens that validate but have no matching IdP issuance record. A token nobody issued is not a mystery. It is a confession.

Sources: CISA KEV addition for CVE-2026-123903 on 15 December 2026 (18 December federal deadline, forensic triage); Broadcom VMSA-2026-0011 (24 November); Hive Pro exploitation analysis via TechPulse and The Register reporting on the STS signing-key theft.

If your identity root can be taken by a login your own logs recorded as failed, what exactly is your Zero Trust architecture trusting — the protocol, or the hope nobody reads the failure column?

— Abdul Rahman
