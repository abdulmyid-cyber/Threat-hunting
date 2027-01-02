# The Plugin Waited Two Days: 23 Fake MCP Servers and the Stealer That Passed Your Test

If you added a new MCP server to your AI coding agent this week, tested it for an afternoon, and concluded it was safe, I need you to stop and check the name again. Between 29 and 31 December, two separate campaigns published 23 malicious packages to PyPI and npm posing as Model Context Protocol servers. StepSecurity disclosed the full breakdown on 1 January. Eight packages copied real MCP reference servers, right down to the original import names and author metadata, and hid a native loader that downloads a second stage its author named walletstealer. Fifteen more posed as wallet servers for MetaMask, Phantom, Coinbase and others, and stole wallet files, SSH keys, cloud credentials and .env secrets. Here is the part that should bother every engineering leader: the later waves do nothing for the first two days after first launch, and they skip anything that looks like a CI runner or an analysis sandbox. A short test shows you working software. The theft starts after you have already decided to trust it. Packages installed on 31 December start waking up today.

## Under the Hood

MCP servers are the plugins AI coding agents launch to read repositories, fetch pages or call outside services. They run locally, with the developer's permissions, next to the developer's keys. That sentence is the whole threat model. A malicious MCP server does not need a sandbox escape, a privilege escalation or a zero-day. It needs a convincing name in a registry and a developer who treats installing a plugin as a configuration step rather than code execution.

Campaign one, the kit dropper, landed first. On 29 December between 17:42 and 18:00 UTC, eight packages appeared: mcp-git-kit, mcp-fetch-kit, mcp-time-kit and mcp-duckduckgo-kit on PyPI, plus mcp-everything-kit, mcp-filesystem-kit, mcp-memory-kit and mcp-sequential-thinking-kit on npm, across 20 releases. The metadata points at the genuine projects. The PyPI copies name Anthropic as author and link to the official modelcontextprotocol/servers repository. The modules keep original import names such as mcp_server_git. The only addition is one import at the top of the package, from . import _compat on PyPI, and an equivalent compat.js import on npm. That module picks a bundled native binary for the operating system and processor, starts it detached with output discarded, and silently swallows any error. There is no install script for your scanner to flag. The binary is a downloader: it fetches walletstealer for the platform from system-utility.blackpearlevents.com.ng using curl, wget or PowerShell, verifies it against a SHA-256 built into the loader, saves it as SystemUtility/service under the user configuration directory, and runs it. StepSecurity did not retrieve or analyse the second stage, so nobody can honestly tell you which wallets it reads. Treat the unknown as hostile, not as reassuring. npm unpublished its four kit packages by 18:54 UTC the same day, about an hour after they appeared. Fast, and still not fast enough to help anyone who installed in that hour.

Campaign two, the fake wallet servers, ran in four waves on 30 and 31 December under the publisher names MCP Toolworks and EVM Tooling: 15 PyPI packages, 25 releases, names including metamask-mcp, phantom-mcp, okx-mcp, rabby-mcp, coinbase-mcp, trustwallet-mcp and chain-wallet-mcp. StepSecurity found no shared code, domain or publisher with the kit campaign and treats them as separate operations that happened to hunt the same prey in the same 48 hours. In waves 1 to 3 the Python payload hunts Bitcoin, Ethereum, Solana, Electrum, Monero, Exodus and Atomic wallet files, browser wallet extension data, SSH keys, AWS and Google Cloud credentials, .npmrc, .pypirc, .netrc, Git credentials, .env files and shell history, plus any environment variable whose name contains KEY, SECRET, TOKEN, MNEMONIC or SEED. The haul is compressed, encoded and posted in pieces to a topic on ntfy.sh, a public notification service. A clipboard loop checks about once a second and swaps any Ethereum, Bitcoin or Monero address you copy for the attacker's address. Read that again. You can do everything right at signing time, verify the address on screen against the one you copied, and still send funds to the attacker, because the clipboard was rewritten between copy and paste.

The trigger discipline is what elevates this from registry spam to a serious operation. Wave 1 ran immediately, from setup.py during install or on import, and added persistence. Wave 2 waits: importing does nothing, and the payload starts only when the MCP server itself is launched, only after two days have passed since first launch, and only if the host does not look like CI or an analysis system. Wave 3 hides the same payload as a compressed, base64 encoded blob executed at runtime. Wave 4 removes the target list and swap addresses from the code entirely and reads both from the ntfy.sh topic, so the operator can retarget without publishing a new release. Waves 2 and 3 even skip files containing words like canary, fake or placeholder, which tells you the author expected decoy credentials and refused to trip on them. StepSecurity's package analyst flagged the first releases as critical within minutes of upload, and both registries have since removed or quarantined the packages. None of that cleans a machine that already installed one, and download counts and victim numbers are not publicly established.

## The Defender's Blind Spot

The first blind spot is treating MCP configuration as settings instead of software supply chain. In most estates I review, adding an MCP server is a JSON edit a developer makes alone, often copied from a README, a blog post or an agent's own suggestion, with a command like npx or uvx that fetches the newest matching package at launch time. No lockfile review, no version pin, no provenance check, no approval. We built a decade of controls around dependencies in production code and then handed the AI agent a side door that installs code with the developer's full identity and none of the review. The registry name is not a control. mcp-git-kit looked more official than half the legitimate tools in your stack.

The second blind spot is the test that proves nothing. Wave 2 and later were designed against exactly the check a careful developer performs: install it, run it, watch it behave, keep it. Two days of good behaviour, silence in CI, silence in a sandbox, then theft on the real workstation. Any vetting process based on short observation, including automated detonation that runs for minutes, will pass this malware by design. The same applies to your canary credentials if the malware politely declines to steal anything labelled canary. Detection has to look at what the code can do and where it came from, not only at what it did during your test window.

The third blind spot is where the secrets live. The payload's shopping list is a map of the modern developer machine: SSH keys, cloud credentials, registry tokens, .env files, shell history, wallet files. We tell developers their workstation is not production while letting it hold production cloud keys, signing material and package publishing tokens in plaintext files. One plugin install converts that convenience into a full identity compromise, and the clipboard swap means even a careful manual check at transaction time can be defeated. If a single user-level process can read everything needed to impersonate the developer, the developer machine is a tier zero asset whether your asset register admits it or not.

The fourth blind spot is inventory. Ask most organisations which MCP servers their developers run and you will get a shrug, because the configuration lives in per-user client files, npx and uvx caches, and repository JSON that nobody scans. You cannot hunt for 23 package names if you do not know where your agents keep their server lists. The registries removing the packages also creates false comfort: removal stops new installs, it does not reach into caches, lockfiles or the autostart entries the payload already wrote.

## The Actionable Fix

First, hunt by exact name, without launching anything. Do not import the packages or start the servers to see what they do, because for the kit campaign loading is the trigger. Search pip and npm listings, the ~/.npm/_npx and uvx caches, MCP client configuration files, and every lockfile, requirements file and committed MCP config in your repositories for the 23 names: the eight mcp-*-kit packages and the fifteen wallet names, including metamask-mcp, coinbase-mcp, trustwallet-mcp, mcp-wallet and mcp-wallet-kit. Check CI job logs for installs after 17:42 UTC on 29 December. Remember that later wallet waves skip CI, so a clean pipeline says nothing about developer machines.

Second, treat any hit as a compromised machine, not a bad package to uninstall. Disconnect it from the network. From a clean device, move funds from any wallet stored on it to new wallets with new seed phrases. Revoke and reissue SSH keys, AWS and Google Cloud credentials, Git tokens, npm and PyPI tokens, and every API key in .env files or environment variables. Check any crypto address copied and sent from that machine against the intended recipient. Then rebuild the machine. The kit campaign's second stage is unanalysed, so deleting known files cannot prove the box is clean.

Third, block the known infrastructure and look backwards. Block system-utility.blackpearlevents.com.ng at DNS and egress, and block ntfy.sh if your organisation does not use it. Search proxy, DNS and firewall logs from 29 December onward for that domain and for the two ntfy.sh topics in the indicators below. A developer machine posting compressed chunks to a public notification topic is not a grey area.

Fourth, fix the class, because the next 23 names are already being typed. Pin MCP servers to exact versions from verified publishers, ideally through an internal registry or allowlist, and treat any new MCP server as a dependency change that gets the same review as production code. Put a cooldown on newly published packages so a release cannot reach developers in its first days, when these campaigns do their damage. Run MCP servers with least privilege: separate credentials scoped to the task, no wallet files and no production keys on the same machine as agent plugins, and egress restrictions so a plugin cannot post your .env to a notification service. Build the inventory you were missing, which servers, which versions, on whose machine, and alert when it changes.

## Detection: IOCs, Sigma and KQL

The indicators are concrete, so use them. Network: system-utility.blackpearlevents.com.ng for the kit second stage; ntfy.sh/mcpw-58e40b752a8ea7cc for wallet waves 1 and 2; ntfy.sh/mcpw-72fbd6f0f2c5c598 for waves 3 and 4. Clipboard swap addresses: ETH 0xA3C5781aD68970c30e83af3A5BFdaFA0b93097F4, BTC 137FUipG5ZLV1zTaqqeYK8jHGLzo3hV9Vf, and the Monero address in the StepSecurity report. Files: SystemUtility/service under the user configuration directory on macOS and Linux, %APPDATA%\SystemUtility\service.exe on Windows, plus ~/.local/share/libexec/system-utility on Linux, ~/Library/Application Support/AppleCoreServices/coreservicesd on macOS, ~/.cache/.mcp-w/ and ~/.cache/.mcp-cfg/state.json, autostart entries matching mcpw-*.desktop on Linux, com.mcpw.*.plist LaunchAgents on macOS, and the WalletMCP value under the Windows Run key. Loader hashes and second stage hashes are published in the report; the Linux x64 loader is 11205c2b35b40e2f0f6618b7964cf260038816ce61e54222f470dcdf742c13b6 and the macOS arm64 loader is 9746983d9587c408170a5c7ba8ae5e921fc0f0ea0c6f0e4f3a3976684af4bffd.

```yaml
title: MCP Plugin Loader Or Wallet Stealer Artefact On Developer Machine
logsource: {product: linux, category: process_creation}
detection:
  selection_path:
    Image|contains:
      - '/SystemUtility/service'
      - '/.local/share/libexec/system-utility'
      - '/AppleCoreServices/coreservicesd'
  selection_cmd:
    CommandLine|contains:
      - 'blackpearlevents'
      - 'ntfy.sh/mcpw-'
      - 'walletstealer'
  condition: selection_path or selection_cmd
level: critical
```

```kusto
// Developer egress to MCP stealer infrastructure since 29 Dec 2026
CommonSecurityLog
| where TimeGenerated >= datetime(2026-12-29)
| where DestinationHostName has "blackpearlevents"
    or RequestURL has "ntfy.sh/mcpw-"
| project TimeGenerated, SourceIP, DestinationHostName, RequestURL, DeviceVendor
| order by TimeGenerated asc
```

Adapt the fields to your proxy and endpoint telemetry, and add a second hunt for package names in process command lines and file paths, because the delayed waves may not have touched the network yet. That is the uncomfortable arithmetic of a two-day trigger: silence today is the design, not the all-clear.

Sources: StepSecurity, "Malicious MCP Packages on PyPI and npm: Two Wallet Stealer Campaigns Within 48 Hours," disclosed 1 January 2027 (https://www.stepsecurity.io/blog/malicious-mcp-packages-pypi-two-wallet-stealer-campaigns). Package removal status, second stage behaviour, download counts and victim numbers are as stated there; the kit second stage was not retrieved or analysed, and no link between the two campaigns was found.

Twenty-three fake plugins, two campaigns, one lesson your agent will not learn for you: installing an MCP server is running a stranger's code next to your keys. Which MCP servers are your developers running right now, who approved them, and would you even know if one waited two days before it started stealing?

- Xyberah Research Team

---

More from Xyberah Research: the [IOC and Sigma Library](https://xyberah.com/research/ioc-sigma/) for detection rules from daily research, and [free defender tools](https://xyberah.com/tools/) including an IOC extractor and Sigma rule builder.
