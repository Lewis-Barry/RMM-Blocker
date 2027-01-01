# RMM and remote access tool blocker

RMM Guard is a free builder for blocking unapproved remote monitoring and management (RMM) and remote access tools on Windows and macOS. It runs entirely in the browser.

Use the builder at [rmmguard.com](https://rmmguard.com/).

## Platform support

### Windows App Control for Business

The Windows policy uses App Control for Business, formerly Windows Defender Application Control (WDAC). It denies tool execution by filename and folder path.

- Deploy through Microsoft Intune.
- Enforce the policy rather than run it in audit mode.
- Target Windows 11 24H2 and newer.
- Many rules use wildcard paths that older Windows versions do not support.

The policy blocks file execution but cannot identify renamed copies or tools run from unexpected folders. The Defender IOC export adds network indicators as a separate control.

### macOS app control

The macOS policy denies tools by code-signing identity in a declarative App Settings configuration. It requires macOS 27 or newer and supervised Macs enrolled through Automated Device Enrollment.

- `teamId` denies binaries signed by the vendor.
- `teamId` plus `signingId` denies one binary when the Team ID signs unrelated software.
- A Signing ID alone is not accepted.

Microsoft, Google, Adobe, 1Password and Cloudflare Team IDs require a Signing ID. A rule must match the vendor's real installer signature.

### Browser blocking

The Browsers page builds an XML policy that allows Microsoft Edge and denies every other browser. It does not export IOC indicators.

The source is `Browsers/Blocking_Web_Browsers_-_Except_Edge.xml`. Browser names in each rule's `FriendlyName` determine how the page groups the tools.

## Requirements

- Microsoft Intune for the Windows and macOS policies.
- Microsoft Defender for Endpoint for the network indicators.
- A license that includes Microsoft Intune and Defender for Endpoint:
  - Microsoft 365 Business Premium
  - Microsoft 365 E3
  - Microsoft 365 E5
  - Microsoft 365 E7
- Microsoft Defender Suite for Business Premium, an optional Business Premium add-on, for KQL hunting.

## Builder workflow

1. Select the tools to exclude.
2. Choose Windows, macOS or both.
3. Download the XML, Defender IOC CSVs or macOS policy files you need.

Search, filters, sorting and pagination only change which rows you see. The builder keeps your exclusions and filters when you visit a guide and return in the same tab. Reloading clears the selection. **Reset** clears all exclusions and **Undo reset** restores them.

Tick **Exclude** next to **ConnectWise Control / ScreenConnect** to show the optional **ScreenConnect instance ID** field. Enter the 16 characters from the installation folder to restrict the Windows exclusion to one instance. Leave the field blank to exclude all instances. One-time support sessions fall outside these folder rules.

The Defender IOCs panel prepares CSVs automatically. Select the download button to save them.

## Windows execution discovery

Before choosing exclusions, open **Check Windows execution history** in the builder. Both methods use the full current Windows block list, independently of the tools you have excluded.

- **Defender KQL:** queries process creation in `DeviceProcessEvents` over 30 days and groups matches by device and executable path. Requires access to Advanced hunting and Defender for Endpoint telemetry.
- **Local PowerShell:** run as administrator or SYSTEM in Windows PowerShell 5.1 or later. Reads retained Security event 4688 and Sysmon event 1 records for the last 30 days, and takes a separate snapshot of currently running executable paths. Starts with a per-device RMM summary (MATCH, NO MATCH (available data), or INCONCLUSIVE), including names of matched tools and coverage by source. Capture host and warning output in RMM to see this summary. Outputs tool names, matched rules, paths, first/last observations and source as CSV on the success stream; does not upload results, enable logging or change policy. Do not sum observations from different sources as the same process can be recorded twice.

These are filename/path matches, not proof of identity or a complete execution history. Folder deny rules are included; DLL loads are not. Logs may be absent, disabled or overwritten. Review any matches and validate exclusions on a pilot device; an empty result does not establish that a tool never ran.

## Windows deployment

The exported WDAC policy:

- Removes filename and folder deny rules for selected tools.
- Removes matching `FileRuleRef` elements.
- Keeps allow rules, policy IDs, settings and unrelated rules.
- Returns the original source text when no tools are selected.

The policy is unsigned and uncompiled. Test it with the normal WDAC process before production deployment.

Import instructions, pilot assignment and verification steps are in [help.html](./help.html). Screenshots are in `WDACScreens`.

## macOS deployment

The macOS card provides three exports:

- A copyable block for one tool at a time.
- Intune JSON for `POST /beta/deviceManagement/configurationPolicies`.
- A PowerShell script that installs the Graph PowerShell SDK, signs in and posts the policy.

The Intune portal cannot import the JSON directly. Use Graph Explorer or the PowerShell script.

The policy uses these definition IDs:

- `app_app`
- `app_allowed`
- `app_allowed_deniedbinaries`
- `..._item_teamid`
- `..._item_signingid`

Deployment details are in [help-macos.html](./help-macos.html).

## Defender IOC deployment

The IOC exports contain domains and IP addresses for the RMM and remote access tools. The app combines the three source CSVs and applies tool exclusions locally.

- Batches contain at most 500 indicators.
- Every row keeps its original `Block` action and metadata.
- The export creates no Allow indicators.
- The network discovery KQL includes every bundled domain and IP.

Import instructions and verification steps are in [help-ioc.html](./help-ioc.html). Screenshots are in `DefenderScreens`.

Set `RbacGroups` to a pilot Defender device group before testing.

## Retrieval links

The **Copy custom retrieval links** action creates URLs for automation. These URLs return the latest published lists minus the requested exclusions.

- `https://rmmguard.com/api/wdac.xml` returns the WDAC policy.
- `https://rmmguard.com/api/iocs.csv` returns every indicator in one CSV.
- `https://rmmguard.com/api/macos.json` returns the Intune settings catalog body.

Add one `exclude=<tool name>` query parameter for each excluded tool. An unknown tool name returns HTTP 400.

With ScreenConnect excluded, add `screenconnect=<instance ID>` to `wdac.xml` to allow only that instance to be installed. The ID is the 16 characters in the folder name `ScreenConnect Client (ID)`. App Control cannot express "all except", so `screenconnect.js` adds 240 deny rules that match every other ID. It checks the folder name, not the signature, and does not cover one-time support sessions.

The Cloudflare Worker in `worker/` serves these URLs. It reads the live site on every request.

Redeploy the Worker after changing `worker/index.js`, `ioc.js`, `macos.js` or `screenconnect.js`:

```text
cd worker
npx wrangler deploy
```

Test the Worker with:

```text
node --test worker/worker.test.mjs
```

## Product data

`products.json` is the only source file for product names, paths, domains, IP addresses and macOS signatures.

Supported fields:

- `paths`: WDAC wildcard file or folder rules.
- `domains`: network domains.
- `vendorDomains`: vendor-wide domains.
- `ips`: IP addresses.
- `macos`: Team ID and Signing ID rules.

List a shared path or indicator under every product that owns it. Shared entries are emitted once.

Read macOS signatures from the vendor's real installer:

```text
codesign -dvvv "/Applications/Example.app" 2>&1 | grep -E "^(Identifier|TeamIdentifier)="
```

Use the installer in the `source` field:

```json
"macos": {
  "rules": [{ "teamId": "H7UGFBUGV6" }],
  "cask": "teamviewer",
  "source": "https://download.teamviewer.com/download/TeamViewer.dmg",
  "verified": "2026-11-08"
}
```

Bump `version` after a policy change. The build script validates the policy and regenerates committed outputs:

```text
node build.mjs
```

This updates `Blocking_RMMsv5.xml`, the Defender CSVs, `llms.txt`, the tool directory, the individual tool pages and the sitemap. Edit the shared header in `siteHeader` in `tool-pages.mjs` and the footer and guide navigation in `site-shell.mjs`. The build updates these regions on the hand-written pages too.

Run this check before committing:

```text
node build.mjs --check
```

It fails when generated pages or policy files are stale.

## lolRMM sync

`.github/workflows/lolrmm-sync.yml` checks lolRMM on the first day of each month and through manual runs. It reads the lolRMM API, adds Windows executables and network domains that are not already listed, bumps the product version and opens a `lolRMM-sync` pull request.

The sync script is `scripts/sync-lolrmm.mjs`.

Its exclusions are:

- Generic file names.
- Windows and everyday application binaries.
- Shared hosting platforms such as GitHub and Azure.

`scripts/lolrmm-ignore.json` lists tools that the sync must never add.

### DeepSeek review before a sync pull request

Set `DEEPSEEK_API_KEY` in [GitHub Actions secrets](https://github.com/Lewis-Barry/RMM-Blocker/settings/secrets/actions) and in your environment for local runs. Dry runs also call DeepSeek and can incur API charges.

After local filtering, both sync scripts use [the same prompt](scripts/review-candidate.mjs) to review each proposed tool, including additions to existing products. The Windows sync sends product and tool names, description, website, capabilities and proposed filenames and domains. The macOS sync sends the product name and the matched Homebrew cask's token, names, homepage and description.

Only an explicit remote control or RMM verdict can proceed. Rejected and uncertain tools are dropped for this run. Decisions and reasons appear in the job log. A missing key, API error or invalid response stops the affected job before it writes changes. If no additions qualify, the job leaves the version and PR untouched. If the open PR uses a different review policy, the macOS job previews changes from the triggering revision and leaves that PR untouched.

Check every proposed addition before merging, using the same rules as the automated review.

- **R1** Allow remote control through an interactive desktop or shell, or RMM with active endpoint administration such as remote command execution.
- **R2** Exclude backup, file sync, file transfer, tunnelling, VPN, monitoring, ITSM, ITAM, patching and protection unless the exact product also meets R1.
- **R3** Always exclude accessibility software.
- **R4** Require a concrete capability. A generic RMM label or existing Windows rule is insufficient.
- Separate products with unclear or shared branding.

Record an exclusion in `scripts/lolrmm-ignore.json` to prevent the next sync from restoring it.

To remove a tool from an open sync pull request:

```text
node scripts/lolrmm-reject.mjs "<product name as shown in the pull request>" "<reason>"
```

The script refuses to run on `main`.

Preview a sync without changing files:

```text
node scripts/sync-lolrmm.mjs --dry-run
```

GitHub Actions must be allowed to create pull requests.

## macOS sync

The same workflow runs `scripts/sync-macos.mjs` on macOS.

- Downloads and verifies each existing Homebrew cask.
- Reads every Mach-O binary with `codesign`.
- Adds a rule only when all binaries share one Team ID.
- Rejects ad-hoc signatures, mixed signers and broad-vendor Team IDs.
- Records tools that could not be identified with certainty.

Add rejected macOS tools to `scripts/macos-ignore.json` and remove their `macos` blocks.

Preview the macOS sync on a Mac with Homebrew:

```text
node scripts/sync-macos.mjs --dry-run
```

Each new macOS app must pass DeepSeek review before its installer is fetched. Existing Team IDs still undergo signature verification on every run. Neither sync removes previously published rules.

## Local preview

Start a local server:

```text
python -m http.server 8080 --bind 127.0.0.1
```

Open `http://127.0.0.1:8080/`.

Open `/tests.html` for the browser XML and IOC regression suite. It covers CSV round trips, the 500-row boundary, shared indicators, generated downloads, themes, export summaries, search, filters, reset and responsive layouts.

Run the browser suite in headless Chrome or Edge:

```text
node run-tests.mjs [browser path]
```

GitHub Actions runs this suite for pushes and pull requests.

Run script tests:

```text
node --test scripts/*.test.mjs
```

### Automation tests

From the repository root, run the same command as CI with Node.js 22 or later.

```sh
node scripts/run-automation-tests.mjs
```

The runner uses PowerShell 7.4 or later on your PATH. On macOS and Linux (arm64 or x64), it downloads a private copy if needed. On Windows, install PowerShell 7.4 or later first.

The first run needs `curl`, internet access to PowerShell Gallery and, for the fallback runtime, `tar` and access to GitHub releases. The runner verifies SHA-256 checksums before extracting PowerShell, Pester and Microsoft Graph Authentication. It caches extracted files and CI results under `$XDG_CACHE_HOME/rmm-guard` or `~/.cache/rmm-guard`.

To use the cached runtime for the Node discovery tests, set `RMM_PWSH` to the executable path printed by the runner. Both suites honour this setting.

Pester runs in CI mode against mocked Graph calls. The certificate test needs access to local certificate services. No tenant credentials are required.

## Policy behavior

All tools start blocked. Selections remain until reset or reload.

Export removes the selected tools' filename and folder deny elements. Search and filter visibility do not affect selections or downloads.

Shared rules belong to every listed product. Excluding one owner removes the shared rule and leaves the other owner's independent rules intact.

Invalid XML, duplicate IDs, unresolved references and rules without product names stop policy export.

Review domain-wide and shared indicators before deployment. The export cannot prevent a tool from connecting through another network control.

## Hosting with GitHub Pages

1. Put `index.html`, `Blocking_RMMsv5.xml`, `IOC`, `WDACScreens` and `DefenderScreens` in the repository root.
2. Keep `help.html`, `help-ioc.html`, `theme.js`, `credits.js` and `LOLRMM-LICENSE.txt` beside the builder.
3. Open **Settings > Pages**.
4. Deploy from a branch.
5. Select the branch and `/ (root)`.

The builder needs no server-side processing or credentials. Relative URLs support project sites and custom domains.

## Attribution

Product, path and network indicator data comes from [LOLRMM](https://github.com/magicsword-io/LOLRMM), licensed under Apache 2.0. The license is in `LOLRMM-LICENSE.txt`.

LOLRMM ships no NOTICE file. The **Credits and licence** dialog identifies the modified source and states that RMM Guard is independent and provided as is.
