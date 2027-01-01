# RMM Guard app map

Search by screen label, URL, command or symbol. Follow the links to source and the **Used by** columns to other callers. Update affected rows and callers in the same change as the code. See [AGENTS.md](AGENTS.md) for checks and release rules.

**Follow an exclusion.** The directory lists every [product](products.json). The builder gets its rows from WDAC deny rules. Checking **Exclude** adds a tool name to `excluded` in [app.js](app.js#L329). `update` refreshes visible rows, warnings and exports. Excluding any owner removes a shared rule. Search and pagination leave the selection intact. Downloads use local data. Retrieval links encode the names for the Worker to apply against the latest published files.

## Pages and dialogs

| Route or feature | Entry and change zone | State and behaviour |
|---|---|---|
| `/`, `/index.html`, `#exports` | [Policy builder](index.html) → [initialize](app.js#L809) | GET the body's `data-policy` ([WDAC XML](Blocking_RMMsv5.xml)), parse, create rows, restore view and render. Both platforms default on. `enableMacs` and `enableIocs` load independently after the editor opens. A hash takes precedence over saved scroll. |
| `/browsers.html` | [Browsers](browsers.html) → same [initialize](app.js#L809) | Separate [browser XML](Browsers/Blocking_Web_Browsers_-_Except_Edge.xml) blocks browsers except Edge. The `browser-builder` body changes labels. Missing IOC and macOS controls disable those branches. |
| Search, expand, blocked/excluded filters, reset and undo | [makeTool](app.js#L283), [update](app.js#L392), [reset](app.js#L686) | Checkbox changes clear `resetSelection`. Reset snapshots names and instance ID for undo. `renderTool` and `renderSelection` use the shared selection. `attachIocDetails` and `attachMacDetails` extend row coverage and search text. |
| Windows, macOS or both | [updateMacExports](app.js#L503), [platform handlers](app.js#L553) | `windowsOn` and `macOn` read checkboxes. macOS alone limits rows to covered tools. IOC coverage applies across platforms. Platform changes restart pagination. |
| ScreenConnect instance | [makeInstanceField and updateInstance](app.js#L231) | Excluding ConnectWise Control / ScreenConnect reveals the field. Blank allows all instances. An invalid nonempty ID disables WDAC download and links. `instance-edit` returns to a hidden row. |
| WDAC download | [download click](app.js#L702) | Both builders pass policy, exclusions and instance ID to `exportPolicy`. `saveFile` uses the original basename and adds `_custom` for exclusions. |
| Defender CSVs and unmatched indicators | [updateIocExports](app.js#L158), [ioc-download](app.js#L713), [openCsvChoice](app.js#L133) | `iocExportKey` caches batches by sorted exclusions. `renderSharedIndicators` explains collateral removals. Rows without a WDAC match open `csv-modal`. `pendingCsv.skipped` affects only this download. `downloadCsvs` skips empty parts and staggers saves. |
| macOS Intune JSON and PowerShell | [macDownloads](app.js#L498), [download loop](app.js#L557) | Both rebuild from retained rules and `macData.version` on click. Empty selections disable export. `reportMissingUrl` builds a GitHub issue link. |
| macOS portal list | [mac-rules-open](app.js#L648) | `mac-modal` groups retained rules by owners. Copy individual ID chips or the tab-separated `macListText`. |
| Execution discovery, KQL | [discoveryMethods and renderExecutionDiscovery](app.js#L726) | `execution-modal` radio changes rebuild `executionText` from full `policy.rules`. Defender query searches 30 days of DeviceProcessEvents. |
| Execution discovery, PowerShell | [buildExecutionPowerShell](execution.js#L13) | Same dialog. Generated script reads Security and Sysmon history and running processes. The page copies plain text. |
| Network discovery | [kql-open](app.js#L768) | `kql-modal` builds DeviceNetworkEvents KQL from **every** bundled domain and IP. [loadIocsOnce](app.js#L39) shares a promise with CSV export and clears failures for retry. Copy uses raw `kqlText`. |
| Retrieval links and preview command | [links-open](app.js#L615) | `links-modal` always builds all three API links with sorted repeated `exclude` parameters. Only the XML link adds `screenconnect`. The command also includes the ID. |
| Policy limitations | [Main dialog](index.html#L245), [browser dialog](browsers.html#L127) | Each page owns its own `perfect-modal` copy and inline click handlers. |
| `/tools/`, `/tools/index.html` | [toolPages](tool-pages.mjs#L171) → [enhance](directory.js#L26) | Static links survive a failed products.json GET or missing product. `groups` builds searchable rule values. `refresh` selects the first visible row if needed. `positionPanel` moves details into the row at ≤740px. |
| `/tools/<slug>.html` | [toolPage](tool-pages.mjs#L101) | One static guide per product. Windows paths, network indicators and macOS rules determine sections and exclusion guidance. `shell` sets the base to the site root. |
| `/changelog.html` | [Changelog](changelog.html) → [changelog.js](changelog.js#L12) | GET [changelog.json](changelog.json). Render in file order with notes, counts and expandable product changes. Failed loads update status. |
| `/help.html` | [Windows WDAC](help.html) | `#create`, `#assign` and [screenshots](WDACScreens/). |
| `/help-ioc.html` | [Defender](help-ioc.html) | `#download`, `#protection`, `#import`, `#verify` and [screenshots](DefenderScreens/). |
| `/help-macos.html` | [macOS](help-macos.html) | `#choose` branches to `#graph`, `#portal` and `#powershell`. Assignment, verification, contribution and [screenshots](MacScreens/). |
| `/help-automation.html` | [Automation](help-automation.html) | Downloads, app setup, parameters, deployment, safety and troubleshooting. Keep examples aligned with [tenant scripts](automation/). |
| Credits | [credits.js](credits.js) | Footer button opens the injected `credits-modal` on public pages. |

## Shared browser state and modules

Used by lists name direct production consumers. Test callers are grouped under Checks. Browser imports may carry version query strings.

| Definition | Used by | Responsibility |
|---|---|---|
| [collection, rememberView](collection.js) | [app.js](app.js#L787) and [directory.js](directory.js#L26) | Sort, search, page size and page controls call the supplied refresh. `display` returns on-page rows. Top-level pages save to sessionStorage on pagehide under `rmm-view:` plus policy filename/version or directory/version. Consume once on history or internal navigation. `restoreBuilder` also restores exclusions, platforms, instance, expanded rows, focus and scroll. |
| [toolVisibility, sharedRuleWarning](builder-rules.js) | app.js → `update` | Separate platform eligibility from filtered visibility and counts. Explain paths affected by shared rule IDs. |
| [builder-ui.js](builder-ui.js), [redesign.css](redesign.css) | index.html and browsers.html | Arrow keys move within the current column of visible rows. Builder styles layer over [styles.css](styles.css), shared across pages. |
| [nav.js](nav.js), [theme.js](theme.js) | Public root pages and generated `shell` | Mobile menus, guide section tracking, screenshot toggle and sessionStorage `rmm-guide`. `applyTheme` and `restoreTheme` use localStorage `rmm-theme` with dark default. |
| [code-copy.js](code-copy.js), [copyWith and chip](app.js#L572) | help-macos.html and help-automation.html use code-copy.js. Builder groups and dialogs use app.js. | Clipboard feedback and copy controls. [Dialog close handlers](app.js#L605) are shared across builder export and discovery dialogs. |
| [analytics.js](analytics.js) | Public root pages and generated `shell` | Loads Matomo from stats.conditionalaccess.uk/matomo.js and tracks page views and links via matomo.php. |
| [parsePolicy, excludedRuleIds, exportPolicy](policy.js) | app.js | Validate SiPolicy and references, group denies by FriendlyName split on semicolon plus space, remove matching denies and references. Preserve original XML for an empty exclusion set. |
| [screenConnect, isInstanceId, instanceRules, addInstanceRules](screenconnect.js) | app.js previews, policy.js and worker/index.js inject XML, tool-pages.mjs uses the name | Shared product key and 16-hex ID rule generation for installed clients. |
| [iocSources, iocHeaders, defenderImportLimit, serializeCsv](ioc.js) | build.mjs uses all four. Worker loads sources. app.js displays the limit. | Contract for [bundled files](IOC/), column order and 500-row portal limit. `parseCsv` feeds `combineIocs` via `readIndicatorRows`. |
| [loadIocs, combineIocs, filterIocs](ioc.js#L129) | app.js uses loader and filter. Worker combines and filters directly. | GET each source, validate block rows, reject duplicates, distinguish all owners from known WDAC tools. `indicatorCsv` serves both consumers. `exportIocBatches` serves the browser. |
| [validateMacos, broadTeamIds](macos.js) | build.mjs calls validator, sync-macos.mjs uses both, `parseMacProducts` validates at runtime | Require verified Team ID and HTTPS source. Broad signers require Signing ID. See [signature requirements](AGENTS.md). |
| [parseMacProducts, loadMacProducts](macos.js#L55) | app.js via loader, Worker via parser | GET products.json and group signatures. `macRulesForSelection` intersects WDAC exclusions with covered tools before strict `filterMacRules`. |
| [buildIntunePolicy, buildPowerShellScript, reportMissingUrl](macos.js#L135) | app.js uses all three. Worker and script generator use `buildIntunePolicy`. | JSON body for Graph beta. Running the downloaded script posts the embedded body to `/deviceManagement/configurationPolicies`. |
| [executionRules](execution.js), [buildExecutionDiscoveryKql, buildNetworkDiscoveryKql, highlightKql](kql.js) | `buildExecutionPowerShell` and execution KQL share `executionRules`. app.js calls both query builders and highlighter. | Split executable and folder rules into exact names and wildcard patterns. Network query takes IOC rows separately. Highlighting affects display only. |
| [buildSyncCommand](automation.js) | app.js → `links-open` | Quotes sorted names for PowerShell and adds `-Interactive -WhatIf`. |

## Retrieval API and tenant automation

[Cloudflare routing](worker/wrangler.toml) sends `rmmguard.com/api/*` to [fetch and routes](worker/index.js#L72). Deploy from `worker/` with `npx wrangler deploy`. Each request loads the live site XML via GET. [policyTools and readSelection](worker/index.js#L19) validate exact WDAC names and optional ScreenConnect ID with its required exclusion. Unknown routes return 404, bad selections 400 and upstream or generation errors 502. The Worker dispatches by path. Both the links dialog and [Get-ApiUrl](automation/Sync-RMMGuard.ps1#L449) target these routes.

| Entry | Handler | Reads and returns |
|---|---|---|
| GET `/api/wdac.xml` | [filterPolicy](worker/index.js#L22) | String counterpart of browser `exportPolicy`. Removes self-closing Deny and FileRuleRef tags by ID, then injects instance rules if requested. Keep both implementations aligned with generated XML. |
| GET `/api/iocs.csv` | [downloadIndicators](worker/index.js#L56) | GET all `iocSources`, combine and filter, return a single CSV regardless of portal limit. Unmatched rows remain. |
| GET `/api/macos.json` | [downloadMacPolicy](worker/index.js#L64) | GET products.json, filter signatures, return Intune policy JSON. Rejects an empty deny list with 400. |

The following scripts run in the operator's environment. Microsoft Graph, Entra and Defender are external services. Paths below are relative to Graph v1.0 for setup, Graph beta for Intune and `https://api.security.microsoft.com/api` for Defender.

| Command or mode | Definition | State and external operations |
|---|---|---|
| `Setup-RMMGuardApp.ps1` | [Invoke-Graph and setup branches](automation/Setup-RMMGuardApp.ps1#L75) | GET and POST `/applications` and `/servicePrincipals`. Grant roles via POST `/servicePrincipals/{id}/appRoleAssignedTo`. Certificate writes a PFX and PATCHes the app. Secret uses POST `/applications/{id}/addPassword`. None skips credential creation. Optional federation posts to `/applications/{id}/federatedIdentityCredentials`. |
| Setup `-ManagedIdentityObjectId`, `-Remove` | [Setup and Remove-App](automation/Setup-RMMGuardApp.ps1#L89) | Existing identity uses GET `/servicePrincipals/{id}/appRoleAssignments`, grants missing roles or DELETEs matching assignments by ID. App removal DELETEs tagged apps at `/applications/{id}` and `/directory/deletedItems/{id}` and can remove the certificate file. |
| `Sync-RMMGuard.ps1 -Target All` | [Invoke-Sync and Resolve-Target](automation/Sync-RMMGuard.ps1#L760) | Dispatches `Sync-$name` to the three rows below, aggregates failures. Interactive All skips Defender. Explicit interactive Ioc fails. `-WhatIf` previews tenant changes. Optional `-MinimumReleaseAgeDays` loads /changelog.json for `Test-ReleaseAge`. |
| Sign-in and downloads | [Resolve-Auth](automation/Sync-RMMGuard.ps1#L478), [Get-RMMGuardFile](automation/Sync-RMMGuard.ps1#L567) | `Connect-RMMGuardGraph` handles interactive Graph. `Get-AccessToken` uses managed identity GET or certificate, federation or secret POST to login.microsoftonline.com/{tenant}/oauth2/v2.0/token. File GETs use exclusions and instance settings. |
| `-Target Wdac` | [Sync-Wdac](automation/Sync-RMMGuard.ps1#L647) | `Test-WdacPolicy` checks XML and deny paths. `Get-WdacXml` reads deployed settings. Compare XML and rules, then pass the `New-WdacBody` write to `Sync-IntunePolicy`. |
| `-Target Macos` | [Sync-Macos](automation/Sync-RMMGuard.ps1#L684) | `Test-MacBody`, `Get-MacRules` and `Test-MacRules` check shape and signatures. Compare signing IDs case-sensitively, then pass the settings write to `Sync-IntunePolicy`. |
| Intune policy sync | [Sync-IntunePolicy](automation/Sync-RMMGuard.ps1#L616) | `Sync-Wdac` and `Sync-Macos` supply platform writes. Creation and additions wait for release age. Check assignment on unchanged policies or after a successful write. A declined update skips assignment. `-WhatIf` previews assignment only for existing policies. |
| Intune writes and `-Assignment` | [Find-Policy](automation/Sync-RMMGuard.ps1#L577) and [Set-Assignment](automation/Sync-RMMGuard.ps1#L602) | Both targets GET and POST `/deviceManagement/configurationPolicies`, GET and PUT `/{id}` beneath it and GET `/{id}/settings`. `Sync-IntunePolicy` calls `Set-Assignment`, which reads `/{id}/assignments` and uses `Merge-AssignmentTargets` to preserve existing targets before POST `/{id}/assign`. |
| `-Target Ioc` | [Sync-Ioc](automation/Sync-RMMGuard.ps1#L722) | `ConvertFrom-IocCsv` validates desired rows. GET `/indicators?$top=10000`, stop at the cap. `Compare-IocSet` scopes changes to LOLRMM domains and IPs. POST `/indicators/import` then `/indicators/BatchDelete` as needed. Age check uses fresh WDAC version. |
| GitHub tenant schedule | [github-workflow.yml](automation/github-workflow.yml) | Downloadable template. Monday 06:00 UTC or manual. Requests GitHub OIDC token and passes it to Sync-RMMGuard.ps1. |
| Azure tenant schedule | [azure-pipelines.yml](automation/azure-pipelines.yml) | Downloadable Monday 06:00 UTC template. AzureCLI service connection supplies federated identity. Both templates pass exclusions and optional assignment and instance. |

## Catalogue, build and publishing

[products.json](products.json) owns the four-part version and products keyed by exact name. [changelog.json](changelog.json) supplies release history and tenant age checks. Run Node commands at the repository root. CI uses Node 22.

| Command, trigger or definition | Used by | Inputs, outputs and change zones |
|---|---|---|
| [node build.mjs](build.mjs#L13) | Contributors, release and sync workflows | [collectProducts](build.mjs#L87) validates fields and groups owners via `addOwner`. `paths` feed [policyXml](build.mjs#L168). `domains`, `vendorDomains` and `ips` feed [defenderFiles](build.mjs#L136). CSV filenames must match `iocSources`. `macos` goes through `validateMacos`. |
| `node build.mjs --check` | [orphans and stale](build.mjs#L45), CI | Checks generated content without writing. Normal build writes stale files and removes orphan tool HTML. Edit templates and regenerate XML, CSVs, [tools](tools/), [sitemap](sitemap.xml) and [llms.txt](llms.txt). |
| [toolPages, toolPage, shell](tool-pages.mjs#L101) | build.mjs | `slug` determines paths and rejects collisions through `toolPages`. `escape` also encodes XML attributes in `policyXml`. `slug` and `covers` also serve [siteSummary](build.mjs#L224) for llms.txt. Sitemap includes a fixed page list and generated tool URLs. |
| [siteHeader](tool-pages.mjs#L11), [guides, current, icon, guideMenu, footer](site-shell.mjs) | [withSiteNavigation](build.mjs#L151) and generated `shell` | Build replaces root headers, footer regions and help guide menus, skipping tests.html. Generated pages call header and footer directly. Keep body actions, guide outlines and region markers in root HTML. |
| [node scripts/sync-lolrmm.mjs](scripts/sync-lolrmm.mjs#L168) `[--dry-run]` | Monthly sync and manual runs | GET lolrmm.io/api/rmm_tools.json. `candidates`, `globToRegExp` and async `sync` apply [ignore](scripts/lolrmm-ignore.json) and [separate product](scripts/lolrmm-separate.json) rules. Review uncovered paths and domains per tool before updating products and changelog. `bumpVersion` also serves macOS sync and manual version bumps. |
| [node scripts/sync-macos.mjs](scripts/sync-macos.mjs#L168) `[--dry-run]` | macOS job and manual runs | GET same feed and formulae.brew.sh/api/cask.json. `registrable` and `matchCasks` match products with [ignore list](scripts/macos-ignore.json). `inspectCasks` reviews new matches before `readSignatures` uses brew and codesign. Existing cask verification is unconditional. `decide`, `apply` and `summary` handle verification, catalogue changes and reporting. Writes products and changelog for additions. |
| [reviewCandidate](scripts/review-candidate.mjs) | `sync-lolrmm.mjs` and `sync-macos.mjs`, including dry runs | POST public candidate details to DeepSeek with `DEEPSEEK_API_KEY`. Accept only remote control or RMM, log verdicts to stderr and stop on API or response errors. |
| [node scripts/lolrmm-reject.mjs](scripts/lolrmm-reject.mjs#L51) `"<product>" "<reason>"` | Sync PR reviewer | Refuses main. `reject` checks latest additions against origin/main's version. Records ignored names and reason, reverses applicable catalogue and release changes. |
| [node scripts/bump-version.mjs](scripts/bump-version.mjs#L59) `<base commit>` | [version-bump.yml](.github/workflows/version-bump.yml) on products.json pushes to main | `bump` compares per-owner `blockSet` with Git base. If blocking changed and version stayed fixed, increment and write `changelogEntry`. Workflow rebuilds, checks and pushes changes. |
| [lolrmm-sync.yml](.github/workflows/lolrmm-sync.yml) | First day of month 06:00 UTC or manual | Linux `sync` preserves pending ignores and refreshes the lolrmm-sync branch and PR. `macos` follows with installer checks and can create or extend the PR if the review policy matches. A different policy on the open PR triggers a macOS dry run from the triggering revision. Only sync steps receive the DeepSeek secret. Both jobs rebuild and test changes. |
| [indexnow.yml](.github/workflows/indexnow.yml) | Successful Pages build or manual | GET rmmguard.com/sitemap.xml and POST URLs to api.indexnow.org/indexnow. Keep the [verification file](e2ead9c7d48a4234a32da848f40fd478.txt) aligned. |

## Checks

| Entry | Coverage and conventions |
|---|---|
| [tests.yml](.github/workflows/tests.yml) | Push and pull request jobs check generated files, Node suites, Pester and headless Chrome. The [app map test](scripts/app-map.test.mjs) checks source line links and named declarations. |
| `node --test scripts/*.test.mjs worker/*.test.mjs` | [Builder rules](scripts/builder-rules.test.mjs), [execution and KQL](scripts/execution.test.mjs), [DeepSeek review](scripts/review-candidate.test.mjs), [sync, rejection and versioning](scripts/sync-lolrmm.test.mjs), [macOS and tool pages](scripts/sync-macos.test.mjs), [workflow](scripts/lolrmm-sync-workflow.test.mjs) and [Worker routes](worker/worker.test.mjs). Run `node --test scripts/*.test.mjs` after script changes. |
| `/tests.html`, [node run-tests.mjs](run-tests.mjs) `[browser path]` | Local HTTP server and headless Chrome/Edge load [tests.html](tests.html) → [tests.js](tests.js). Includes DOM and Worker WDAC parity, IOC, discovery, macOS, command and UI checks. Follow [AGENTS.md](AGENTS.md) restrictions on when to run. |
| [node scripts/run-automation-tests.mjs](scripts/run-automation-tests.mjs) | Local runs, tests.yml and both sync jobs share the [test setup](README.md#automation-tests). [Setup tests](automation/Setup-RMMGuardApp.Tests.ps1) and [sync tests](automation/Sync-RMMGuard.Tests.ps1). Keep `Invoke-Sync` last. Mirror policy ID and options, broad Team IDs and IOC header across generators and sync guards. Check canaries before shipping rules. |
