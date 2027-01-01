# GitHub Issues

Publish issues and specs to `Lewis-Barry/RMM-Blocker` using `gh`.
Before the first issue creation each session, check `gh repo view --json nameWithOwner`.
If the target differs, confirm it with the user before publishing.

- Create with `gh issue create --title "..." --body-file -` and pass Markdown on stdin.
- Fetch with `gh issue view <n> --json number,title,body,labels,comments`.
- List with `gh issue list --state open` and filter with `--label` as needed.
- Link children with `gh issue edit <parent> --add-sub-issue <child>`.
- Record blockers with `gh issue edit <child> --add-blocked-by <blocker>`.
  Work can start once all blockers are closed.
- Apply or remove labels with `gh issue edit <n> --add-label` or `--remove-label` followed by the label.
- Explain the resolution with `gh issue comment <n> --body "..."` before `gh issue close <n>`.

**PRs as a request surface: no.**

## Wayfinder

Use a `wayfinder:map` issue with child issues labelled `wayfinder:research`,
`wayfinder:prototype`, `wayfinder:grilling` or `wayfinder:task`.
In map order, claim the first open, unassigned child with no open blockers
using `gh issue edit <n> --add-assignee @me`. After resolving it, add a
summary and link under `## Decisions so far` in the map.
