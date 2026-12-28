// Keep platform coverage separate from search and filters. The result count uses
// every tool on the chosen platforms, including rows hidden by the current query.
export function toolVisibility(coverage, { windows, mac, query, filter }, selected) {
  const { name, windowsText, macText, iocText, windowsCount, macCount, iocCount } = coverage;
  const eligible = windows || (mac && macCount > 0);
  const count = (windows ? windowsCount : 0) + (mac ? macCount : 0) + iocCount;

  // Network indicators apply to both platforms. Hidden Windows paths must not match on macOS.
  const searchable = windows ? windowsText : name.toLowerCase();
  const searchText = `${searchable} ${iocText} ${mac ? macText : ""}`;
  const matchesSearch = searchText.includes(query);
  const matchesFilter = filter === "excluded" ? selected : filter === "blocked" ? !selected : true;
  const visible = eligible && matchesSearch && matchesFilter;
  return { eligible, visible, count };
}

export function sharedRuleWarning(tool, removedIds, selected) {
  const shared = tool.rules.filter(rule => removedIds.has(rule.id) && rule.names.length > 1);
  if (!shared.length) return "";
  const paths = shared.map(rule => rule.path).join(", ");
  if (!selected) return `${paths} unblocked by another exclusion.`;

  const owners = new Set(shared.flatMap(rule => rule.names));
  owners.delete(tool.name);
  return `Also unblocks ${paths} for ${[...owners].join(", ")}.`;
}
