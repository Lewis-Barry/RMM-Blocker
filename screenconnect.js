// Allows one ScreenConnect instance. App Control has no "all except" rule and a deny always beats an allow,
// so this denies every other install folder: for each of the 16 characters, one rule per wrong character.
// shortcut: checks the install folder name only; one-time sessions (AppData\Local\Apps\2.0) carry no ID there, add rules if those must be blocked too.
export const screenConnect = "ConnectWise Control / ScreenConnect";
export const isInstanceId = id => /^[0-9a-f]{16}$/.test(id);

export function instanceRules(id) {
  if (!isInstanceId(id)) throw new Error("The ScreenConnect instance ID must be 16 characters, 0-9 and a-f.");
  return [...id].flatMap((right, index) => [..."0123456789abcdef"].filter(digit => digit !== right).map(digit => {
    const start = id.slice(0, index) + digit;
    return { id: `ID_DENY_SC_${start.toUpperCase()}`, path: `*\\ScreenConnect Client (${start}*\\*` };
  }));
}

// Works on text because the Worker has no DOM. References go in the user mode scenario (12) only, like every other deny rule.
export function addInstanceRules(xml, id) {
  const rules = instanceRules(id);
  const [head, scenarios] = xml.split(/(?=<SigningScenario Value="12")/);
  const before = (text, tag, lines) => text.replace(new RegExp(`\\s*</${tag}>`), end => lines.join("") + end);
  return before(head, "FileRules", rules.map(rule => `\r\n    <Deny ID="${rule.id}" FriendlyName="${screenConnect}" FilePath="${rule.path}" />`)) +
    before(scenarios, "FileRulesRef", rules.map(rule => `\r\n          <FileRuleRef RuleID="${rule.id}" />`));
}
