# RMM Guard

RMM Guard helps administrators identify remote access software in use and choose which tools to block on Windows and macOS.

## Language

### Tools and coverage

**Tool**:
A distinct software product in the RMM Guard catalogue. One vendor can supply several tools, and a single tool can have several names.
_Avoid_: Vendor, executable

**RMM tool**:
A **Tool** for remote monitoring and management that gives administrators active control over endpoints, such as the ability to run commands remotely. Monitoring alone is insufficient.

**Remote access tool**:
A **Tool** that gives an operator interactive control of a remote desktop or shell. An **RMM tool** can also be a remote access tool.

**Tool coverage**:
The combination of Windows and macOS **Deny rules** and **Network indicators** associated with a **Tool**. Coverage can differ by platform.

**Deny rule**:
A condition for blocking software execution. Windows rules match filenames or paths, while macOS rules match a signing team, optionally narrowed to a specific signing identifier.

**Network indicator**:
A domain or IP address associated with one or more tools and listed for network blocking or discovery.
_Avoid_: Malicious address

**Unmatched indicator**:
A **Network indicator** for which none of the associated tools has a Windows **Deny rule**.
_Avoid_: Unknown domain

### Policy choices

**Tool exclusion**:
A choice to omit a **Tool**’s **Deny rules** and **Network indicators** from the selected outputs. Other controls can still block the tool.
_Avoid_: Allow rule, approval

**Not excluded**:
A **Tool** the administrator has kept in scope for blocking. This selection alone cannot establish whether a device prevented execution.
_Avoid_: Blocked tool

**Shared rule**:
A **Deny rule** associated with multiple tools. A **Tool exclusion** for any one of them removes the rule for all of them, leaving their independent rules intact.

**Shared indicator**:
A **Network indicator** associated with multiple tools. Excluding any one of them removes that indicator from the network block list for all of them.

**ScreenConnect instance ID**:
The 16-character hexadecimal identifier in an installed ScreenConnect client’s folder name. It narrows a Windows **Tool exclusion** to one installed instance and does not identify one-time support sessions.

### Discovery and distribution

**Execution discovery**:
A search for Windows process activity matching executable names or paths in the full Windows block list, including excluded tools. A path match alone cannot establish the software’s identity.

**Network discovery**:
A search for connections matching the full set of **Network indicators**, including those omitted from a customised block list.

**Retrieval link**:
A reusable address for the latest published list with the administrator’s exclusions applied. The same link can return different results as the catalogue changes.
_Avoid_: Snapshot

**Intune policy sync**:
The process of bringing a Windows or macOS policy in Intune up to date with a published list and the administrator’s **Tool exclusions**. A sync can add a missing **Policy assignment** even when the rules are unchanged.

**Policy assignment**:
The association between an Intune policy and the users or devices it targets. A policy can exist without any assignments.
