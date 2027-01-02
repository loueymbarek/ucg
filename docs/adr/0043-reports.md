# ADR-0043: SARIF, CycloneDX and SPDX

Date: 2 January 2027. Status: accepted by the owner (plan of step 3, task 3.4).

Scanners write their results in SARIF, and lists of parts (SBOM) in CycloneDX or SPDX. UCG reads these files (FR-067, FR-080). No new package: they are JSON.

**The command reads them, next to the scanner.** `ucg evidence sign -sarif` or `-sbom` reads the file, decides the status, and signs only a few numbers and the digest of the file. So nobody
types "passed" by hand, the evidence stays small enough for the gateway, and the server does not get the findings: they can show where a weakness is.

**Every finding counts, unless somebody says otherwise.** `-fail-from` can raise the level; the signed result has the level and all numbers. UCG refuses a result that says "passed" and has findings from that level on.
Suppressed findings do not count, and their number is shown: a developer can often suppress one in the source code.

When a finding has no level of its own, the level of its rule counts. When it is not clear which rule or level is meant, the worst one counts. When only the
name of a rule is there and the file does not describe the rule, SARIF says "warning".

**What is not complete is not good.** A scan is `incomplete` when its tool does not say that it finished well, or had an error, when there is no list of results, or when a part of the report is in another file.
Many tools, gitleaks and gosec too, write nothing about how they finished. Then UCG cannot know it. A list of parts is `incomplete` when its tool
says so, or when it has no parts. When the tool says "unknown", UCG does not mark it. Files in a list (type `file`, without a purl) are not counted as parts. So a program without any part needs `not_for` in the policy.

**Which time.** The newest result decides about a release (ADR-0041). So a good scan gets the time of its oldest part, and a failed one the time of its newest.

**The list itself can be kept, too.** `-parts-out` writes it as signed CycloneDX 1.6 with names, versions and purls only. npm writes the address of a private repository into the purl, with its token.
So UCG leaves out everything of a purl that can be an address. A list that another tool signed is kept as it is: look what is in it. UCG also takes lists that another tool signed in the usual way (in-toto, types of CycloneDX and SPDX).
A wrong one is refused. The list decides nothing: the check result does.

**What the policy and the key must say.** The names in the file are names that the scanner gives itself. Only the key says who made the evidence. Some tools write a wrong version (gitleaks always writes v8.0.0), so `-tool` and `-tool-version` win over the file.

**Limits**
- SARIF 2.1.0 with one tool in each file; CycloneDX 1.2 to 1.7 and SPDX 2.2 and 2.3, as JSON. Not SPDX 3, not XML.
- A report can have 64 MiB, and a list 50,000 parts. A signed list can have 1 MiB, which is about 8,000 parts.
- UCG cannot see whether a report is about the file that `-artifact` names. Who has the key says that.
- When the report has no time, the time of signing counts. Sign directly after the scan.
- **Update the server and the gateways first.** Older ones refuse results with these numbers. A list that was saved before stays `TYPE_NOT_READ`: sign it again with another time.
