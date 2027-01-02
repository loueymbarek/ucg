# ADR-0044: Declared and used dependencies

Date: 2 January 2027. Status: the owner chose to use lists of scanners (plan of step 3, task 3.5).

An attacker in the build job can put a library into the file that nobody asked for. So UCG compares two lists (FR-081, FR-082): what the project **declares**, and what is **in the finished file**.

**Scanners read the project, UCG only compares.** Tools like npm, syft and the plugins of Maven and Go already read the files of each language. UCG has no code for package-lock.json or go.sum. No new package.

**The command compares, next to the scanner.** `ucg evidence sign -sbom found.json -declared declared.json` signs the numbers and the digests of both lists. So the gateway can check the result again
without large lists (as in ADR-0043). The server and the gateway refuse a result that says "passed" when its own numbers do not fit.

| What | Result |
|---|---|
| a part in the file that nobody declared, or in another version | `failed` |
| the program itself has another name or version than declared, and the list names it | `failed` |
| a part in the file without a purl or a version | `incomplete`: nobody can compare it |
| one of the lists is not complete, nothing is declared, or no declared part has a purl | `incomplete` |
| a language is declared, and the scanner found nothing of it | `incomplete`: probably the scanner cannot see it |
| a part is declared, and is not in the file | only a number: many parts are only for building or testing |

**How parts are compared.** By purl: kind, name and version. Qualifiers (`?arch=...`) do not count. Python names are the same with `-`, `_`, `.` and capital letters; all others must be exactly the same.

**What may be there without being declared** must be named with `-allow`: the project itself, or the standard library of Go. These names are signed and are in the audit record.

**Coverage.** Tested with real lists, in `internal/report/testdata/dependencies`:

| Language | Declared list | List of the file | Coverage |
|---|---|---|---|
| Node.js | `npm sbom` | syft of the folder, with its catalog for JavaScript | Good. Not when a bundler made one file: then `incomplete` |
| Python | syft of `requirements.txt` with exact versions | syft of the installed folder | Good |
| Java | plugin of CycloneDX for Maven | syft of the `.jar` files | Good when the jars have their Maven data. Gradle is not tested |
| Go | syft of `go.mod` and `go.sum` | syft of the program | Good |
| Rust | syft of `Cargo.lock` | syft of the program | Only when `cargo auditable` built it. Else `incomplete` |
| C, C++ | syft of `conan.lock` | none | **Declared only.** syft does not see what is in a compiled program, so the result is always `incomplete`. Do not require it there (`not_for`) |

**Limits**
- It finds other names and versions, not a changed library with the right name and version.
- The scanner must see it. Code that is copied into the project, or a file that no scanner knows, has no purl and is not in the list.
- Only some parts of a language missing in the file is no mistake for UCG. Look at `not_found`.
- The declared list must come from the source code in the version of the release, not from the folder of the build. Who changes the lock file declares a library: task 3.7 looks at such changes.
- When a list has no time, UCG cannot see how old it is. Make both lists directly before you sign.
- The policy cannot demand that the command used `-declared`. Use a check name of its own, such as `dependencies`, with a key that only this job has.
- What the program really loads when it runs is seen by the sensor, in step 4.
- **Update the server and the gateways first.** Older ones refuse results with `dependencies`.
