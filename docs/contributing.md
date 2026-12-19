# Contributing

## What you need

Windows and the **.NET 10 SDK** (<https://dotnet.microsoft.com/en-us/download/dotnet/10.0>), for
.NET 10, the long-term support release the product targets: it follows those releases only, and
ADR 0120 says when it moves to the next one and what the move changes. `global.json` requires SDK 10.0.405, the one CI builds with, or a later released 10.0.x, and the
build uses the newest 10.0.x installed. A newer major SDK alone does not build the repository, by
design: the SDK supplies the compiler and the analyzers, so local builds use the same SDK as CI
(ADR 0032). That is all: `git clone`, `dotnet tool restore`, `dotnet build`, and the fast test
suite runs and passes. No ADCS toolchain, no Certification Authority, no lab, no SQL Server.
Keeping that true is a constraint on the design, not a convenience: it is why the COM interfaces
are declared by hand (ADR 0018) and why every adapter to the outside world is faked at one seam (ADR 0010).

The solution targets `net10.0-windows`, deliberately: the CA adapter speaks COM to ADCS and the audit
sink writes to the Windows Event Log, so a platform-neutral target framework would only mean
suppressing warnings about something that is true anyway.

```powershell
dotnet tool restore                          # coverlet, dotnet-ef, reportgenerator, wix
dotnet build TameMyCerts.Acme.slnx
```

Read `CONTEXT.md` before naming anything: it fixes the vocabulary, and each entry lists the synonyms
the project rejects. Read the ADRs in `docs/adr/` that touch what you are changing; contradicting one
is allowed, silently overriding it is not. (The published GitHub snapshot holds neither the ADRs nor the
User Guide's sources, nor any test beyond the fast suite's unit-test projects, all of which stay in the
project's own repository, as does its issue tracker: an `ADR NNNN` or a `#NNN` in the code, the tests or
`CHANGELOG.md` points there. The tests that read the missing files skip, and
`build/Test-PublishedSnapshot.ps1` proves that a clone of the snapshot builds and passes.)

## The test tiers

There are two, and the line between them is whether a test needs something real
(`docs/adr/0010-two-tier-test-strategy.md`).

### Tier one: the fast suite

xunit v3 (<https://github.com/xunit/xunit>), everything above the adapter layer exercised for real
through one seam (the application hosted in memory and driven over HTTP) with five ports and the
clock faked: the CA adapter, the directory adapter, the DNS resolver, outbound HTTP, and the audit
sink. It runs against SQLite in seconds and gates every pull request.

**The coverage gate is how to run it:**

```powershell
./build/Measure-Coverage.ps1                 # builds, runs every test project, enforces the floor
```

ADR 0010 defines "fully covered" as **100% branch coverage of everything above the adapter layer**, and
CI enforces it rather than reporting it. Adapters carry `[ExcludeFromCodeCoverage]` because they must
contain no logic: *if an adapter needs a test, that is the signal it has grown logic that belongs above
it.* The report lands in `artifacts/coverage`.

For a tighter loop, run one test project's executable directly; the projects are
Microsoft.Testing.Platform
(<https://learn.microsoft.com/en-us/dotnet/core/testing/microsoft-testing-platform-intro>)
executables, so this is the native route:

```powershell
$exe = './tests/TameMyCerts.Acme.Server.Tests/bin/Release/net10.0-windows/TameMyCerts.Acme.Server.Tests.exe'
& $exe
& $exe --filter-class '*DocumentationTests*'
& $exe --filter-method '*badNonce*'
& $exe --list-tests
```

**The ML-DSA tests need post-quantum CNG.** Signing or verifying with ML-DSA needs Windows 11 24H2 or
later, or Windows Server 2025 with the November 2025 update or later; on an older host those tests skip,
and the rest of the suite runs. The CI job sets `TAMEMYCERTS_ACME_TEST_REQUIRE_POST_QUANTUM` to `true`,
which turns that skip into a failure (`PostQuantumHostTests`), so a runner without the support cannot
pass the gate unnoticed. Set it locally to check a host of your own.

**A mutation finding becomes an issue and a regression entry.** The seeded mutation suites (the
`*MutationTests` classes, built on `tests/TameMyCerts.Acme.Domain.Tests/Mutations/Mutator.cs`) report
every input that broke an invariant with the test, its seed, its iteration and its bytes in base64. Each finding
is filed as a `bug` issue, and its fix adds an entry to the `MutationRegressions` class in the
`Mutations` folder of the test project whose suite found it. The entry replays the reported bytes with
`Mutation.Recorded` instead of running the generator again, since a later change to a generator or to
a sample moves what a seed and an iteration produce. Its comment names the suite, the seed, the
iteration and the issue that fixed the defect, and it asserts what the fix decided, through the
suite's own judge where there is one. A finding that only reproduces on something the test has the
ACME Server issue afresh is written as the edit the seeded run made instead. The generators have
self-tests of their own, in `MutatorTests`, `MutationRunTests`, `DnsMessagesTests` and
`SecurityDescriptorMutatorTests`.

**A long run of the mutation suites is started by hand.** The fast suite runs each mutation suite
with fixed seeds and counts. Two environment variables, read by
`tests/TameMyCerts.Acme.Domain.Tests/Mutations/MutationRun.cs`, take every seeded generator further:
`TAMEMYCERTS_ACME_MUTATION_ITERATIONS` is a whole number its count is multiplied by, and
`TAMEMYCERTS_ACME_MUTATION_SEEDS` is a range of seed rounds, `first..last` or one round, where round 0
is the fast suite's own seeds and round r adds r * 1000000 to each. Unset, the suites are exactly the
fast suite, in test count and runtime. Set them and run a test project's executable with
`--filter-class '*MutationTests'`; with `TAMEMYCERTS_ACME_MUTATION_FINDINGS` set to a folder, each
finding is also written there as a line of JSON, in a file named after the test project. A finding of
a long run names the seed of its round, so it reproduces like any other, and becomes an issue and a
regression entry as above. `.forgejo/workflows/mutation.yml`, started by hand with "long run" chosen
and the two values as inputs, runs the same on the runner and keeps the logs and findings as an
artifact. Like mutation testing it never runs on its own; choose the inputs so that the run ends
within its time limit.

### Tier one, on SQL Server

The persistence model stays provider-neutral by discipline and proof (ADR 0006), and this is the proof:
the same suite, on the Express engine, with every test's database created through the same provisioner
the installer uses, and dropped afterwards, so the recovery model and the capped log are proven on every run.

```powershell
./build/Test-SqlServer.ps1                                     # LocalDB; an instance is created if needed
./build/Test-SqlServer.ps1 -ConnectionString 'Server=sql01;Integrated Security=true;Encrypt=false'
```

Or set `TAMEMYCERTS_ACME_TEST_SQLSERVER` to a connection string and run any test executable directly.

The account the tier connects as creates and drops databases, and the retention lock tests read
`sys.dm_tran_locks`, which needs `VIEW SERVER STATE` (`VIEW SERVER PERFORMANCE STATE` on SQL Server 2022
and later). A `sysadmin` holds both: the owner of a LocalDB instance is one, and so is a member of the
lab ACME Host's Administrators group, which its SQL Server Express setup made `sysadmin`.

The CI runner has no SQL Server and nothing is installed on it, so no CI job runs this tier. The nightly
lab run does, on the ACME Host's SQL Server Express after the uninstall (`tests/Lab/README.md`, phase
`ElevatedTiers`), and so does a lab run of a branch (*Testing a branch in the lab*, below). That host has
no .NET SDK: the build bundles the test executables (`build/Build-ElevatedTiersBundle.ps1`), and the
tier runs them with `-NoBuild`:

```powershell
./build/Test-SqlServer.ps1 -NoBuild -ConnectionString '<connection string>' -ResultsDirectory <folder>   # a JUnit report per test project
```

This tier also proves that an upgrade keeps the data: for every migration, the upgrade-with-data test
(`tests/TameMyCerts.Acme.Persistence.Tests/Schema/UpgradeWithDataTests.cs`) migrates a database to it and
no further, writes one row of each kind through the stores, applies the remaining migrations and reads
every row back unchanged. Its coverage starts at 1.0: while `InitialCreate` is the only migration,
it creates the schema in an empty database and reads a populated one back. No CI job runs this tier, so a pull request that adds a migration
runs `build/Test-SqlServer.ps1` by hand, or the lab on its branch, and says so in its checklist.

It is also the only place where requests race for real. The fast suite's one SQLite connection holds
one transaction at a time, so its race tests interleave two writers deterministically; the parallel
tests send copies of one request at the same moment, behind one start barrier
(`tests/TameMyCerts.Acme.Persistence.Tests/AllAtOnce.cs`), and are skipped on SQLite:

| Test class | The race |
|---|---|
| `tests/TameMyCerts.Acme.Persistence.Tests/Stores/ParallelNonceConsumptionTests.cs` | one nonce consumed through several contexts at once: exactly one consumption succeeds |
| `tests/TameMyCerts.Acme.Server.Tests/Concurrency/ParallelRequestTests.cs` | one nonce in several requests (one served, the rest `badNonce`); several finalizations of one ready Order (one submission to the Certification Authority, one CertificateIssued Audit Event); several POSTs to one pending Challenge (one queued attempt); several newAccount requests for one key (one Account); several Accounts rolling over to one new key (one winner, the others 409 naming it) |
| `tests/TameMyCerts.Acme.Validation.Tests/ParallelChallengeSettlementTests.cs` | an http-01 and a dns-01 Challenge of one Authorization settling with conflicting outcomes in overlapping attempts: exactly one outcome stands, with at most one AuthorizationFailed Audit Event |

They run with the rest of the tier, in the lab and by hand. A change to a store's write, a concurrency token or a unique
index runs them, for example with `--filter-class '*Parallel*'` on each test executable.

The per-row figures in `docs/operations/database-sizing.md` are measured, not estimated, on the same
LocalDB: `build/Measure-DatabaseFootprint.ps1` seeds a database through the stores with 10,000 Issuance
Records of a typical shape and what they imply, and reports the bytes per row of every table, row and
indexes together. A change to the schema runs it before and after and updates those figures.

### Tier two: Pester, against something real

Never gates a pull request. Each has a README or a comment-based help that says what it needs.

None of them is part of the published GitHub snapshot, which holds the fast suite's unit-test
projects and no other tests: the Pester suites below, and the exit rule their runners share, are
maintainer-only. They are described here for the maintainer and for contributors with access to the
project's own repository. Three of them run only in the project's lab: the interoperability suite,
the lab check suite and the installer tier. The package tests and the audit channel round trip run on
any Windows machine that meets the table's last column.

The lab also runs a load driver of the project's own, `tests/LoadDriver/`: an ACME client that loads
one ACME Host, races it and fuzzes it, with an invariant checker that judges the run from its files. It
is not part of the published snapshot either, and keeps its projects in a solution of their own under
`tests/`, which `build/Measure-Coverage.ps1` and `build/Test-SqlServer.ps1` build after the main one;
its tests are in the fast suite. `tests/LoadDriver/README.md` is the authority.

| Suite | What it proves | What it needs |
|---|---|---|
| `tests/Interoperability/` | certbot, Posh-ACME, simple-acme, lego, dehydrated, acme.sh and cert-manager obtain certificates unmodified, and recover from being killed mid-flight; each runs on the platform its users run it on: Posh-ACME and simple-acme on a Windows Client Host, cert-manager in the cluster of a Kubernetes Client Host, the rest on a Linux one | nothing for `-SelfTest`, which runs anywhere (with Pester 5, no tools folder) and which CI runs; a run needs the lab (a lab CA and an ACME Server deployment). `tests/Interoperability/README.md` is the authority |
| `tests/Lab/` | the lab check suite: what only a fully installed lab can prove about the ACME Server and its Certification Authority, run per machine and phase by the nightly lab run (the contract is `tests/Lab/README.md`) | nothing for `-SelfTest`, which runs anywhere and which CI runs; the checks need the lab |
| `tests/Installer/` | what the package does to a host: install, upgrade, blocked downgrade, uninstall, and what each leaves behind; whether the ACME Server starts without a request, with and without IIS Application Initialization (two installs that make no request and wait 120 s for Audit Event 5000, plus one more wait after an application pool restart; the tier installs and removes the `Web-AppInit` feature itself and leaves it installed) | **changes the machine.** A lab host, elevated, with IIS and a SQL Server. The nightly lab run executes it as the last phase on the ACME Host (`tests/Lab/README.md`, phase `InstallerTier`) |
| `tests/Installer/Package.Tests.ps1` | what the built package says without installing it: what it remembers of a deployment, and which launch conditions an upgrade, a repair or an uninstall meets (read from its tables) | the built .msi and the pinned Pester; no elevation. CI runs it |
| `tests/AuditChannel/` | every event the manifest declares, written through the real sinks, comes back out of the real channel it names with every field under its name, in the template order, with its value and keywords; only a round trip through the Event Log service proves manifest channel support, which .NET Core once broke silently for three years | an elevated shell. It registers the committed manifest and removes it again, so not on a host where the product is installed. The nightly lab run executes it on the ACME Host after the uninstall (`tests/Lab/README.md`, phase `ElevatedTiers`) |

Their runners share one exit rule, `tests/PesterRun/`: a failed test, a failed setup or
teardown block and a test file that stops before its tests run all fail the run. The package,
installer and audit channel tiers and the `-SelfTest` runs also fail a run in which no test passed.
The rule's own tests run anywhere, and CI runs them.

Each is one command, and the two that need an elevated shell say so when they do not have one:

```powershell
# Clients. The first two need no lab; the third needs one, and so does every run of the suite.
./tests/Interoperability/Install-InteroperabilityTools.ps1          # once; versions pinned in clients.json
./tests/Interoperability/Invoke-Interoperability.ps1 -SelfTest      # the suite's own unit tests, Windows and Linux command lines on either platform
./tests/Interoperability/Invoke-Interoperability.ps1 -SettingsPath C:\lab\interop.settings.json

# The lab check suite. The first runs anywhere (CI runs it); the second is what the nightly lab run calls.
./tests/Lab/Invoke-LabChecks.ps1 -SelfTest
./tests/Lab/Invoke-LabChecks.ps1 -Machine LinuxClientHost -Phase ReadOnly -ResultsPath ./results -SettingsPath ./lab.settings.json

# The installer. CHANGES THE MACHINE: a lab host, elevated.
./build/Build-Installer.ps1 -Configuration Release -Version 1.0.0.0   # pinned; the default comes from the git tags
./build/Build-Installer.ps1 -Phase Package -Version 1.0.1.0 -Package artifacts/installer/newer.msi   # the upgrade path, same staging
./tests/Installer/Invoke-InstallerTests.ps1 -UpgradePackage artifacts/installer/newer.msi

# The package's tables. Safe anywhere: reads the .msi, installs nothing.
./tests/Installer/Invoke-PackageTests.ps1

# The audit channel round trip. Elevated; registers the committed manifest and removes it again.
./tests/AuditChannel/Invoke-AuditChannelTests.ps1                  # builds the AuditChannelTool with the .NET SDK first
./tests/AuditChannel/Invoke-AuditChannelTests.ps1 -NoBuild         # runs the one already built, as the lab does
```

The audit channel tier does not register the manifest and the resource library where they are in your
checkout. The Event Log service runs as LocalService and loads the library from the path the
registration names, and a folder under a user profile is out of its reach: every event would come back
without its fields rendered. The tier copies both files to `%ProgramData%\TameMyCerts\AuditChannelTest`,
grants LocalService read access there, registers them from there and removes the copy at the end.

The installer and audit channel tiers run on the kind of host the ACME Server is deployed to, so
they need nothing beyond what Windows Server ships: run them from **Windows PowerShell 5.1**, where
IIS's `WebAdministration` module and its `IIS:` drive load natively (ADR 0036). They run with exactly
the Pester version CI runs, and fail, naming it, on any other: `tests/Interoperability/clients.json`
pins it with the SHA-256 of its package (`pester`), `.forgejo/workflows/build.yml` pins the same
(`PESTER_VERSION`, `PESTER_SHA256`), and a test in `tests/PesterRun/` fails when the two differ. The
pinned version must support Windows PowerShell 5.1, as Pester 6 does. Windows ships Pester 3.4, which
they do not use. To install the pinned one for Windows PowerShell, download the package from the
`pester` entry's `url`, check its SHA-256 against the pin, and unpack it into `Pester\<version>` in a
folder of the module path, such as `%USERPROFILE%\Documents\WindowsPowerShell\Modules`; a run
without it says the same, with the version, the URL and the hash filled in. Everything else here,
including `Build-Installer.ps1`, needs PowerShell 7.6, so build the packages on a development
machine and copy them to the lab host.

Without `-UpgradePackage` and `-OlderPackage`, the installer suite skips the upgrade and
blocked-downgrade tests rather than passing a reinstall off as an upgrade: the Windows Installer
excludes the installed version from `FindRelatedProducts`, so reinstalling the same package never
runs `RemoveExistingProducts`, which is a different code path.

The interoperability tier is the one that matters most and the one easiest to skip: a great many
decisions in this design lean on the assumption that a client which fails simply re-runs and succeeds,
and that suite is the only thing that validates it. It runs in the lab and nowhere else: no Linux client
runs on a Windows machine (there is no nested virtualization, so no WSL and no Docker), so a Windows
developer cannot drive certbot, dehydrated, acme.sh or lego locally. Its own unit tests (`-SelfTest`)
run on any machine and check every client's command lines for both platforms. The TameMyCerts-Pester-Tests
repository builds the lab and runs the suite every night, and is the source of truth for the lab's
machines and run order; `tests/Interoperability/Lab` holds the scripts it calls, and
`tests/Interoperability/README.md` the contract the suite defines. A change to one of those scripts can
only be proved by a lab run, which no pull request waits for; a branch can be run in the lab before it
merges (see "Testing a branch in the lab" below).

### What CI runs

CI is Forgejo Actions (<https://forgejo.org/docs/latest/user/actions/overview/>, ADR 0031).
`.forgejo/workflows/build.yml` runs on every pull request and every push to `main` (a branch
without a pull request is built only when you start the workflow on it by hand, and a newer push to
a pull request cancels the run still going for the older one), as parallel Windows jobs: the coding conventions (ADR 0032:
PSScriptAnalyzer (<https://github.com/PowerShell/PSScriptAnalyzer>) over every tracked script, a
`dotnet format` whitespace verification over the folder and the lab suite's self-tests, in the job `conventions`, where the lint and the lab self-tests run at the same time in one step, each in a process of its own, and print their output one after the other, and the interoperability suite's self-tests in the job `interoperability`; the build fails on any style warning in the job `test`), the
fast suite with the coverage floor enforced, the licence check of the redistributed packages, and the installer: published,
signed file by file, packaged, the package signed, every signature verified, and the signed MSI kept
as an artifact of the run, with `Install-AcmeServer.cmd` beside it (a pull request's run, or one you start by hand on a branch, also publishes the two, with a `build-info.json`, the lab's `TameMyCerts.Acme.ElevatedTiers.zip`, the test executables and the AuditChannelTool built after the package, and the lab's load driver `TameMyCerts.Acme.LoadDriver`, one self-contained file for Linux, as a version of the generic package `tamemycerts-acme`, `<version>+<commit-sha>`; a push to `main` does the same and also publishes it as `main-latest`, and a `v*` tag's build does the same without touching `main-latest`, its commit being the one the tag points to, ADR 0031, ADR 0132). The audit channel round trip and the SQL Server tier have no job: the runner is
not elevated, has no SQL Server and gets nothing installed, so a job could only ever warn that it did not
run. The nightly lab runs both on the ACME Host instead (ADR 0010). A push that changes only documentation (Markdown, `docs/images`,
and the User Guide's own build: `build/Build-Manual.sh`, `build/user-guide.yaml`, the check of the
built page's characters (`build/Test-UserGuideCharacters.mjs`, its tests and
`build/user-guide-characters.json`) and the pin of the shared documentation templates at
`build/doc-templates`) skips all of that
and runs the documentation checks of the server's test project and the manual build instead; a tag
always gets the full run. The Software Bill of Materials (`docs/operations/software-bill-of-materials.md`)
is Markdown but counts as code, because the licence check and the SBOM check read it, and a renamed
file counts by its old path as well as its new one. `build/Get-ChangeClass.mjs` makes that call, and
its tests (`node --test build/Get-ChangeClass.test.mjs`) run before it in every run. Three jobs run on every run whatever the change: `migrations`, the shipped
migrations check, `manual`, the User Guide's build, and `published-tree`, which builds the snapshot
the next release would publish to GitHub and runs the sync's denylist over it, exactly as the publish
will (ADR 0097). The installer job runs the same denylist over the text of every file in the signed
package (`build/Test-PackageText.ps1`), which the publish cannot read. Nothing in the PowerShell checks may wait
for ever: each check in `conventions` is killed after twenty minutes, naming the test it hung in
(several times what the checks take on a busy runner, so that only a hang reaches it), and the
`conventions` and `interoperability` jobs carry a timeout of thirty and fifteen minutes as the backstop. Neither may the tests: `build/Measure-Coverage.ps1` kills a test project still running after twenty minutes (`-ProjectTimeout`) and fails naming it, with its output so far, which names every test that ran for more than a minute, and the processes that were still running, and the `test` job carries a timeout of forty-five minutes as the backstop. On a pull request that changes no PowerShell (a script, module or settings file, anything under `tests/Lab/` or `tests/Interoperability/`, or the workflow), the lint and the self-tests of the lab and interoperability suites are skipped; on `main`, tags and runs started by hand they always run. No workflow runs the interoperability suite: it runs
nightly in the lab outside CI, against the signed installer of the latest build of `main`, and
is also what you run by hand against a lab of your own (`tests/Interoperability/README.md`).

`.forgejo/workflows/mutation.yml` runs mutation testing with Stryker.NET
(<https://stryker-mutator.io/docs/stryker-net/introduction/>) on the branch you start it on by
hand; nothing starts it automatically, because a full run takes hours. It runs once per project under `src/`, with that project's config
in `build/stryker/`, against every test project that exercises it, and keeps the HTML and JSON
reports as an artifact of the run. Set its `since` input to a commit SHA, tag or branch for a partial run that mutates only the C# files changed since then and skips the projects with none; changed tests alone re-test nothing, and the score of such a run is not a full run's (the workflow's header says why). It only reports: a low score never fails it. Treat the score as
a trend and a reported survivor as a lead: Stryker's runner for these test projects is in preview,
and its per-mutant results are wrong in both directions often enough that a survivor is confirmed
by applying the mutant by hand before a test is written for it. To run one project locally, from
its folder: `dotnet tool run dotnet-stryker --config-file ../../build/stryker/<Project>.json`. Started
with "long run" chosen instead, the same workflow runs the long run of the seeded mutation suites
described under the test tiers.

A `v*` tag also runs the `packages` job, which blocks the draft release while a NuGet package is
outdated or known to be vulnerable, and `.forgejo/workflows/packages.yml` runs the same check on
`main` once a month; both are described under *Package currency* below. The `packages` job also
blocks the draft while a changelog fragment is left in `changelog.d/` (see *Releasing*). The check
that every fragment would collect runs on every run instead: in `conventions` on a code change, in
`documentation` on a documentation-only one, which is what a pull request that only adds a fragment
is. The collector's own tests (`build/Collect-Changelog.Tests.ps1`) run with the other Pester tests
of `build/` in `conventions`.

#### Testing a branch in the lab

The lab does not need a merge to test a change. Once your pull request (or a run you started by
hand on your branch) has a green build, its
signed installer is in the package registry as `<version>+<commit-sha>` (the version is in the
build's log and in the name of the kept artifact; the commit is the full 40-character SHA of the
branch's head). Dispatch the "ACME Nightly Run" workflow of the TameMyCerts-Pester-Tests
repository with its `package_version` input set to that string. The run installs that exact MSI and
tests the sources of the commit named in the package's `build-info.json`, and runs the SQL Server and
audit channel tiers with the executables of the same package version. Without the input it
tests `main-latest`, which neither a branch build nor a tag's build touches. A push that changes only documentation
builds no installer and so publishes nothing.

Versions are not removed automatically, neither those of branches nor those of `main`. Delete one
you no longer need on the package's page in the forge; nothing else refers to it.

Nothing signs locally. A local build is unsigned, and carries the version `git describe` gives it
with a fourth field of 0.

### Releasing

The notes of a release are its section of `CHANGELOG.md` (ADR 0033), and they are already written
when it is cut: every pull request with a user-visible change writes its entry in the same pull
request. It does not edit `CHANGELOG.md`, though. Each pull request adds a fragment of its own to
`changelog.d/`, so that two open pull requests never conflict over the changelog, and the release
collects the fragments into `CHANGELOG.md` (ADR 0127). Internal-only work (refactors, CI, tests)
needs no fragment.

A fragment is named `changelog.d/<issue>-<words>.<section>.md`: the issue the change answers, a few
lowercase words joined by dashes, and its Keep a Changelog section, one of `added`, `changed`,
`deprecated`, `removed`, `fixed` or `security`. It holds one or more entries written as
`CHANGELOG.md` writes them: `- ` in the first column, continuation lines indented by two spaces,
wrapped as the file is, no blank line between entries. Write it for the people running the ACME
Server, not as a copy of the commit message. `CHANGELOG.md` is part of the User Guide, so a fragment
holds ASCII punctuation only (see *Documentation is tested too*).
`./build/Collect-Changelog.ps1 -WhatIf` checks every fragment and shows where it would go, changing
nothing; every CI run does the same, and fails on a misnamed fragment, an unknown section, an empty fragment, a line that is
neither an entry nor its continuation, or a typographic character. `changelog.d/README.md` says the
same for anyone who finds the folder first.

1. Repeat the User Guide review of issue #1245 against the commit you are about to release: four
   read-only reviewers (gaps between the code and the guide, a Windows administrator new to ACME, an
   ACME administrator new to AD CS, terminology), every finding checked against the text before it is
   listed, and one list of them for the maintainer to triage. What blocks or misleads is fixed
   before the tag; what could be checked mechanically becomes a `DocumentationTests` test.
2. Bring the packages up to date: run `build/Update-Packages.ps1`, open a pull request with what it
   changed, and merge it (see *Package currency* below). Skip this when the script's `-Check`
   finds nothing outdated and nothing known to be vulnerable.
3. In a pull request of its own, set the version heading. Start by running
   `./build/Collect-Changelog.ps1`: it moves every fragment of `changelog.d/` under its section of
   `## [Unreleased]` in `CHANGELOG.md` (creating the section, or `## [Unreleased]` itself, where it
   is missing), after the entries already there and ordered by file name, and deletes the
   fragments; it commits nothing. Review the section with `git diff` and tidy it, then rename
   `## [Unreleased]` to the version and the day, as in `## [1.2.0] - 2027-03-01`, without a new
   `## [Unreleased]` above it. Merge it.
4. Check the newest Nightly Run of the TameMyCerts-Pester-Tests repository: it must be green, and
   it must have run on the very commit you are about to tag, not on an earlier one.
5. Tag the merge commit `v<major>.<minor>.<patch>` and push the tag. There are no pre-releases.
6. The tagged build drafts a Forgejo release with that section of `CHANGELOG.md` as its notes
   (`build/Get-ReleaseNotes.ps1`) and four assets: the signed MSI, the installation template
   `Install-AcmeServer.cmd`, and the User Guide as an HTML page and a PDF. The same signed MSI goes
   to the package registry as `<version>+<commit-sha>` of the tagged commit, with the files every
   build publishes there, so the lab can test the release (ADR 0132). A tag whose version has
   no section drafts nothing, and so does a tag at which a package is outdated or known to be
   vulnerable: the `packages` job fails, and the release waits for an upgrade pull request and the
   tag set again on its merge commit. The same job fails while a fragment is left in `changelog.d/`
   (`./build/Collect-Changelog.ps1 -AssertCollected`), since its entry would be missing from the
   notes: collect it in a pull request and tag that merge commit instead. Review the draft; the
   notes can still be edited there.
7. Optionally, run *Publish to GitHub* by hand with the tag and `dry_run` on, to see exactly what
   would be published. A draft's assets cannot be downloaded, so a dry run against the draft does
   not scan them for denylisted text; it says so, and the real run scans every text asset after the
   draft is published and before anything is pushed.
8. Publish the draft. That fires `.forgejo/workflows/publish-github.yml`, which pushes the
   allowlisted tree (`.forgejo/github-sync/include`) to GitHub as one commit with the tag, and
   creates the GitHub release with the notes, the SHA256s, the MSI and the installation template.
   The GitHub release carries no part of the User Guide: the HTML page is published at
   docs.tamemycerts.com only (step 9), and the PDF stays on the Forgejo release (ADR 0040).
9. Upload the User Guide's HTML page from the Forgejo release to docs.tamemycerts.com, by hand.

The User Guide cites no ADRs, because its readers never see them; this document and the code may.

#### Package currency

A release ships with current NuGet packages (ADR 0126). `build/Update-Packages.ps1` moves every
`PackageVersion` in `Directory.Packages.props` and every tool in `.config/dotnet-tools.json` to the
newest version its rules allow and regenerates every `packages.lock.json`:

- stable versions only, never a prerelease or an unlisted version;
- the packages of the .NET release line (the script lists them: the runtime's and ASP.NET Core's
  libraries, EF Core and `dotnet-ef`, the .NET extensions) stay on the major version of the target
  framework, today 10;
- every other package takes the newest minor or patch of its current major. A newer major is
  listed, never applied: it gets a pull request and a decision of its own.

It refuses to start unless `dotnet --version` is exactly the SDK `global.json` names, because a lock
file regenerated with a newer SDK can differ from what CI restores, and the locked restore then
fails. On a machine with a newer SDK, install the pinned one into a folder of its own and pass that
folder's `dotnet` as `-DotNet`. Its output lists every change, old and new version, every newer
major it left alone, and whether the packages serviced with the .NET runtime moved; when they did,
check whether the runtime the installer requires should move with them. The upgrade pull request
goes through the full build like any other.

`build/Update-Packages.ps1 -Check` changes nothing and fails when a package or tool is outdated, or
when a package any lock file holds, direct or transitive, or a tool is known to be vulnerable in
nuget.org's vulnerability database. Two places run it:

- the `packages` job of `build.yml`, on a `v*` tag only; the job that drafts the release waits for
  it, so a release cannot be drafted with outdated or vulnerable packages;
- `.forgejo/workflows/packages.yml`, every month on the Wednesday after Patch Tuesday, on `main`.
  It only reports: a red run means that packages are outdated or a new advisory names one of them,
  and the answer is an upgrade pull request made with the script. On every other Wednesday the
  scheduled run ends at once, green.

Neither check fails on a newer major version alone; both list it in the log.

#### The standing rules

A release is a promise about what is installed, so what it shipped is changed only by adding to it:

- A changed decision gets a new ADR. The old ADR's `Status:` line becomes
  `Superseded by ADR NNNN`, or `Accepted, amended by ADR NNNN` when only part of it changes, and
  its body is never edited again. A removed ADR's number is retired and never reused.
- A user-visible change is a new entry in its own release's section of `CHANGELOG.md`, written as a
  fragment in `changelog.d/` and collected at the release, never an edit of a released one.
- A schema change adds a migration (see *Schema changes* below).
- An Audit Event whose payload changes bumps its version, and the committed manifest is
  regenerated (`build/Build-AuditChannel.ps1`).

### Schema changes

The schema is a chain of EF Core migrations under
`src/TameMyCerts.Acme.Persistence/Schema/Migrations`, which the installer applies (ADR 0029). A
change to the model adds one:

```powershell
dotnet ef migrations add <PascalCaseName> --project src/TameMyCerts.Acme.Persistence --output-dir Schema/Migrations
```

Commit the migration with its Designer file and the updated model snapshot, as generated, and never
edit them by hand. `MigrationsTests` fails while the model has changes no migration carries.

The chain starts at 1.0 with one migration, `InitialCreate`, which creates the whole schema: the
migrations written before the first release were folded into it (ADR 0029). A database created by a
build from before that cannot be upgraded; drop it and let the installer create it again.

A migration a release has shipped is never edited, renamed or deleted: databases in the field have
applied it and will not apply it again. The build's *Check the shipped migrations* job
(`build/Test-ShippedMigrations.mjs`) enforces this: it fails when a migration the newest release tag
contains is changed, deleted or renamed, or when a new migration's timestamp does not sort after the
newest one that tag contains.

A migration that moves or converts data, rather than only adding to the schema, says so in its pull
request, and is tested against data, not an empty schema: run the SQL Server tier's upgrade test,
which applies the migrations of the previous release, writes rows, applies the rest and reads them
back. No CI job runs that tier, so this is a check by hand, or a lab run of the branch.

A migration that fails during an upgrade rolls the installation back: the old binaries stay in
place, and they refuse to start against a database the migration left half-done. The way back is
the backup taken before the upgrade (`docs/operations/backup.md`).

## How tests are written here

The rules that will get a review comment if you break them:

- **A test asserts what a caller observes**, never how it was produced: the bytes of an HTTP response,
  the state a later request sees, the calls that reached a faked port. A test that reaches into a state
  machine or asserts on an EF Core query is testing implementation and will obstruct refactoring.
- **Assertions are made on raw response content, not on deserialised objects.** Several required
  behaviours *are* the serialisation (JSON on a single line, no nested member inside a challenge, an
  exact link header format), and deserialising hides precisely the properties that matter.
- **Every client accommodation gets a named test that states why it exists**, because each one looks
  like a defect to a future reader who will otherwise "fix" it.
- **Audit Events are asserted; Diagnostic Log content is not.** An Audit Event is consumed by auditors
  and collectors and its identifiers are append-only, so it is external behaviour. The Diagnostic Log
  is meant to change freely as the code does.
- **Background work is driven by explicit invocation, never by waiting on a timer.** That is a design
  constraint on the hosted service, not a testing trick.

## Documentation is tested too

This documentation is held to the code, and a change to the code fails a test until the document
follows:

| Document | Test |
|---|---|
| The audit event table in `docs/operations/audit-events.md` | `AuditChannelSchemaTests`: every identifier, name, version, severity and field must match what the provider declares, and the committed manifest must be the one the provider generates |
| The settings table in `docs/operations/configuration.md`, and the shipped `appsettings.json` | `DocumentationTests`: every property of every options class, with the default the class gives it, in both, both ways; the settings the guide calls read once are those no reload rebuilds |
| The client pages under `docs/clients/` | `DocumentationTests`: one page per client the interoperability tier drives, verified against the version it pins; every client version the guide states is that one, and every table with a Client column in `docs/operations/template-selection.md`, `docs/clients/README.md` and `docs/operations/security.md` has a row for each client |
| The names monitoring and clients match on | `DocumentationTests`: the challenge types in the glossary's entry for Challenge, every readiness warning and Readiness Report member in `docs/operations/health.md`, exactly the product's own problem types, every Audit Event cited anywhere in the guide by its number and name, and the reasons of Audit Event 4001 |
| The installer in `docs/operations/installation.md` | `DocumentationTests`: the Properties table and its defaults are the package's public properties, the remembered properties are its registry values, and example commands name the default site and pool |
| The rate limits in `docs/operations/technical-reference.md` | `DocumentationTests`: one row per limit with its default, and the counts that page and the description of Audit Event 5000 state |
| Cross-references and terms | `DocumentationTests`: a section named with its page, or below, above or without a page, is a heading there, a README given by its path from the repository root included (`docs/clients/README.md`, *Section*), and so is a section named *Section* in `path` or `path` (*Section*), with the page given by its path from the repository root; every `Acme:` setting the guide names exists; the glossary is in alphabetical order and every page writes its multi-word terms in its case; no published page points at the internal record of how the clients and AD CS behave |
| Every document's references to other files | `DocumentationTests`: a backticked path that names a file in this repository must resolve; a page the manual publishes names a README by its path from the repository root, never as a bare `README.md` or a path from the page |
| The ADRs under `docs/adr/`, and every citation of one | `AdrTests`: each ADR opens with its heading and a status line (`Status: Accepted`, `Status: Superseded by ADR NNNN` or `Status: Accepted, amended by ADR NNNN`) naming ADRs that exist; file names are four digits and kebab case, one number each, never a retired one; and a bare `ADR NNNN` anywhere in `docs/`, `src/`, `tests/`, `build/` or the root documents names an ADR that exists. Another repository's ADR is cited with its name first (`Repository-Template ADR 0004`, `mRemoteUG ADR-0030`, `TameMyCerts ADR 0019`) |

So: add a setting, and document it in the same commit. Add a target client, and write its onboarding
page. Move a document, and fix what named it.

## The audit channel manifest

The manifest is **generated from the provider, never written by hand** (ADR 0027), so that what is
registered is exactly what the running code emits. After changing `AuditEventSource`, on a machine
with the Windows SDK (<https://learn.microsoft.com/en-us/windows/apps/windows-sdk/>):

```powershell
./build/Build-AuditChannel.ps1               # regenerates, compiles with mc.exe and rc.exe, updates the committed files
```

A test fails until the committed manifest matches what the provider generates. Events are written
by `EtwAuditEventTransport`, not by the runtime, with each payload laid out byte for byte as the
manifest's templates declare (`src/TameMyCerts.Acme.Server/Auditing/AuditPayloadEncoding.cs` lists
the encoding of each field type); a new field type needs an encoder there and a parser in
`AuditFieldValues`, and a test fails until both know it. Registering the result
locally needs an elevated shell, and a folder the Event Log service can read: it loads the resource
library as LocalService, which a checkout under your user profile keeps out. Copy the two files
somewhere else first, for example under `%ProgramData%`, or run the audit channel tier, which does so:

```powershell
./build/Register-AuditChannel.ps1 -ArtifactDirectory C:\ProgramData\AuditChannel   # holding the .man and the .dll from src/TameMyCerts.Acme.Server/AuditChannel
./build/Register-AuditChannel.ps1 -ArtifactDirectory C:\ProgramData\AuditChannel -Unregister
```

Adding an event is an append: identifiers are permanent, a payload change bumps the event's version, and a retired event's identifier is never reused (`docs/operations/audit-events.md`).

## The COM declarations

The Certification Authority is reached through three COM classes of Windows' own client libraries
(`certcli.dll`, and `certadm.dll`, which is part of Windows Server). Their interfaces are declared by
hand, as classic `[ComImport]` interfaces, in `src/TameMyCerts.Acme.CertificationAuthority/Interop/`
(`CertcliComDeclarations.cs`, `CertadmComDeclarations.cs`); nothing generated from a Microsoft type
library is committed, and `docs/adr/0018-hand-written-com-declarations.md` records why.

**The order of the methods in each interface is the order of its vtable.** A dual interface is called
by slot, so a method moved, inserted or dropped calls another method of the Certification Authority,
silently. Each declaration names the Windows SDK header it follows (`certcli.h`, `certadm.h`); the
base interface's methods stand first, in the header's order, and `ComInterfaceDeclarationTests` pins
every interface's IID, method names, DISPIDs and order. When you change a declaration, take the order
from the header, change the test's list in the same diff, and expect the lab run to be the proof: the
fast suite runs against fakes of the project's own interfaces and cannot see a wrong slot.

`ComInteropSmokeTests` calls the enrollment classes for real, with no Certification Authority involved.
`certadm.dll` is not registered on a Windows client, so the administration class is exercised in the lab only.

## Deliberate deviations, so nobody fixes them

Each of these looks like a mistake and is not. Every one is recorded, with its reason, in an ADR or in
a test's name:

- **Six client accommodations**: single-line JSON, flat challenge objects, a challenge never `valid`
  while its Authorization is `pending`, Boulder's (<https://github.com/letsencrypt/boulder>) exact
  `badNonce` wording, plain `GET` tolerated on the order, authorization, challenge and certificate
  resources (not on the account resource or the orders list, which answer `405` as the RFC says;
  ADR 0037), and an exact alternate-chain link header format.
- **One adapter has a test.** `TlsAlpnProbe` is excluded from coverage like every adapter, yet
  `TlsAlpnProbeTests` drives it against a TLS listener on the loopback interface. The test proves
  the platform's TLS stack, not logic of the adapter's own: that it offers `acme-tls/1`, sends the
  server name, accepts a self-signed Validation Certificate carrying an unknown critical extension,
  and surfaces a refused protocol and a cancelled handshake as the exceptions the port documents.
  Those are claims the fast suite could otherwise only assume, and a Windows update could change.
- **No repository layer over EF Core** (ADR 0006). `DbContext` is used directly behind narrow
  domain-shaped stores.
- **Hand-written COM declarations** rather than generated interop assemblies (ADR 0018).
- **Signed LDAP on port 389 rather than LDAPS** (ADR 0017). Do not "fix" this by switching to LDAPS:
  a SASL-signed session satisfies `LDAPServerIntegrity=2` without Extended Protection for
  Authentication, which .NET exposes no control over.
- **The directory object omits `meta` entirely**: emitting it with null members has broken certbot in
  the wild.

## Issues and specs

Issues are tracked in the project's own issue tracker, one per vertical slice, and a pull request names
the issue it closes. A feature larger than one issue is written up as a spec first, and its issues
point to it.

## Licensing of contributions

A contribution is accepted under the Apache License 2.0, the licence of the project (`LICENSE`). That is
section 5 of the licence: unless you state otherwise, what you submit for inclusion is licensed under
the same terms as the project, inbound as outbound. There is no contributor licence agreement and no
sign-off line to add to commits. The User Guide is maintained by the author and published separately.
