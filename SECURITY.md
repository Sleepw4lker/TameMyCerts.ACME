# Security policy

## Reporting a vulnerability

Report a vulnerability privately, through this repository's private vulnerability reporting on
GitHub: open <https://github.com/Sleepw4lker/TameMyCerts.ACME/security/advisories/new> ("Report a
vulnerability"). The report is visible to the maintainer and to you, not to the public.

**Never open a public issue, discussion or pull request for a vulnerability.** There is no e-mail
address for security reports: private vulnerability reporting is the only channel.

Describe what an attacker can do, what they need to do it (network position, an ACME Account,
permissions), the version you tested and the steps that reproduce it.

## Scope

In scope:

- the TameMyCerts ACME Server;
- its installer: the MSI package and the `Install-AcmeServer.cmd` template each release carries
  beside it;
- the Deployment Tool the installer runs, which ships with the product.

Out of scope, and where to report instead:

- **ACME clients** (certbot, Posh-ACME, simple-acme, lego, dehydrated, acme.sh, cert-manager and any
  other): the client's own project.
- **Active Directory Certificate Services, IIS, SQL Server, .NET and Windows themselves**: the
  Microsoft Security Response Center (<https://msrc.microsoft.com/report/vulnerability/new>).
- **The TameMyCerts policy module**: its own repository (<https://github.com/Sleepw4lker/TameMyCerts>).
- **A weakness that needs a misconfiguration the User Guide warns against.** The chapter "The
  security boundary" of the [User Guide](https://docs.tamemycerts.com) lists what the ACME Server
  deliberately leaves to the Certification Authority and what a deployment has to do itself.

## Supported versions

Only the latest release receives security fixes. There are no backports: a release that fixes a
vulnerability supersedes the one before it, and the fix is to upgrade.

## What happens after you report

- The report is acknowledged within 5 working days, and then assessed.
- There is no fixed date for a fix: the timeline is agreed with you for each case.
- Disclosure is coordinated: the vulnerability is published once a fixed release is out, and by
  default after 90 days at the latest.
- There is no bug bounty.

## How security fixes are announced

A security fix ships as a normal release, whose notes in `CHANGELOG.md` carry a `Security` entry.
The vulnerability is published as a GitHub Security Advisory on this repository, with a CVE
requested through GitHub when the impact warrants one.

To hear about security fixes, watch the repository's security advisories
(<https://github.com/Sleepw4lker/TameMyCerts.ACME/security/advisories>), or its releases.
