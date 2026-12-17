# Changelog

> Professional development, testing and documentation consume a considerable amount of time and resources. While the source code stays available to the community, a _print-optimized documentation_ and _priority support_ are benefits **only available for customers with an active maintenance contract**.

Every user-visible change to the TameMyCerts ACME Server, newest first. The format follows
Keep a Changelog 1.1.0 (https://keepachangelog.com/en/1.1.0/), and versions follow Semantic Versioning
(https://semver.org/). The notes of each release are its section below, taken as written.

## [1.0.1] - 2026-12-16

### Changed

- The libraries the ACME Server carries move to the .NET 10.0.16 servicing release: Entity Framework
  Core 10.0.16, and the .NET libraries installed beside it, among them
  System.DirectoryServices.Protocols and System.Security.Cryptography.Pkcs, at 10.0.16. None of the
  versions they replace is named in a published security advisory. The ASP.NET Core runtime the
  installer requires stays at 10.0.16 or later, so a host that met the requirement of 1.0.0 needs
  nothing new.

### Fixed

- A Certificate Template is no longer served to ACME clients when the identity the ACME Server runs as
  holds Autoenroll on it, directly, through a group, or through All Extended Rights or Full Control,
  or when it has *Use subject information from existing certificates for autoenrollment renewal
  requests* checked. Such a template is meant for the ACME Server's own certificates or for
  autoenrollment. Until now, the CA certificate manager approval on the template for the ACME
  Server's own HTTPS certificate was all that kept that template from being offered as a Profile;
  the approval stays, and these two are a second safeguard beside it. The Readiness Report names
  the two new reasons `AutoenrollPermissionGranted` and `ExistingCertificateSuppliesSubject`, and
  reports the HTTPS template with the second instead of `RequiresManagerApproval`. A template that was
  served before the upgrade and is now excluded writes no Audit Event 4001, because the first discovery
  after a start has no earlier view to compare with: it is missing from the startup inventory of 4000
  events, and its reason is in the Readiness Report and, once, in the Diagnostic Log.
- A submission that fails after the request was handed to the Certification Authority, in a way
  that does not show whether it arrived (a call that broke midway, an error the CA threw), no
  longer goes on to the next Certification Authority publishing the template, which could have
  issued a second certificate for the same Order. The Order fails at once as a submission the ACME
  Server lost track of, with Audit Event 2003 `SubmissionOrphaned` and Admin Event 6016 naming the
  Certification Authority that may hold the request, and that Certification Authority is not marked
  unreachable. A CA that cannot be reached, is busy or refuses the ACME Server is still passed over
  for the next.
- `NOTICE` now names the WiX Toolset NetFx extension's custom action files (`Wix4NetFxCA_X64`
  and the `Wix4NetCheck` runtime checks) that the installer package embeds for its ASP.NET Core
  runtime check, under the Microsoft Reciprocal License like the other WiX custom actions.
- A dns-01 Challenge whose lookup gets an answer from the host's DNS resolvers that carries the
  ID of another query, or that cannot be read, now fails with the `dns` problem instead of
  `serverInternal`, and its error names none of the host's resolvers.

## [1.0.0] - 2026-12-12

This is the first release of the TameMyCerts ACME Server. It is an ACME server (RFC 8555) for
Active Directory Certificate Services, running on Windows Server: standard ACME clients obtain
certificates from your existing Certification Authorities, and your Certificate Templates keep
deciding what is issued. It needs Windows Server 2019 or later, AD CS and SQL Server. The User Guide,
published at <https://docs.tamemycerts.com>, covers everything from preparing the environment to
running it day to day. Conditions an administrator must act on are written as Admin Events to an
Event Log channel of their own, TameMyCerts-ACME/Admin, beside the audit trail in
TameMyCerts-ACME/Operational.
