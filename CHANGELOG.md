# Changelog

> Professional development, testing and documentation consume a considerable amount of time and resources. While the source code stays available to the community, a _print-optimized documentation_ and _priority support_ are benefits **only available for customers with an active maintenance contract**.

Every user-visible change to the TameMyCerts ACME Server, newest first. The format follows
Keep a Changelog 1.1.0 (https://keepachangelog.com/en/1.1.0/), and versions follow Semantic Versioning
(https://semver.org/). The notes of each release are its section below, taken as written.

## [1.1.0] - 2026-12-19

### Added

- ML-DSA Account keys and request signatures (RFC 9964): the ACME Server accepts the `AKP` key type
  with the algorithms ML-DSA-44, ML-DSA-65 and ML-DSA-87, on a host that can verify ML-DSA (Windows
  Server 2025 at current patch level). A client that signs with ML-DSA, such as lego from version
  5.7.0, can register an Account with an ML-DSA key, and an existing Account can move to one by key
  rollover, and back to an RSA or EC key. A key signs only with the parameter set its JWK states. A
  certificate for an ML-DSA key can now also be revoked by a request signed with that key. The
  algorithms a `badSignatureAlgorithm` problem lists follow the four of 1.0 in the same order, so a
  client that reads the list finds them where they were; on a host that cannot verify ML-DSA, nothing
  changes. In a farm, patch every node first: an Account with an ML-DSA key, registered with one or
  moved to one by key rollover on a node that verifies ML-DSA, is refused on a node that cannot, and
  cannot move back to an RSA or EC key there, since the key rollover request is signed with the ML-DSA
  key.
- The setting `Acme:AdminEvents:ClientFailuresInARow` says how many terminal failures in a row of the
  same Account and Identifier, or of the same Account and Certificate Template, raise Admin Event 6600
  `ValidationFailing`, 6601 `ValidationTargetRefused` or 6602 `CertificationAuthorityDenying`. It
  takes a value from 1 to 10 and is read live: a change applies to each pair at its next failure, a
  lower value raises nothing until then, and a higher one clears no condition already raised.

### Changed

- The request body limit in the shipped `web.config` is 128 KiB instead of 64 KiB. ML-DSA-87 keys and
  signatures are several kilobytes each, and the largest requests the protocol can produce with them,
  a revocation signed with the certificate's own key or a finalize, both naming a hundred of the
  longest DNS names, come to about 71 KB and 65.5 KB. The installer replaces `web.config` on upgrade,
  so the new limit takes effect without any action.
- A client that keeps failing is now an Admin Event at its first terminal failure, not its third.
  Each failure in a row is a run of the client, so with a daily job the Admin channel stayed quiet
  for three days while the audit channel already recorded the failure. To keep the old behaviour, set
  `Acme:AdminEvents:ClientFailuresInARow` to `3`. The messages of 6600 to 6602 and 6604 no longer
  state a fixed number of failures.
- The SQL Server client library moves from Microsoft.Data.SqlClient 7.1.2 to 8.0.0, as the 7.1 line
  loses support on 2027-02-26. The Microsoft.IdentityModel packages and
  System.IdentityModel.Tokens.Jwt, which 7.1.2 brought with it and the ACME Server never used, are no
  longer installed, and the Software Bill of Materials no longer lists them. The terms of the native
  library Microsoft.Data.SqlClient.SNI.dll are unchanged. Two behaviours of the new client can show:
  the time a request waits for a free connection of the pool now counts against the connection
  string's `Connect Timeout`, so under load an open can time out sooner than before and is answered
  `503` with `Retry-After`; and a connection over TCP to a name with several addresses, such as an
  Availability Group listener that spans subnets, now tries them all at once (`MultiSubnetFailover`).

### Fixed

- A read or single conditional write chosen as a deadlock victim, which the ACME Server runs once
  more and which then succeeds, no longer leaves an Error line from
  `Microsoft.EntityFrameworkCore.Database.Command` in the Diagnostic Log. The failed statement's line
  is now written at Information, beside the SQL statements that category writes there. A deadlock
  that is not run again, a second deadlock and every other failed statement are still written at
  Error.
- The User Guide no longer says that a Certificate Template's `cn` cannot be changed. The Certificate
  Templates console's *Change Names* changes it by deleting the template and recreating it under the
  new name with the same object identifier. The ACME Server still recognises the template, but its
  Profile is renamed, clients configured with the old name fail until they are switched over, and
  the Certification Authority issues from it only once it is published again under the new name.

### Security

- The protocol trace (`TameMyCerts.Acme.ProtocolTrace` at `Debug`) no longer writes contact addresses
  to the Diagnostic Log when the request payload also carries a nested JWS, as a newAccount request
  with an external account binding does for every client configured with EAB credentials. The
  contact is now shown by its number of entries only, as it already was in any other payload.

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
