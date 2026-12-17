# The TameMyCerts ACME Server

[User Guide](https://docs.tamemycerts.com/acme-server/latest/) | [Report a bug](https://github.com/Sleepw4lker/TameMyCerts.ACME/issues/new/choose) | [Report a vulnerability](SECURITY.md)

The TameMyCerts ACME Server is an **ACME server for Active Directory Certificate Services**,
speaking the protocol of RFC 8555 (<https://www.rfc-editor.org/rfc/rfc8555.html>), built entirely on
the Microsoft platform: Windows Server, IIS, .NET, SQL Server, an MSI package and the Windows Event
Log. A Windows PKI administrator already knows how to run it.

The documentation, the User Guide, is available at <https://docs.tamemycerts.com/acme-server/latest/>.

Autoenrollment issues certificates to domain-joined Windows machines, and to nobody else
conveniently. Everything outside that boundary (Linux servers, containers and Kubernetes workloads,
Windows servers in another forest or in none, network appliances, and the automation that builds
them) falls back to a request-and-install cycle by hand. Every one of those platforms already ships
an ACME client. This is the server those clients can talk to.

Developed in Germany by PKI expert and former Microsoft engineer Uwe Gradenegger
(<https://www.gradenegger.eu/>), with a little help from modern tooling.

Free and open source under the Apache License 2.0. Enterprise support and maintenance contracts
are available from the author; a maintenance contract includes the print-optimized PDF of the
User Guide.

## Core features

- **Sane defaults, no settings file to edit:** one `msiexec` command, given the name clients use,
  installs it; once its HTTPS certificate is bound, the Readiness Report says what is still missing.
- **Servable templates are found and chosen automatically:** create a Certificate Template, give
  the ACME Server Read and Enroll on it, and publish it on a Certification Authority that lets the
  ACME Server request certificates, and it is served. The ACME Server discovers it from Active
  Directory, offers it as a profile (draft-ietf-acme-profiles), and picks the template that fits a
  request when the client names none; several Certification Authorities publishing it fail over to each other.
- **Secure by default:** a request reaches the Certification Authority only if it asks for exactly
  the names the Account proved: no smuggled SAN attribute, no template or account named in an
  extension, no factorable RSA key. The template and the CA still decide what is certified.
- **No Active Directory account for the requester:** hosts that are not domain-joined, other
  forests, Linux, appliances, internal names and IP addresses.
- **DNS names, IP addresses and wildcards:** DNS Identifiers, IP address Identifiers (RFC 8738)
  and wildcard certificates, proved by `http-01`, `dns-01`, `tls-alpn-01` (RFC 8737) or the opt-in
  `dns-persist-01` (an IETF draft); DNS Validation asks the zone's authoritative servers directly.
- **Renewal on the PKI's schedule, as with autoenrollment:** for clients that support ACME Renewal
  Information (ARI, RFC 9773), the renewal window follows the Certificate Template's Renewal Period,
  and "Reenroll All Certificate Holders" and superseding a template make them replace their
  certificates, spread over six hours, just as autoenrollment clients do.
- **Post-quantum ready as far as Windows and the clients are:** on Windows Server 2025, certificates
  for ML-DSA keys and hybrid ML-KEM key exchange for HTTPS; ML-DSA for the ACME requests themselves
  follows in the next feature release.
- **Locked to this server:** a template's issuance requirements can demand a Request Agent
  signature, the way the Network Device Enrollment Service does it, with nothing to configure.
- **Audit and revocation:** a Windows Event Log channel of its own with identifiers that stay stable
  across versions, ready for a SIEM; revocation is opt-in.
- **Built for GDPR, self-maintaining:** it enforces its own retention periods and keeps its database
  tidy with no jobs for a database administrator to run, and the User Guide documents how to answer
  a request to see or erase personal data.

## Quality over checkboxes

ACME exists for reliable, secure automation at scale: thousands of hosts, each obtaining and
renewing certificates of its own, unattended. That is why every feature here is finished before it
ships.

- **A feature ships with its controls, or not at all, and the reason is stated.** Every feature comes
  with what keeps it safe to run: refusals for the input it must not accept, warnings in the
  Readiness Report when it is set up wrong, and Audit Events that record what it did. A feature that
  cannot yet have all of them waits.
- **The Certification Authority stays in charge.** No request policy is stricter than AD CS, and the
  Enroll permission on a Certificate Template decides what is served, so there is no second policy
  engine to drift from the first.
- **A strict policy for dependencies and the supply chain.** A third-party package is added only
  when the .NET base class library cannot do the job, and only with the author's approval. Packages
  come from nuget.org alone and are restored against committed lock files that pin the content hash
  of every package, direct and transitive. Every package licence is checked against an allowlist,
  a build fails when the Software Bill of Materials in the User Guide no longer matches the packages
  the installer carries, and the installer is signed.
- **Hosted in IIS, deliberately, not as a service of its own.**
  - The HTTPS private key never enters the ACME Server's process: HTTP.sys terminates TLS, and the
    key stays in the operating system's key isolation.
  - The web server is part of Windows: HTTP.sys parses every request and terminates TLS, and
    Windows Update patches it with the operating system, without waiting for a release of the ACME
    Server.
  - The ACME Server's own HTTPS certificate stays current without an administrator: autoenrollment
    renews it, and IIS moves the binding to the renewed certificate.
  - No hand-typed `netsh` commands for the certificate binding or the URL reservation, as a service
    of its own on HTTP.sys needs, where a missed step after a renewal leaves the old certificate
    bound until it expires: IIS registers both with HTTP.sys itself.
  - Request Filtering, request limits, IP restrictions and the legacy TLS switch act before any of
    the ACME Server's code runs.
  - The application pool keeps it running, and its health monitoring restarts a failed worker.
  - The IIS logs record every request, including those refused before the application.
  - It is what AD CS administrators already run for Web Enrollment, the enrollment web services and
    NDES.
- **Proven on a regular schedule** against eleven ACME clients (certbot, Posh-ACME, simple-acme,
  lego, dehydrated, acme.sh, Ansible's community.crypto, Caddy, Traefik, Apache mod_md and
  cert-manager) and a real AD CS, including the failure cases, not only the happy path.
- **Limits are stated, with their reasons:**
  - **No certificate policy enforcement.** Proving control of a name is the only authorization it
    enforces, and its checks of a request only keep it from asking for more. What the CA will
    certify belongs to the Certificate Template and to a policy module such as
    [TameMyCerts](https://github.com/Sleepw4lker/TameMyCerts), from the same author, where it covers
    every enrollment path rather than this one.
  - **No Certificate Templates that require manager approval.** Six of the eleven clients cannot wait
    for an approval: their wait after finalizing an Order is fixed, or a few minutes at most by
    default. Approval would appear to work, then fail in a way an administrator cannot diagnose.
  - **No CA Administrator rights**, for least privilege: holding them as well would defeat CA role
    separation and put CA administration behind a service anyone on the network can reach. Publishing
    a CRL requires them, so a revocation reaches relying parties at the CA's next CRL publication.
  - **No configuration GUI.** Settings live in a JSON file that takes effect without a restart,
    rejects an invalid change and records every change as an Audit Event; the Readiness Report says
    what is missing.
  - **No deployment on several nodes.** All state is in the database, but rate limits and Admin
    Event conditions are counted in each node's memory, so only a single node is supported.
  - **No External Account Binding yet.** It ships once it can ship with all of its controls; until
    then, restricting who can reach the site decides who may open an Account.
  - **No TLS offloading.** A proxy in front re-encrypts to the HTTPS binding; `X-Forwarded-Proto` is
    never believed, because its sender writes it.

  The User Guide's chapter "The security boundary" gives the detail of the last two.

## Requirements

Windows Server 2019 or later; Windows Server 2025 at current patch level is the recommended platform
for the ACME Server's host and for the Certification Authorities, since it is the one with full
feature support (ML-DSA keys). IIS with Request Filtering and Application Initialization, the .NET 10
Windows Server Hosting bundle with the ASP.NET Core runtime 10.0.16 or later
(<https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/hosting-bundle>), and a SQL Server you may create a database on (SQL Server Express is enough). Revocation is off
until you switch it on.
**The host must be dedicated to the ACME Server**, or the service identity narrowed to a gMSA or a
domain user: that is a security control, and the installer will not proceed until you have answered
it.

## Getting started

The steps are chapters of the [User Guide](https://docs.tamemycerts.com/acme-server/latest/). Its
chapter "Quick start" takes the smallest deployment from an empty server to a first certificate,
and its chapter "Deployment overview" lists the whole deployment in order, from planning to the
first client.

1. **Install the prerequisites**: IIS, the .NET 10 Hosting Bundle and SQL Server (Express is
   enough), as listed under [Requirements](#requirements).
2. **Create the Certificate Templates**: one for the ACME Server's own HTTPS certificate (the
   chapter "Preparing the environment"), and the ones it serves to ACME clients. Give the ACME
   Server Read and Enroll on each template it serves, and publish them on a Certification
   Authority that lets the ACME Server request certificates (the chapter "The Certification
   Authority side").
3. **Install the package** - one `msiexec` command, or the `Install-AcmeServer.cmd` template each
   release carries beside it, creates the site, the application pool, the
   database, the audit channel and the log directory: the chapter "Installing, upgrading and
   uninstalling".
4. **Ensure your environment trusts your PKI**. The ACME client must trust the root that the ACME
   Server's own HTTPS certificate chains to. This is the step that defeats most onboardings, and it works differently
   in every client: some read the operating system's trust store, others an environment variable
   or a setting of their own. The chapter "Onboarding an ACME client" says, per client, where its
   trust comes from. The Certification Authorities that issue the clients' certificates may belong
   to other trust chains, and the ACME Server delivers an issued certificate without its root:
   make sure the end entities that consume the services the ACME clients provide trust those
   hierarchies.
5. **Point the client at the directory**, with its onboarding page beside you. Until a template
   from step 2 is published and granted Enroll, on a CA that lets the ACME Server request
   certificates, the directory answers 503 and the Readiness Report (the chapter "Health: liveness
   and readiness") says what is missing.

Then read "The security boundary" on what the Enroll permission exposes, and "The audit channel"
on getting the audit trail somewhere it is kept.

## Documentation

The **User Guide** is available online at <https://docs.tamemycerts.com/acme-server/latest/>. The
print-optimized PDF comes with a maintenance contract.

For contributors, [docs/contributing.md](docs/contributing.md) covers the test tiers and how to
release, and [CONTEXT.md](CONTEXT.md) is the vocabulary.

## Reporting a bug

Report a bug as a GitHub issue on this repository, through the bug report form
(<https://github.com/Sleepw4lker/TameMyCerts.ACME/issues/new/choose>). The form asks for:

- the TameMyCerts ACME Server version and the Windows Server version;
- the ACME client and its version;
- the Readiness Report, read on the ACME Server's host from `/health/ready`;
- the relevant Event IDs from the Admin and the audit channels (`TameMyCerts-ACME/Admin` and
  `TameMyCerts-ACME/Operational`);
- an excerpt of the Diagnostic Log.

Remove host names, domain names, addresses and anything else you do not want public before you
post. The chapter "Troubleshooting" of the User Guide may already have the answer.

## Reporting a vulnerability

Report a vulnerability privately through GitHub's private vulnerability reporting, never as a
public issue. [SECURITY.md](SECURITY.md) says what is in scope, what response to expect, and how
security fixes are announced.

## Related

**TameMyCerts** (<https://github.com/Sleepw4lker/TameMyCerts>) is the policy module for ADCS from the
same author. It is not a dependency, and it is the recommended companion: this server enforces no
certificate policy of its own, and TameMyCerts is where policy belongs.

Third-party components redistributed with this product are attributed in `NOTICE`.

## License

The TameMyCerts ACME Server is licensed under the [Apache License, Version 2.0](LICENSE). See also
[NOTICE](NOTICE), which attributes the third-party components it ships.

The User Guide is a different matter: its content, and the HTML page and PDF built from it, are
licensed under [CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/) rather than
Apache-2.0. It is published as the HTML page hosted at
<https://docs.tamemycerts.com/acme-server/latest/>; its sources and the templates, fonts and cover
logo it is built with are not part of this repository, so what you get by cloning it, and every
file in it, is Apache-2.0. [NOTICE](NOTICE) attributes what the
built guide contains. The print-optimized PDF is one of the benefits of a maintenance contract and
is not published.

The cover logo on the guide's first page is under neither Apache-2.0 nor CC BY-NC-ND: it is used
with the express permission of its creator, Cybil Sykora, exclusively for the TameMyCerts family of
projects.

"TameMyCerts" is a registered trademark of Uwe Gradenegger. None of the licenses above grant any
trademark rights.
