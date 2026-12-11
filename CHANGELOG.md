# Changelog

> Professional development, testing and documentation consume a considerable amount of time and resources. While the source code stays available to the community, a _print-optimized documentation_ and _priority support_ are benefits **only available for customers with an active maintenance contract**.

Every user-visible change to the TameMyCerts ACME Server, newest first. The format follows
Keep a Changelog 1.1.0 (https://keepachangelog.com/en/1.1.0/), and versions follow Semantic Versioning
(https://semver.org/). The notes of each release are its section below, taken as written.

## [1.0.0] - 2026-12-12

This is the first release of the TameMyCerts ACME Server. It is an ACME server (RFC 8555) for
Active Directory Certificate Services, running on Windows Server: standard ACME clients obtain
certificates from your existing Certification Authorities, and your Certificate Templates keep
deciding what is issued. It needs Windows Server 2019 or later, AD CS and SQL Server. The User Guide,
published at <https://docs.tamemycerts.com>, covers everything from preparing the environment to
running it day to day. Conditions an administrator must act on are written as Admin Events to an
Event Log channel of their own, TameMyCerts-ACME/Admin, beside the audit trail in
TameMyCerts-ACME/Operational.
