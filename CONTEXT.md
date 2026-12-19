# ACME Server for Microsoft ADCS

An ACME (RFC 8555) front end that lets standard ACME clients obtain certificates from one or more Active Directory Certificate Services certification authorities.

## Language

### The service

**ACME Server**:
The product as a whole: the HTTP service, its database, and its validation engine.
_Avoid_: the app, the service, TameMyCerts (that is the sibling policy module project, not this one)

**Enrollment Identity**:
The Active Directory principal the ACME Server runs as, and the principal that appears in the CA database as the requester of every certificate it issues.
_Avoid_: service account, app pool identity

**gMSA**:
A group Managed Service Account: an Active Directory account for a service, whose password the domain manages and only the hosts allowed to retrieve it can use. The recommended Enrollment Identity.
_Avoid_: managed account, MSA (a standalone Managed Service Account is another thing)

**Audit Event**:
A record of a state change affecting certificate trust, account identity, the set of Published Templates the ACME Server offers, or the ACME Server's own operation — starting, stopping, taking up or rejecting a change of configuration, its database nearing or reaching its size limit, a Certification Authority it submits to becoming unreachable or reachable again, its Administration Probe failing, being refused or succeeding again, an Audit Event it could not write, and an Order refused for asking for the same certificate too often, which changes no state but names the client — written where Windows administrators and collectors already look. Complete enough on its own to reconstruct what happened, without reference to the Diagnostic Log.
_Avoid_: log entry, event, audit log, audit record

**Admin Event**:
A record of a condition an administrator must act on, written to the ACME Server's Admin channel (`TameMyCerts-ACME/Admin`) when it begins and when it clears: either a condition of the ACME Server's environment, or a client-side failure that persists and so threatens a certificate's continuity. A single Validation attempt is never one; a terminal failure is, from the first by default (`Acme:AdminEvents:ClientFailuresInARow`). Every Admin Event goes through the flood control, and its message stands on its own. A condition that already has an Audit Event is written as both.
_Avoid_: operational event, alert

**Diagnostic Log**:
The detailed narrative of what the ACME Server did and why, kept for troubleshooting. Never the system of record for anything.
_Avoid_: debug log, trace, application log, verbose log

**Liveness Endpoint**:
The public endpoint that reports one thing: that this process is running. Says nothing about the PKI behind it, because anonymous callers reach it.
_Avoid_: health endpoint, ping, heartbeat

**Readiness Endpoint**:
The restricted endpoint that reports everything the ACME Server depends on — the database, discovery staleness, each Certification Authority's reachability, both sinks, the audit channel, whether the last edit of the settings file took effect — to callers on the ACME Server's own host (loopback or any address of its own interfaces) and to callers from the address ranges the deployment permits, judged by the connection's own address only. A request carrying a forwarding header (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto` or `Via`) is never served, whoever sent it. What it answers is the **Readiness Report**, whose member names and state words are an interface with monitoring.
_Avoid_: health endpoint, status page, metrics

**Readiness Report**:
What the Readiness Endpoint answers: the state of each dependency, with its reasons. Its member names and state words are an interface with monitoring.
_Avoid_: health report, status page

**Trusted Proxy**:
A sender of requests whose `X-Forwarded-For` the ACME Server believes, because the deployment listed its address.
_Avoid_: known proxy, whitelisted proxy

**Client Address**:
The address a request is attributed to. Through a Trusted Proxy it is the last hop of `X-Forwarded-For`; otherwise it is the connection's own address.
_Avoid_: remote IP, caller IP, source address

**Connect-Only Probe**:
Establishing a connection to a Certification Authority as the Enrollment Identity and reading its name and the Certificate Templates it has loaded, to learn whether it is reachable, whether it lets the Enrollment Identity request certificates, and which templates it will actually accept. Submits nothing, so it leaves no trace in the CA database.
_Avoid_: ping, health check, test request

**Administration Probe**:
Reading a Certification Authority's name over its administration interface, the path revocation takes (RPC named pipes, TCP 445), to learn whether revocation could reach it. Run only while revocation is enabled; changes nothing at the CA. It is answered for an identity holding Issue and Manage Certificates, the permission revocation needs, and refused otherwise, which reads as a missing right and not as a blocked port. The Connect-Only Probe cannot stand in for it, since it uses DCOM.
_Avoid_: admin ping, revocation test

**Refused**:
Of a Certification Authority: reached, and answering that the Enrollment Identity may not request certificates from it at all — to the Connect-Only Probe or to a submission. The opposite of unreachable, which is a Certification Authority that did not answer.
_Avoid_: denied (a request the Certification Authority's policy refuses), unavailable, down

**Abandoned Call**:
A call to Active Directory or to a Certification Authority that cannot be cancelled and missed its deadline: the ACME Server stops waiting, counts it as not answered, and leaves it to finish on its own thread. Until it returns, no second call of its kind goes to the same target, and when it returns its answer is discarded.
_Avoid_: cancelled call, hung call, timed-out call

**Deployment Tool**:
The program the installer invokes for the steps the Windows Installer cannot take on its own — creating and migrating the database, granting the Enrollment Identity its data access, preparing the Diagnostic Log's directory, writing the deployment's settings. Ships with the product so that an administrator can run any one of them again.
_Avoid_: migration tool, setup helper, CLI

**Wrap Pressure**:
The audit channel discarding its oldest Audit Events because it is too small for the rate they are written at. Detectable only as the age of the oldest event still in the channel: nothing is written to announce the loss.
_Avoid_: log rotation, overflow, truncation

### The PKI side

**Certification Authority**:
An ADCS CA, discovered as a `pKIEnrollmentService` object in Active Directory. Abbreviated **CA**.
_Avoid_: issuer, PKI, certsrv

**Enterprise CA**:
A Certification Authority integrated with Active Directory, which issues from Certificate Templates. The only kind the ACME Server discovers; a standalone CA never is.
_Avoid_: AD CA, domain CA

**Subordinate CA**:
A Certification Authority whose certificate another CA signed, as opposed to a root. The issuing CA, the one that signs the ACME Server's certificates, should be one.
_Avoid_: intermediate (for the CA itself), sub CA

**Policy module**:
The part of a Certification Authority that decides whether a request is issued, held or denied, and what goes into the certificate. Windows ships one; TameMyCerts is another. Certificate policy belongs there, not in the ACME Server.
_Avoid_: policy engine, exit module (a different extension point)

**Request Certificates**:
The permission on a Certification Authority's Security tab that lets a principal submit requests to it at all; Authenticated Users hold it by default. Enroll is the permission on a Certificate Template; the Enrollment Identity needs both.
_Avoid_: Enroll (on the CA), CA enroll permission

**Issue and Manage Certificates**:
The permission on a Certification Authority's Security tab that revocation needs. AD CS calls a holder a certificate manager, or CA officer. Needed only while revocation is enabled; Manage CA never is.
_Avoid_: officer right, Certificate Manager right, right to revoke

**Manage CA**:
The permission on a Certification Authority's Security tab that makes a principal a CA administrator, who configures the Certification Authority and publishes its CRLs. The Enrollment Identity never needs it.
_Avoid_: CA admin right, full control (on the CA)

**Enroll**:
The permission on a Certificate Template that lets a principal request certificates from it, together with Read. The Enrollment Identity needs it on every Certificate Template the ACME Server serves, and Request Certificates on the Certification Authority besides.
_Avoid_: enrollment right, enroll permission (in prose)

**Autoenroll**:
The permission on a Certificate Template that lets a principal receive certificates from it through autoenrollment, together with Read and Enroll. The Enrollment Identity must not hold it on a Certificate Template the ACME Server is to serve.
_Avoid_: auto-enroll, autoenrollment permission

**Autoenrollment**:
Windows requesting and renewing a computer's or a user's certificates by itself, from the Certificate Templates on which it holds Autoenroll, once Group Policy switches it on. It renews inside the Certificate Template's Renewal Period. The ACME Server's own HTTPS certificate is renewed this way; the certificates of ACME clients never are.
_Avoid_: auto-enrollment, automatic renewal (for ACME)

**Configuration string**:
How `certutil` and `certreq` name a Certification Authority with `-config`: the DNS name of its host, a backslash, and the Certification Authority's name (`ca.contoso.com\CONTOSO-ISSUING-CA`).
_Avoid_: CA path, CA connection string

**CRL**:
A certificate revocation list: the list of revoked certificates a Certification Authority signs and publishes on a schedule. A relying party learns of a revocation only from the next CRL.
_Avoid_: revocation file

**CRL distribution point**:
A location relying parties fetch a Certification Authority's CRL from, written into the CDP extension of the certificates it issues. Abbreviated CDP.
_Avoid_: CRL URL, revocation endpoint

**AIA**:
Authority Information Access: the certificate extension that tells a relying party where to fetch the certificate of the Certification Authority that issued a certificate, and the locations a Certification Authority writes into it.
_Avoid_: issuer URL, CA certificate URL

**Certificate Template**:
An ADCS issuance policy, discovered as a `pKICertificateTemplate` object. Identified by its `msPKI-Cert-Template-OID`; named by its `cn`, never its `displayName`. A duplicated template is a different Certificate Template, whatever it is named. The console's *Change Names* changes the `cn` by deleting the template and recreating it with the same `msPKI-Cert-Template-OID`, so it stays the same Certificate Template under a new name: its Profile is renamed, and the Certification Authority must publish it again under the new name. The word between the ACME Server and a Certification Authority, and in everything written for PKI administrators (the Readiness Report, Audit Events, the Diagnostic Log, the operations manual); on the PKI side it is never called a profile. What an ACME client, or the person running it, sees is the **Profile** below.
_Avoid_: profile (on the PKI side), policy, cert type

**Schema version**:
The generation of a Certificate Template's layout, `msPKI-Template-Schema-Version`, which its Compatibility tab decides. The ACME Server serves schema version 3 and later. Not the Template Revision.
_Avoid_: template version (for this sense), compatibility level

**Key Storage Provider**:
The provider category on a Certificate Template's Cryptography tab for the providers of Cryptography API: Next Generation (CNG), as opposed to a legacy cryptographic service provider (CSP). Only a Certificate Template with a Key Storage Provider states its key algorithm, so only such a template is served.
_Avoid_: KSP (in prose), CNG provider

**Template cache**:
The copy of the Certificate Templates a Certification Authority's host keeps in its registry, refreshed from Active Directory on a schedule of its own. The Certification Authority enforces this copy, so an edited Certificate Template takes effect there at the next refresh, or at once after `certutil -pulse` on that host or a restart of its certificate service.
_Avoid_: CA template copy, template replica

**Application Policies**:
The AD CS consoles' name for extended key usages, on a Certificate Template's Extensions tab.
_Avoid_: application policy (for an extended key usage in prose)

**Issuance Requirements**:
A Certificate Template's tab for what a request needs besides Enroll: CA certificate manager approval, which the ACME Server does not serve, and a number of authorized signatures, which a Request Agent Signature provides.
_Avoid_: approval settings, signature requirements

**Published Template**:
One Certificate Template as published on one Certification Authority: the unit servability is judged on, and the thing a submission goes through. Nothing addresses one from outside; a client names a Profile, and the Certification Authority is chosen at submission.
_Avoid_: Directory Endpoint, pairing, endpoint, tenant, instance

**Profile**:
A Certificate Template with at least one Servable Published Template, as the directory offers it to ACME clients, named by the template's `cn` and described, on the page its URL in `meta.profiles` points to, by its `displayName` followed by the key it accepts. The word in everything an ACME client, or the person running it, sees: the directory, the landing page, the profile pages. What an Order may name in `profile` (draft-ietf-acme-profiles), and what the ACME Server chooses for an Order that names none, from the CSR's key and the extended key usages it asks for, by exact match with Server Authentication as the default.
_Avoid_: template (on the ACME side), endpoint

**Profile Selection**:
How the ACME Server chooses the Profile for an Order that names none: from the CSR's key and the extended key usages it asks for.
_Avoid_: template selection (on the ACME side)

**Servable**:
Of a Published Template: able to issue a certificate to an ACME client at all, which makes its Certificate Template a Profile. Judged on the combination: the Certification Authority must let the Enrollment Identity request certificates at all — as its directory object says, and as it answers itself — then it must have loaded the Certificate Template, then the Certificate Template must be issuable this way. Servability is a question of mechanism — can a certificate be issued this way — and never a judgement about whether the resulting certificate is a good idea.
_Avoid_: valid, allowed, permitted, supported

**Discovery View**:
What discovery last judged: the Certification Authorities and their Certificate Templates, each Published Template with whether it is Servable and why not, the Profiles and where a request that names none lands, and what was read with them (when Active Directory was read, as whom, and the Request Agent Certificates the host holds). Built after each directory refresh and whenever a Certification Authority's answer changes, replaced as a whole, never changed in place; whatever needs more than one of these facts for one request, report or check reads them all from one Discovery View.
_Avoid_: directory view (the ACME Directory is another thing), snapshot

**Discovery interval**:
How long a Discovery View is served before Active Directory is read again, `Acme:Discovery:RefreshInterval`. A change in Active Directory, such as a Certificate Template published or granted Enroll, is seen within one discovery interval.
_Avoid_: refresh period, cache lifetime

**Offline Template**:
A Certificate Template that lets the requester determine the subject and subject alternative names, instead of the Certification Authority building them from the requester's directory object. A Certificate Template that is not one of these is not Servable. Describes the template only: it says nothing about whether the Certification Authority is online, and an offline CA is unrelated.
_Avoid_: Supply-in-Request Template, ESS template, enrollee-supplies-subject, offline request template

**Request Agent Certificate**:
A certificate the ACME Server holds, and whose private key it can use, carrying the Certificate
Request Agent extended key usage. What a Certificate Template's requirement for an authorized
signature is satisfied with. Never the certificate an Order is for.
_Avoid_: RA certificate, enrollment agent certificate, registration authority certificate, signing certificate

**Request Agent Signature**:
The signature a Request Agent Certificate puts on a submission, so that a Certificate Template
demanding an authorized signature accepts it. It vouches for the request and says nothing about who
asked for it: the requester is still the Enrollment Identity, and the client's CSR travels inside
unchanged.
_Avoid_: RA signature, enrollment agent signature, countersignature, on-behalf-of, EOBO

**Template Revision**:
The major version of a Certificate Template. An increment is ADCS's signal that certificates issued from earlier versions are stale and should be replaced; minor version changes carry no such meaning.
_Avoid_: template version, revision number

**Reenroll All Certificate Holders**:
The Certificate Templates console's action that raises a template's major version, its Template Revision, so that the holders of its certificates renew. The ACME Server advises its own clients to renew in the same way.
_Avoid_: reenroll, mass renewal

**Renewal Period**:
How long before a certificate's expiry a Certificate Template says it should be renewed: what autoenrollment renews on, and what the Renewal Window opens on.
_Avoid_: overlap period, renewal interval

**Superseded Template**:
A Certificate Template that another Certificate Template names as one it replaces, which is how an administrator declares a template retired. Only a Servable Certificate Template that names it supersedes it. A successor takes a request off it only when the successor serves that request itself: it accepts the key and offers one of the sets of extended key usages the request is served by; and only when the request then lands on the successor, or on a successor further down its chain, never on a third template. Certificates issued from it are advised for renewal when a renewal of the same request would be issued from a Servable Certificate Template that names it, never from a third template. A template that merely stops being Servable is not superseded: that alone cannot tell a retirement from an outage. Not to be confused with a Predecessor Certificate, which is one certificate an Order replaces.
_Avoid_: retired template, deprecated template, old template

**Pending Request**:
A submission the CA has accepted but not yet issued, held for a certificate manager's decision, whether the Certificate Template, the CA's own policy setting or a policy module asked for it. The ACME Server does not serve Certificate Templates that require approval; a Pending Request arriving anyway fails the Order and stays at the CA.
_Avoid_: queued request, under submission

**Issuance Record**:
The ACME Server's own durable record that it submitted a given certificate, linking the certificate to the Account that ordered it, the Template Revision in force at the time, the request as it was made (its key, the extended key usages the CSR asked for, whether the Order named a Profile), and the coordinates needed to retrieve it from the CA again. Revocation is refused for certificates with no Issuance Record.
_Avoid_: audit row, cert log

**Chain Certificate**:
A certificate the Certification Authority returned above an issued certificate, from the certificate that signed it up to, but not including, the self-signed root, unless that root issued the certificate itself: its own certificate, or that of a CA above it, or the root in a single-tier PKI. One Certification Authority has several over its life, one per renewal, and a renewal with the same key leaves two that both verify the same issued certificate; which one belongs above a certificate is what the CA returned with it, not something worked out afterwards.
_Avoid_: CA certificate, intermediate, issuer certificate

### The ACME side

**Account**:
A registered public key, global to the ACME Server. Has no Active Directory identity.
_Avoid_: user, tenant, subscriber, client

**Account key**:
The key pair that is an Account: the client signs every request with its private key, and the ACME Server holds only the public key. A key rollover replaces it.
_Avoid_: account certificate, client key

**Key rollover**:
Replacing an Account's key with a new one through the keyChange resource. The Account, its URL and its Orders stay the same; only the key that signs for it changes.
_Avoid_: key renewal, rekey

**JWS signature algorithm**:
The algorithm a client signs its requests with, named in each request's `alg`, such as ES256, RS256 or ML-DSA-65. Each is bound to the type of the Account key.
_Avoid_: cipher, signing mode

**Directory URL**:
The one URL an ACME client is given, `https://<host>/acme/directory`, whose directory lists the URLs of everything else.
_Avoid_: ACME URL, server URL, endpoint

**External Account Binding**:
An ACME option that ties a new Account to an account the client already holds with the server's operator. The ACME Server has none.
_Avoid_: EAB (in prose)

**Nonce**:
A single-use value a client puts into each signed request so that it cannot be replayed, handed out by newNonce and with every answer to a POST.
_Avoid_: replay token

**Account Key History**:
Every key an Account has used, each with the moment it took effect: one entry when the Account is registered and one at every key change, kept whether or not dns-persist-01 is offered. It goes with its Account, and deactivating the Account leaves it in place.
_Avoid_: key log, key archive

**dns-persist-01 Record**:
The TXT record a DNS administrator publishes at `_validation-persist.<name>` for the `dns-persist-01` challenge: an issuer domain name, the hashed Account URI that binds the name to one Account, and optionally `policy=wildcard` and a `persistUntil` date. It authorizes its Account until it is removed or its date passes, which makes it a standing authorization.
_Avoid_: persistent record, validation record, standing record

**Issuer domain name**:
A name this ACME Server advertises for `dns-persist-01`, which every dns-persist-01 Record must name to be for this ACME Server. By default the host of `Acme:BaseUrl`; renaming one means republishing the records that carry it.
_Avoid_: issuer name, CA name, issuer identifier

**Dormant Account**:
An Account that holds no Issuance Record and no Order, and whose key has signed nothing within the deployment's dormancy period. A Dormant Account is deleted, and its URL is never served again.
_Avoid_: inactive account, stale account, expired account (an Account has no expiry)

**Terms of Service**:
The terms under which a deployment lets its ACME Server be used, named by URL in the directory. A client must agree to them before an Account is created for it. The ACME Server names the document and never hosts, fetches or reads it; a deployment may have none.
_Avoid_: subscriber agreement, ToS, TOS, agreement, policy

**Privacy Policy**:
The operator's own statement of how personal data is handled, named by URL in `Acme:PrivacyPolicyUrl` and linked from the landing page's Data protection section. The ACME Server names the document and never hosts or reads it, and names no controller; the policy does. A deployment may have none.
_Avoid_: data protection notice, GDPR statement

**Order**:
An Account's request for one certificate covering a set of Identifiers, issued from the Profile it names or, when it names none, from the Certificate Template its CSR is matched to at finalization.
_Avoid_: request, enrollment, job

**CSR**:
A certificate signing request (PKCS #10), sent to finalize an Order, carrying the key to be certified and the names asked for. Passed to the Certification Authority unchanged.
_Avoid_: request (for the CSR alone), PKCS10

**Identifier**:
A name an Order asks to have certified.
_Avoid_: domain, SAN, hostname

**Predecessor Certificate**:
The certificate an Order names as the one it replaces. Must have been issued by this ACME Server to the same Account and share at least one Identifier with the Order, or the Order is refused.
_Avoid_: the old certificate, superseded certificate, previous certificate

**Replacement Claim**:
An Order's hold on a Predecessor Certificate. At most one Order that has not become invalid may hold it, so an Order that fails releases it for another attempt; an Order that is issued turns it into the permanent record that the Predecessor Certificate has been replaced.
_Avoid_: replaces field, replacement link, renewal link

**Authorization**:
The ACME Server's record that a given Account has, or has not yet, demonstrated control of one Identifier.
_Avoid_: permission, grant, authz (in prose)

**Challenge**:
One offered method of demonstrating control of an Identifier.
_Avoid_: test, check, proof

**Challenge Offer**:
The challenge types an Authorization offers for an Identifier: those the build implements, narrowed to those the deployment offers, narrowed to those that can prove the Identifier's kind. Decided when the Authorization is created.
_Avoid_: enabled challenges, allowed challenge types, challenge whitelist

**Validation**:
The act of performing a Challenge and recording the outcome on the Authorization.
_Avoid_: verification, checking

**Failure Class**:
How one Validation attempt ended, by the layer it reached: `connect-timeout`, `network-unreachable`, `host-unreachable`, `refused`, `tls`, `http-answer`, `dns-no-answer`, `dns-answer`, `other`, or `success`. Kept for the Diagnostic Log and the egress aggregator, which counts attempts across Accounts and networks to tell a broken way out of the ACME Server's host from a client host that does not answer; never part of a Challenge's error.
_Avoid_: error type, failure reason

**Terminal failure**:
An Authorization that failed for good (Audit Event 2004) or a request the Certification Authority denied (Audit Event 2002): an outcome a client retries only at its next run, never a single Validation attempt.
_Avoid_: final error, hard failure

**Validation Target**:
The host the ACME Server reaches out to in order to perform a Challenge: an `http-01` hop, a `tls-alpn-01` peer, a `dns-01` name server. Named by the Identifier or by what a redirect or a delegation leads to, which is why its address is the ACME Server's decision and not the client's (ADR 0044). A Connection Target or a Query Target, which is the distinction an address rule is written in terms of (ADR 0045).
_Avoid_: the client host, the remote host, the challenge host

**Connection Target**:
A Validation Target the ACME Server opens a connection to: an `http-01` hop or the `tls-alpn-01` peer.
_Avoid_: probe target, web target

**Query Target**:
A Validation Target the ACME Server sends a DNS query to: a name server authoritative for the zone that holds the challenge record, which a CNAME can move out of the Identifier's zone. The host's own resolvers are not Query Targets — they answer the lookups that find the zone, and the ACME Server does not choose them.
_Avoid_: resolver, name server address

**Key Authorization**:
The Challenge's token bound to the Account's key: the one value every Challenge, whatever its type, ultimately asks the client to publish, so that only the holder of that key can answer for the Identifier.
_Avoid_: key auth, challenge response, token (for the combined value)

**Validation Certificate**:
The self-signed certificate a client presents during a `tls-alpn-01` Challenge, carrying the Identifier and a digest of the Key Authorization. Issued by no Certification Authority, trusted for nothing else, and never to be confused with the certificate the Order is for.
_Avoid_: challenge certificate, ALPN certificate, self-signed cert

**Renewal Window**:
The period during which the ACME Server advises a client to replace a certificate it already holds. Opens one Renewal Period before the certificate expires, as the Renewal Period stood when the certificate was issued, but not before half the certificate's real lifetime; fixed at issuance and kept in the Issuance Record; brought forward to immediately when the Template Revision has moved on since issuance and a renewal of the same request (its key, the extended key usages it asked for, and whether it named a Profile) would be issued, or when the Certificate Template has become a Superseded Template and that renewal would be issued from a Servable Certificate Template that names it. The revision a certificate was issued from is the one it states itself, where it carries the Certificate Template Information extension.
_Avoid_: renewal info, ARI window, expiry window

**Renewal information**:
ACME Renewal Information (ARI, RFC 9773): the Renewal Window the ACME Server advises for each certificate it issued.
_Avoid_: renewal info, ARI (in prose, beyond its first mention)

**Renewal Exemption**:
An Order's release from the limit on placing Orders, earned either by a Replacement Claim on a Predecessor Certificate that is inside its Renewal Window, or by an Identifier set equal to that of a certificate the same Account was issued that has not expired or expired less than 30 days ago. A certificate grants it once, to the first such Order however it was earned, and its Issuance Record keeps when; an Order whose Replacement Claim is released does not give the exemption back, so a later Order renewing the same certificate is counted like any other. Earned by the Identifier set, it is granted only while the duplicate certificate limit has room, and that limit still applies.
_Avoid_: rate limit bypass, ARI exemption, renewal allowance

**Identifier set**:
The Identifiers of an Order or of a certificate taken as a set: each by its type and lowercased value, without repetition, in no particular order, and keyed by `Identifier.SetHash`. Two requests are for the same certificate when their Identifier sets are equal, whatever order a client listed the names in.
_Avoid_: name set, FQDN set, SAN set, domain list

**Order reuse**:
Answering a newOrder with the Account's own unfinished Order instead of placing another, when the request is for the same Identifier set, Profile and `replaces` value as a pending or ready Order that has not expired. It spends no newOrder permit and is not counted by the duplicate certificate limit.
_Avoid_: order deduplication, order caching, idempotent newOrder

**Order admission**:
Deciding whether a newOrder that Order reuse did not answer may place an Order, before any Identifier is judged and in a fixed order: the failed Validation limit, the Replacement Claim, the Renewal Exemption, the newOrder permit and the Identifier budget, the refusal of a Replacement Claim that did not stand, and the duplicate certificate limit. An admitted Order is exempt or counted; one admitted as exempt that finds its Renewal Exemption granted to another Order when it is saved is counted after all, against the same limits in the same order.
_Avoid_: order gate, order precheck

**Duplicate certificate limit**:
The limit on how many certificates may be issued for one Identifier set within a window, across all Accounts: five in seven days by default, checked when an Order is placed and counted from the Issuance Records. An Order that earns a Renewal Exemption is not checked.
_Avoid_: duplicate limit, FQDN set limit, certificate rate limit
