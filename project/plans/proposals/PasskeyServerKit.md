# Design Proposal: PasskeyServerKit — the server half of passkey sign-in, extracted from the servers that each rebuilt it

**Status:** APPROVED 2026-11-20 (owner: "ok, then we're approved"), with RP ID `keepitfun.biz` and the association file served from the Pages site, not the home server (§5). Open Question 1 (name/home) answered "that's good". No code written; the first step is the three Pages checks in §5. The owner said, 2026-11-20, *"I think this is a good approach"* to extracting it (in the discussion of the hub's remote admin, `SwiftPushInbox/project/plans/proposals/InboxChannels.md` Appendix A).
**Working name:** `SwiftPasskeyServer` (package) — the name is the owner's to choose, and is Open Question 1.
**Master Plan Reference:** SwiftWebAuthn master plan (a verifier, by design not a server); SwiftIdentity master plan (*who is asking*, not what they may do); `ijs-dashboard-server` master plan, rollout 4b (passkey sign-in).
**Why here:** the proposal sits beside SwiftWebAuthn because that package's own docs name the seam this fills: it *"declines to own where a challenge is stored"* and leaves *"single use"* to the caller. It does not belong **in** SwiftWebAuthn (§14).

**Addendum 2026-11-21 (owner: "yes to all of it").** (1) **This kit is scheduled next**: SwiftOAuthServer's consent sign-in and SwiftPushHub's AdminFromInbox both wait on it, and so does the MCP servers' move off a typed secret. (2) **VaultMCP's web view is a further donor** (§2 table). (3) **A second relying-party ID is in play.** A browser page can only use its own host, or a registrable-domain suffix of it, as the RP ID, so the owner's MCP servers on `roseclub.org:90xx` cannot use `keepitfun.biz`; they use `roseclub.org` (the dashboard's `probe.roseclub.org` already does), and the vault at `vault.keepitfun.biz` uses `keepitfun.biz`. §5's choice stands for the native apps; it is not the only RP ID. The kit therefore must take the RP ID **per server**, not assume one, and a passkey is enrolled **once per RP ID**, not once per server. (4) **Consent sign-in needs an options route that takes a binding**: the challenge for a consent must be bound to that consent's client, redirect and CSRF token, so an assertion made for one approval cannot approve another. See Open Question 7.

---

## 1. Objective

Extract the code that hosts a WebAuthn passkey ceremony over HTTP (challenges, one-time enrolment codes, a passkey store, rate limiting, sessions, the routes) into one package, so that a server adopts passkey sign-in by configuration and does not rebuild a security-critical subsystem. The first adopters are the two servers that already built it. The third, SwiftPushHub's remote admin, is why now.

## 2. Motivation

**Current situation (read from the code, 2026-11-20).**

| Where | What it holds | Size |
|---|---|---|
| `ijs-dashboard-server/.../Passkeys/` | `ChallengeStore`, `EnrolmentStore`, `PasskeyStore`, `SessionTable`, `RateLimiter`, `PasskeyRoutes`, `PasskeyService`, `PasskeySignIn`, `FileLock`, `RandomSource`, `SessionAuthenticator` | 1,380 lines, all `internal` except `IssuedEnrolment`, `PasskeySignIn`, `RandomSource` |
| `FleetWatch/.../FleetPasskeys.swift`, `FleetRouter.swift` | a relying-party factory and a secure-context check; the rest in the router | 52 lines + routes |
| `quality-gate-dashboard/.../RelyingParty.swift`, `PasskeyCeremony.swift` | the **client** side, its own copy (SwiftWebAuthnClient exists to replace it) | not counted here |
| SwiftPushHub | nothing yet; remote admin (InboxChannels Phase 3) needs all of it | — |
| `VaultMCP/Sources/VaultMCPWeb/` (added 2026-11-21) | its own `ChallengeStore` and `PasskeyFile` (a `PasskeyDirectory`), with passkeys shipped 2026-09-13. **File locations seen; not read, not compared with the dashboard's.** | not counted |
| SwiftMCPServer, FleetWatch, SwiftPushHub, VaultMCP web: OAuth consent (added 2026-11-21) | none yet: each answers "who is approving this consent" differently (a secret on the page, a login with a secret or passkey, a passkey web login, nothing). `SwiftOAuthServer/project/plans/proposals/OwnerSignIn.md` makes the kit the way they all approve with a passkey. | — |

**Workaround.** Each server writes its own. The donor's own comments show how much is easy to get wrong: a challenge is consumed *whether or not the answer verifies*; an enrolment code is redeemed when registration *begins*; the assertion's user handle is **not** trusted (it is unsigned and client-chosen); Apple's synced passkeys report a counter of zero for ever, so a stalled counter is refused only when the credential is not backed up; verification state is written to disk *before* the session exists. Every one of those is a decision someone made once, correctly, in one server.

**Drawback.** A third copy is a third place a security fix must land, in code whose only documentation of its reasoning is a comment block in the first copy. Two copies already differ in size by 25 times, so they are not the same code.

## 3. Proposed Architecture

**New package** (`SwiftPasskeyServer`, MIT, Swift 6.2, strict concurrency), two products so the HTTP-free part is usable and testable alone:

- **`SwiftPasskeyServerCore`** (no HTTP): `PasskeyCeremonies` (the donor's `PasskeyService`), `ChallengeStore`, `EnrolmentStore` and `PasskeyStore` (protocols plus the donor's file implementations, **on-disk formats unchanged**), `RateLimiter`, `PasskeyServerSettings`, `PasskeyRefusal`, `Realm`.
- **`SwiftPasskeyServerRoutes`** (depends on `SwiftHTTPService`): `registerPasskeyRoutes(...)` (the donor's four POSTs, with its status mapping: `401` the same for every refusal, `400` malformed, `429` throttled, `no-store`), and `AppSiteAssociation` (builds the `apple-app-site-association` document, §4.3).

**Depends on:** SwiftWebAuthn (`RelyingParty`, `SwiftWebAuthnIdentity`'s `PasskeyDirectory`), SwiftIdentity (`Subject`, `SessionStore`, `IdentityAudit`), SwiftHTTPService (routes only), swift-crypto.

**What changes in the donor, and what does not.** The donor's `TenantID` becomes a `Realm` (a string; a single-tenant server passes one constant). The donor's `SubjectDirectory`, `AuditOutcome` and `Authenticating` stay **the server's** and are reached through three small protocols the kit defines (§4.2). Nothing about grants, corpora, or any server's authorization moves.

## 4. API Surface (sketch; signatures settled at the first RED test, not here)

### 4.1 Core

```swift
/// A namespace for passkeys, challenges and sessions. A dashboard's tenant; a hub's constant.
public struct Realm: Hashable, Sendable, ExpressibleByStringLiteral { public let id: String }

public struct PasskeyServerSettings: Sendable, Equatable {
    public let rpID: String            // a bare host; bound to every passkey for good
    public let rpName: String
    public let origins: Set<String>    // https origins, and the app's `https://<rpID>` for native ceremonies
    public let challengeLifetime: Duration
    public let sessionLifetime: Duration
    public init(rpID: String, rpName: String, origins: Set<String>, challengeLifetime: Duration = .seconds(300), sessionLifetime: Duration = .seconds(3600)) throws(PasskeyServerError)
}

public protocol ChallengeStore: Sendable {
    func issue(for purpose: CeremonyPurpose, in realm: Realm, bindingSubject: String?) async -> Challenge
    /// Single use: a second call for the same challenge, or one after expiry, returns nil. Consumed whether or not the answer verifies.
    func consume(_ challenge: Challenge, for purpose: CeremonyPurpose, in realm: Realm) async -> ConsumedChallenge?
}
public protocol EnrolmentStore: Sendable {
    func issue(for subject: String, in realm: Realm, validFor: Duration) async throws(PasskeyServerError) -> IssuedEnrolment
    /// Redeemed once, when registration *begins*; returns the subject the code was for.
    func redeem(_ text: String, in realm: Realm, now: Date) async throws(PasskeyServerError) -> String?
}
public protocol PasskeyStore: PasskeyDirectory { /* SwiftWebAuthnIdentity's directory, plus counter and backup-state write-through */ }

public struct PasskeyCeremonies: Sendable {
    public init(settings: PasskeyServerSettings, challenges: any ChallengeStore, enrolments: any EnrolmentStore,
                passkeys: any PasskeyStore, standing: any SubjectStanding, sessions: SessionStore,
                audit: any PasskeyAudit, now: @escaping @Sendable () -> Date)
    public func signInOptions(in realm: Realm) async -> PublicKeyCredentialRequestOptions
    public func signIn(_ input: AssertionInput, in realm: Realm) async throws(PasskeyRefusal) -> SignedIn
    public func beginRegistration(code: String, label: String?, in realm: Realm) async throws(PasskeyRefusal) -> PublicKeyCredentialCreationOptions
    public func finishRegistration(_ input: RegistrationInput, in realm: Realm) async throws(PasskeyRefusal) -> Registered
}
```

### 4.2 What the server supplies (three small seams, replacing the donor's couplings)

```swift
public protocol SubjectStanding: Sendable { func isActive(subject: String, in realm: Realm) async -> Bool }  // donor: SubjectDirectory.standing
public protocol PasskeyAudit: Sendable { func record(_ event: PasskeyEvent) async }                          // donor: AuditOutcome; maps onto IdentityAudit
public struct PasskeyEvent: Sendable, Equatable { public let outcome: PasskeyOutcome; public let subject: String?; public let device: String? }  // never a value the caller sent
```

### 4.3 Routes and the association file

```swift
extension Router { public mutating func registerPasskeyRoutes(_ ceremonies: PasskeyCeremonies, realm: @escaping @Sendable (Request) -> Realm,
                                                              limiter: RateLimiter) throws(RouterError) }

/// The `apple-app-site-association` document for passkeys: `webcredentials` naming each `<teamID>.<bundleID>`.
public struct AppSiteAssociation: Sendable, Equatable { public init(webcredentials apps: [String]); public func json() -> Data }
```
The kit offers the document and a route that serves it; it does **not** require the server to be the host that Apple fetches it from (§5, Finding).

## 5. Finding: the relying-party host (gap 5 of InboxChannels Appendix A, answered)

Apple's two current pages (*Supporting associated domains* and the *Associated Domains* entitlement) **do not mention ports**. They state: the file is fetched through an Apple-managed CDN since iOS 14 / macOS 11 (not from the device); it must be `https://<fully qualified domain>/.well-known/apple-app-site-association`, valid certificate, **no redirects**, no extension; the CDN refreshes within 24 hours and devices re-check about weekly; and `?mode=developer` (CDN bypass, any certificate) works **only for apps signed with a development profile, on a device whose user has opted in**. Forum reports (anecdotal) say a non-443 relying party works only in that developer mode.

**Consequence.** A passkey relying party for a Developer-ID macOS Inbox or a TestFlight/App Store iOS Inbox must be a host that serves the association file on the **standard HTTPS port**. The hub's public door, `push.keepitfun.biz:9095`, cannot be it. This is **not a blocker**: the owner's own precedent is `quality-gate-dashboard`, whose production relying party is `probe.roseclub.org` on a standard host (verified on real devices, spike S7), with `RP_DOMAIN = $(RP_ID)?mode=developer` only in a local build override. The decision for the hub is therefore a *choice of which standard-port host is the relying party*, not a new listener, and it is **permanent** for the passkeys enrolled under it (a passkey is bound to its RP ID for good). See Open Question 2.

**Why the rule is not security through obscurity (and not a weakening of passkeys).** The port restriction concerns *where Apple's CDN fetches the association file*, which proves the app is allowed to claim the domain. It has nothing to do with where the WebAuthn API is served. The passkey's security is the origin-bound signature (the authenticator signs over the relying-party ID hash; the server checks it), which holds whichever port the API listens on.

**Resolution for the owner's constraint (no standard HTTPS port on the physical server).** The relying-party host and the API host need not be the same machine. Only the association file must sit on a standard-port host. `keepitfun.biz` is already served over HTTPS by GitHub Pages (checked 2026-11-20: `server: GitHub.com`, and `/.well-known/apple-app-site-association` currently returns 404). So: RP ID `keepitfun.biz`, association file published from that Pages site, the hub's API stays on `push.keepitfun.biz:9095`. Nothing new opens on the home server. To verify at the first spike, not assumed: (a) Pages serves dot-directories only with a `.nojekyll` file; (b) the content type Pages gives an extensionless file is accepted by Apple's CDN (the dashboard's own host serves `application/json`); (c) the server's origin check accepts `https://keepitfun.biz` while the request arrives at `:9095`. If (b) fails, the file can be served from any standard-port static host, still not the home server.

## 6. Constraints & Compliance

**Concurrency:** actors for the stateful stores (as the donor's `RateLimiter`, `SessionTable`); value types `Sendable`; no `@unchecked Sendable`.
**Safety:** no force unwraps; typed throws; a refusal always maps to the same caller-visible response and a distinct audit outcome; **no secret or caller-sent value in a log** (the donor's rule, kept: `.public` only for fixed clause names).
**Standards:** unchanged from SwiftWebAuthn and the donor: user handle not trusted; counter policy `.allowWhenBackedUp`; counters and backup state written before a session exists (a failed write fails the sign-in).
**Determinism:** `RandomSource` and `now` injected, as the donor does.
**Platforms:** macOS 14+ at least; Linux is a stated target if the donor's file locking and `Crypto` use allow it (verify; Open Question 5).

## 7. Source & API Compatibility

New package: no existing callers. **The compatibility that matters is the donor's data**: enrolled passkeys on real devices are bound to `probe.roseclub.org`, so **the on-disk file formats (passkeys, enrolment codes, counters) are frozen and move unchanged**, and the donor must read its existing files after migration with no conversion. Adoption is per server and incremental; each keeps working on its own code until it switches.

## 8. Backend Abstraction

N/A.

## 9. Resource Budget

**Data held:** challenges (in memory, expiring), sessions (SwiftIdentity `SessionStore`, in memory, expiring), rate-limiter windows (in memory, per caller). Passkeys and enrolment codes are on disk and read per request (the donor's file format loads the file on each `find`).
**Growth:** challenges and windows are bounded by TTL and must be **capped** (a flood of unauthenticated option requests is the obvious memory attack; the donor's cap is to be read and, if absent, added before extraction); passkeys grow with people × devices (a household: tens); enrolment codes are consumed or expire.
**Budget:** at rest under 5 MB; peak under 20 MB under a 10,000-request option flood (challenge cap and limiter prove it).
**Measured by:** a test that issues 100,000 challenges and asserts the store stays at its cap and a second window replaces the first; a load test of 1,000 stored passkeys asserting sign-in time (the O(n) file read is the one thing that does not scale, and is fine at household scale but is stated here so a hosted multi-user server knows).
**Lifetime:** days; `removeExpired` runs on a schedule, and a reload leaves the process no larger.

### 9.1 Donor challenge store and rate limiter: read, and the firm view

**`ChallengeStore` (84 lines, read in full).** 32 random bytes from an injected `RandomSource`; in memory only; consumed by the first lookup that finds it, *whether or not the ceremony then succeeds* (a failed answer cannot be retried, a replay finds nothing); bound to tenant and purpose (a lookup under another tenant burns the challenge); lifetime-limited; **capped at 2,048, oldest dropped, expired purged first**; a restart costs a person one retry. Tested for the cap and purge. Verdict: **sound; adopt unchanged.** Two limits, stated not hidden: (1) at the cap the oldest is evicted, so a flood of unauthenticated option requests can evict an honest person's pending challenge (a denial of one ceremony, never an acceptance of a wrong one). The limiter below is what bounds this; the two are one defence and are adopted together. (2) `purgeExpired` and eviction are O(n) per issue, n at most 2,048: fine here, noted for any larger server.

**`RateLimiter` (72 lines, read in full).** Fixed window per caller (default 30 per 60 s); the caller key is `request.remoteAddress` (the socket peer); **bounded at 1,024 tracked callers**, past which new callers share one overflow bucket, so a many-address flood is still limited as a whole and the table cannot grow; clock moving backwards resets the window; a request with no address shares one bucket. Tested for separate callers, no-address sharing and the bound. Verdict: **sound for a directly reached server; adopt unchanged.** Known properties to record as decisions, not defects: (1) fixed window allows up to 2× the limit across a window boundary (60 in a short span), acceptable for sign-in at this scale; (2) it **fails closed under a many-address flood**: once the table is full of live callers, honest new callers share the overflow bucket and may be refused until windows expire (availability traded for safety; right for a household server); (3) **behind a reverse proxy the key is the proxy's address**, so every caller is one bucket. The hub is reached directly on `:9095`, so this holds today; the kit must take the caller key from the server (a parameter), never from a forwarded header it cannot trust. That is an API requirement for §4.2.

**Gaps to close before extraction** (each becomes a test in the kit): a test that issues 100,000 challenges and proves the store stays at 2,048; a test that a flood of distinct callers keeps `tracked` at its bound; and a test that the limiter is applied to every unauthenticated begin and finish route, not only some (the donor's route test names one; confirm all).

## 10. Dependencies

**Internal (the owner's):** SwiftWebAuthn 0.2.x, SwiftIdentity 0.10.x, SwiftHTTPService (routes product only), `SwiftQRCode` not needed in v1. **External:** swift-crypto (already in the graph). **No third-party identity or auth service**, per the owner's rule (own packages).
**Verify before relying (not assumed):**
1. SwiftIdentity's `SessionStore` can replace the donor's `SessionTable` (digest-keyed, per tenant, `open`/`resolve`/`close`). `SessionStore` offers `mint`, `resolve`, `revoke`, `revokeAll(forSubject:)`, `removeExpired`: likely yes; **per-realm separation** (one store per realm, or namespaced subjects) is the unchecked part.
2. The donor's challenge cap, and its `RateLimiter`'s eviction, by reading `ChallengeStore.swift` and `RateLimiter.swift` (this proposal read their signatures, not their bodies).
3. That `PasskeyDirectory` (SwiftWebAuthnIdentity) can be implemented by the donor's file store without changing the file format.

## 11. Test Strategy

**The bar is the donor's own tests, moved.** The extraction is accepted only when `ijs-dashboard-server`'s passkey tests run **unchanged** against the kit (a characterization suite: same inputs, same responses and audit outcomes), plus its on-disk files read back byte-for-byte.
**Test categories:** golden path (enrol → register → sign in); single-use (challenge, code); refusal uniformity (every refusal is the same `401` and a distinct audit outcome); counter policy; throttle (`429`); realm isolation (a challenge or session from one realm is useless in another); malformed input (`400`); no value-the-caller-sent in any log or audit record.
**Reference truth:** the donor's behaviour as recorded by its tests; WebAuthn L2/L3 for the ceremony steps (already SwiftWebAuthn's bar, with `webauthn-swift`'s suite as the external check); NIST SP 800-63B-4 for what authentication intent and phishing resistance require.
**Validation trace (hand-derived from the donor's own doc comments, not from the code being written):**
- Issue a challenge, `consume` it once → returns it; `consume` again → `nil`. Issue, answer with a **wrong** assertion → the challenge is consumed anyway; the right answer to the same challenge then fails.
- Issue an enrolment code for subject `alice`; `redeem` → `"alice"`; `redeem` again → `nil`. Redeem, then fail registration → a **new** code is needed.
- Assertion with counter `0` on a **backed-up** credential → accepted; counter not advanced on a **non-backed-up** credential → refused (possible clone).
- An assertion whose `userHandle` names another subject but whose credential belongs to `alice` → signs in as `alice`.
- Eleven option requests from one caller inside the limiter's window with a limit of ten → the eleventh is `429`.

## 12. Architecture Decision Review

- [x] Reviewed SwiftWebAuthn and SwiftIdentity master plans and the donor's master plan §4b.
- Supersedes an existing ADR? **No.** Amends? **No.** (It *uses* SwiftIdentity's boundary; the ADR-002 question belongs to the hub's remote-admin proposal.)
- **New ADRs (in the new package):** ADR-001, *the kit is a separate package from the verifier* (SwiftWebAuthn must not depend on an HTTP stack or own storage); ADR-002, *on-disk formats are frozen and move unchanged*; ADR-003, *sessions come from SwiftIdentity's `SessionStore`; the kit does not mint its own*.

## 13. Adversarial Review

**Strongest case for a different approach.** *Don't extract; copy.* The two servers differ (the dashboard is multi-tenant with its own roster and grants; FleetWatch is thin; the hub will authenticate against swift-oauth clients), and a shared package couples three servers' release cadence to a pre-1.0 package whose first consumer is a production sign-in. Abstracting from two examples that already disagree usually produces the wrong abstraction, and the cost of a wrong one is a rewrite of security code. Copying a third time is cheap today.
**Why proceed anyway:** the *ceremony logic* does not differ; only the **tenancy, roster and audit** do, and those are exactly the three seams in §4.2. The donor is not a prototype to be re-derived: it is a tested, deployed implementation, and extraction **moves** it behind a characterization suite instead of rewriting it. And three copies of security-critical code, each with its fixes landing separately, is the failure the extraction exists to prevent.

**Where this design is most likely wrong.**
- **`Realm` flattens tenancy.** The dashboard's `TenantLayout` decides where each tenant's files live; if the kit's layout cannot express it without a migration, the "formats frozen" promise breaks. (Mitigation: the layout is an injected value, not computed by the kit.)
- **Sessions.** If SwiftIdentity's `SessionStore` cannot keep realms apart without a change, the fix is *in SwiftIdentity* (own packages), and extraction waits for it.
- **The hub is not tested by this design.** Its needs (device credentials from swift-oauth, an admin session accepted next to a client) are the reason for the work and are only guessed here. The order in §15 puts the hub **last** for that reason.
- **An accepted constraint:** the donor's file stores read the whole file per request. Fine at household scale; stated in §9, not fixed.

**What an experienced critic would say.** "You are building a framework to host one login screen." *Response:* it is the server half of the only authentication factor the owner's stack treats as phishing-resistant, it already exists twice, and the third use is a remote admin on a push hub that wakes phones; making that one subsystem correct once is cheaper than auditing it three times.

## 14. Alternatives Considered

**Alternative 1: a target inside SwiftWebAuthn (`SwiftWebAuthnServer`).** Advantage: one repository; the verifier and its host version together. Disadvantage: SwiftWebAuthn is deliberately a verifier that *declines to own* challenge storage (and so has no HTTP or filesystem dependencies), is pre-1.0 and being kept small enough to audit against an external bar, and would gain SwiftHTTPService. Rejected: the storage and routing are the parts most likely to change per server.
**Alternative 2: grow SwiftIdentity into the host.** Advantage: sessions, subjects and audit already live there. Disadvantage: SwiftIdentity's boundary is *who*, not transport; it has no HTTP. Rejected, but it **does** gain the small additions listed in InboxChannels' extension table (person without a key, an assurance gate).
**Alternative 3: copy into the hub (the third copy).** Cheapest now; see the adversarial review. Rejected.
**Alternative 4: adopt `swift-server/webauthn-swift`'s server pieces.** It is the external bar for verification, not a host, and the owner's rule is own packages. Rejected.
**Alternative 5: extract only the Core, leave routes to each server.** Advantage: no SwiftHTTPService dependency. Disadvantage: the route layer is where the uniform-refusal and `429` rules live, and the donor's 192 lines of it are the part a third server would copy first. Rejected, but the two-product split keeps it available.

## 15. Future Directions

- **Order of adoption:** (1) extract from the dashboard behind its own tests; (2) FleetWatch swaps its 52 lines; (3) SwiftPushHub's remote admin builds on it. The hub last, because it is the least-known fit.
- **A shared enrolment-code/QR flow:** the dashboard's `EnrolmentStore` (with `SwiftQRCode`) and the hub's `enroll` (a QR) are the same idea twice; could be unified after both sit on the kit.
- **A SQLite passkey store** beside the file store, for a server with many users.
- **Conditional UI and cross-device flows** once SwiftWebAuthnClient supports them.
- **Shared grants?** The dashboard's `GrantRecord` (corpus, scope, when) and the hub's planned grant (channel, level, until, floor) are the same shape twice, and VaultMCP's tiers a third. SwiftIdentity says that is coincidence, and this proposal does not extract it; it is recorded so a third real case is noticed.

## 16. Open Questions

1. **Name and home.** `SwiftPasskeyServer`? A new repository, with SwiftWebAuthn only linking it from its docs?
2. **Which host is the hub's relying party?** `probe.roseclub.org` (the dashboard's), a new `keepitfun.biz` host, or another standard-port host? Permanent per passkey; and the host's association file must list **every** app that uses it (the Inbox's `<teamID>.biz.keepitfun.inbox` as well as the dashboard's `org.roseclub.IJSDashboard`). One RP ID for all the owner's apps lets one passkey ceremony serve several, at the price that the association file becomes shared infrastructure.
3. ~~**Who serves the association file today?**~~ **Answered 2026-11-20.** `probe.roseclub.org` returns 200 `application/json` listing `BNDA9Y6YV9.org.roseclub.PasskeyProbe` and `BNDA9Y6YV9.org.roseclub.IJSDashboard` (not from the dashboard sources; which front server serves it is not yet identified). `keepitfun.biz` is GitHub Pages and has no file yet. The owner's leaning: `keepitfun.biz` (see §5 resolution), so `AppSiteAssociation` in the kit is optional, not needed for the hub.
4. ~~**Does the donor cap its challenge store and limiter?**~~ **Answered 2026-11-20 by reading `ChallengeStore.swift` and `RateLimiter.swift`; see §9.1.**
5. **Linux:** required? (CI shows Linux green for swift-oauth; the donor's `FileLock` and file modes need checking.)
6. **Realm and layout:** is `TenantLayout` injectable as it stands, or does the donor's on-disk layout need a small refactor first?
7. **Where does the browser-side ceremony script live?** (added 2026-11-21) This kit lists routes and a store; the script a page runs (`navigator.credentials.create/get`, base64url handling, posting the result) was **not examined** in FleetWatch, VaultMCP web or the dashboard. If it is copied in each, the kit does not yet cover it, and a consent page needs one served script. To be read before the routes' shape is fixed.

## 17. Documentation Strategy

**Documentation Type:** Narrative Article Required. Combines more than 3 APIs (ceremonies, stores, routes, association file), needs 50+ lines, and needs background (why a refusal is uniform; why the user handle is not trusted; the counter rule). Articles: `HostingPasskeySignIn.md` and `RelyingPartyHostAndAppAssociation.md` (the §5 finding, so the next person does not repeat the port lookup). Names match no Swift symbol.

---

## Proposal review checklist

- [x] Module placement: two products, HTTP-free core
- [x] Concurrency: actors and Sendable values
- [x] Source compatibility: **data** compatibility named and frozen (§7)
- [x] Alternatives: five, with reasons
- [x] Resource budget with numbers and the measuring tests
- [x] Test strategy: characterization against the donor's own tests, plus a hand-derived trace
- [x] Adversarial review: counter-design, failure modes, critic's objection
- [x] **Owner approval** (2026-11-20) and the answers to Open Questions 1 and 2 (name accepted; RP ID `keepitfun.biz`)
