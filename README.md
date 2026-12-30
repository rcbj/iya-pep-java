# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a Java application.

It is the shared PEP for the Java authentication libraries: [`oidc-caep-risc`](https://github.com/rcbj/oidc-caep-risc-java), [`saml2-sp`](https://github.com/rcbj/saml2-sp-java), [`wsfed-caep`](https://github.com/rcbj/wsfed-caep-java) and [`gnap-caep-risc`](https://github.com/rcbj/gnap-caep-risc-java). Each library depends on it and enables it from its own configuration, so an application does not normally use this package directly. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The Rust counterpart is [`iya-pep-rust`](https://github.com/rcbj/iya-pep-rust).

## Modes

- **`central`:** every decision is an AuthZEN evaluation (`POST /access/v1/evaluation`) at iya-sts. An optional Permit cache (`permitCacheMs`, at most 60 s) is off by default.
- **`local`:** a lightweight XACML 3.0 engine decides in process. It holds only the bound application's policies (`GET /xacml/pep/policies?scope=bound-application`) and the realm's AuthZEN catalogue. It refreshes them when a `pep-policies-changed` Shared Signals event arrives, at `fallbackPollMs` (5 minutes) otherwise, or at `pollIntervalMs` (15 s) when the host has no signal stream.

Both modes take the same AuthZEN-shaped request and give the same answer.

### Policy revisions (`local`)

iya-sts gives every change to a realm's policy repository a revision: a whole number it assigns, one higher than any before it ([iya-sts #2352](https://github.com/rcbj/iya-sts/issues/2352)). `GET /xacml/pep/policies` carries the repository's revision at the top and each policy's on its row, and the `Policy-Revision` header carries the top-level one on the 200 and on the 304.

- **An older set is never installed.** A set whose revision is lower than the one held, or that would take any policy back to a lower revision than the copy held, is discarded and the held set kept. It is not an error: `Status.policySetsRefused` counts it. The catalogue in the same pull is still taken.
- **An equal revision under a new sync token is installed**, and the new token adopted: the service moves the token without a new revision for a change that decides nothing (a description, an orphan mark).
- **A `304` raises the held revision** when its `Policy-Revision` is higher. A lower one is taken only as below.
- **When the service's revision really goes down.** A restore of the service's database from backup rolls its counter back with its policies, and a service on the memory store numbers from 1 again after a restart. Without an escape the PEP would keep the pre-restore policies, or read "not current" on every heartbeat, until the process restarted. There are two:
  - **Three agreeing answers.** After `Local.REGRESSION_AGREEMENTS` (3) answers in a row that go back to the same lower revision under the same sync token, that revision becomes the floor: the set is installed and its policy revisions replace the ones held, or, for a `304`, the held revision is lowered to its `Policy-Revision` (and any policy revision held above it forgotten). Another node a moment behind, or two pulls racing, give at most one stale answer between newer ones, and any answer that does not agree starts the count again, so a stale answer is still refused. The counting and the adopting are part of the same compare-and-install step as the install. With the default polling that is three polls; `pullNow()` is a poll too.
  - **A full pull**, one sent with no sync token, installs whatever the service sends and takes its revisions as held. The PEP sends one on its first pull. There is no public call that forces one later; a new `Pep` (a process restart) starts with one.
  - A refusal is logged once, at `WARNING` on the `System.Logger` named `com.iyasec.pep`, when answers start going back to a given revision and token, not on every poll; adopting a lower floor is logged once at `WARNING` too.
- **Two answers at the same revision with different tokens**: the later pull wins, because pulls run one at a time and the second installs over the first. The PEP cannot tell which of the two the service issued later; if it was the first, the next poll sends the token held, the service answers with its current set, and that repairs it.
- **The heartbeat reports it** as `policyRevision`, so the service counts the PEP current only while it holds both the current sync token and the current revision.
- **`503 temporarily_unavailable`** (a change still being numbered on another node) keeps the held set and pulls again after `Retry-After`, at least a second and never later than the next poll. `Status.pullsDeferred` counts it; it is not a pull failure.
- **A service that sends no revisions** is followed by its sync token alone, exactly as before, and the heartbeat carries no `policyRevision`.
- `Status.policyRevision` is the highest revision held, or null when none is.
- **`central` mode pulls no policies**, so none of this applies to it: the service decides with its own current set. `local` maps an evaluation through the catalogue exactly as the service does, and its engine is held to the service's conformance corpus.

## Use

```java
PepConfig config = new PepConfig("pep-orders", Mode.LOCAL, "/etc/app/pep-key.pem",
        "https://sts.example/realm/shop", "orders");
Pep pep = Pep.create(config);
pep.start();

Subject subject = Subject.user("alice", claims);
Decision decision = pep.decide(subject, Access.of("read", "order", "42"));
int status = decision.httpStatus(); // 200 for a Permit, 403 for anything else

pep.onPolicyEvent(eventPayload);
```

- **The subject** is a claims map the host library builds from its own sign-in. Only the claims the realm's catalogue declares are sent, because the service refuses an evaluation that names any other.
- **`decide` never fails, and every failure is a 403.** No policy held yet, a service that cannot be reached or answers badly, an engine fault, or a failure while deciding is `Unavailable`, never a Permit. `Decision.httpStatus()` is 403 for it as for a Deny (200 only for a Permit).
- **A cached Permit does not outlive an outage.** In `central` mode with `permitCacheMs`, a failed evaluation or a failed heartbeat drops every cached Permit, and none is served until the service answers an evaluation again.
- **Obligations:** a Permit carries only obligations of the types named in `supportedObligations`. Anything else turns the Permit into a Deny.
- **A cached Permit does not outlive a policy change.** A `pep-policies-changed` event or a failed call drops the cache, and a Permit asked for before the drop is not cached when it arrives after it. The cache is a least-recently-used cache of at most `permitCacheMaxEntries` Permits; an expired Permit is dropped when read, and by a sweep on the worker's tick and at most once per `permitCacheMs` on an insert.

## Thread safety

- **One `Pep` per bound application, shared by every request thread.** `decide`, `onPolicyEvent`, `setEventStream`, `pullNow`, `reloadKey`, `status`, `start`, `stop` and `close` may be called from any thread at once.
- **Pulls run one at a time**, the worker's and `pullNow()`'s alike, so a slower pull never installs an older policy or catalogue over a newer one. `pullNow()` waits for a pull already running.
- **The revision compare and the install are one step**, under the pull lock and against the very set compared with, so two pulls finishing in either order (a poll and a `pep-policies-changed` refresh) always end on the higher revision.
- **`start` and `stop` are serialised**: whatever order they race in, at most one worker runs, and after `stop` returns none does.
- **Not shared:** a `PepConfig` is copied by `create`, so the caller's object may be changed or reused afterwards; `Subject`, `Access` and a returned `Decision` are plain values owned by the thread that made them, and are not to be changed while another thread reads them.
- The `ConcurrencyTest` suite drives each of these from many threads at once.

## The PEP's credential

The PEP has a key of its own: EC P-256, or RSA of 2048 bits or more. With it, the PEP signs an RFC 7523 self-assertion through the `sts-remote-pep` client and gets a DPoP-bound token for each audience: `xacml:pep`, `xacml:pep-audit` and `authzen:evaluate`.

The key is certified, and the PEP bound to its application, with iya-sts's `issue-pep-credential`. `keyThumbprint()` lets the host library refuse a configuration where the PEP's key is one of its own. `reloadKey()` reads a rotated key at once; otherwise the file is checked every 30 s.

### Signatures it makes and verifies

The PEP signs its self-assertion and its DPoP proofs with ES256 or RS256, by the kind of key. It has no post-quantum algorithm: an ML-DSA or composite key is refused as a configuration error.

It verifies no signature itself. The service answers it over TLS, whose server certificate is checked, and it treats its access token as opaque. The host library verifies the signal stream before it calls the PEP. So the realm may sign its tokens in any algorithm, post-quantum ones included, without a change here.

## Configuration

`PepConfig.fromJson` reads a library's `pep` section. An unknown member is refused, and so is a number that is not a JSON integer (`15000.0` included).

| Member | Default | |
|---|---|---|
| `name` | (required) | The PEP's service account: 1 to 128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` (pull the bound application's policies and decide in process) or `central` (ask the service for every decision). This package always includes the engine. |
| `assertionKey` | (required) | The path of the PEP's private key, in PEM. |
| `clientId` | `sts-remote-pep` | |
| `pdpUrl` | the library's issuer | The service, with `/realm/<id>`. An http(s) URL with no query. |
| `application` | the library's client | The application the PEP is bound to. |
| `pollIntervalMs` | 15000 | `local` without a signal stream. 1000 to 86400000. |
| `fallbackPollMs` | 300000 | `local` with one. 1000 to 86400000. |
| `heartbeatIntervalMs` | 30000 | 1000 to 86400000. |
| `decisionRecords` | true | `local`: each decision is sent to the service's audit log. |
| `permitCacheMs` | 0 | `central` only; at most 60000. |
| `permitCacheMaxEntries` | 10000 | `central`: the most Permits cached, 1 to 1000000. A hit makes a Permit the most recently used; a full cache drops the least recently used. |
| `signals` | false | The host hands over `pep-policies-changed` events. |
| `supportedObligations` | [] | Obligation types the application discharges. |
| `tlsCa` | | PEM trust anchors for the service, added to the platform's. Text that is not a certificate is refused at `Pep.create`. |
| `timeoutMs` | 10000 | 100 to 86400000. |

The `User-Agent` and the version sent on registration are `iya-pep-java/` and the contents of `VERSION`.

## Tests

```sh
docker build --target test .
```

Do not run Maven on the host. Bytecode is 17. The image is `maven:3.9-eclipse-temurin-26`.

## License

MIT, in `LICENSE`. `src/test/resources/corpus/oasis/` is Apache-2.0 (`LICENSES/Apache-2.0.txt`). `src/test/resources/corpus/PROVENANCE.md` says why.
