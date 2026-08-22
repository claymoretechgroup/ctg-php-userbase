# Decisions — 2026-08-22

## Spec rebind to api-server 2.0

Judgment calls made rebinding `docs/spec.md` from `ctg-php-api-server`
1.1.0 to 2.0.0 (tag `2.0.0`, commit `0db8533`). Every entry is context,
choice, why. The design doc (`design-docs/userbase-design-doc.md`,
`9a75d84`) was **not touched** — it is language-agnostic, references no
api-server surface, and nothing below needed a change to it. Nothing is
logged against it.

### The plain-string 401 cannot be a thrown `CTGServerError` — `initRaw` stays, scoped to that one envelope

**Context.** The rebind brief directed that every userbase failure become
a thrown `CTGServerError` carrying the userbase's own type name, and that
`CTGUserbaseHTTP::failure()`'s envelope-emulation shrink to a
translation. It also asked whether a thrown error can produce the design
doc's authorization envelope,
`{"success":false,"result":"Authorization token required"}`, or whether
the lifecycle 401 is the only producer.

**Choice.** It cannot, and the lifecycle is **not** the only producer
either. Map-shaped envelopes — 403, 404, 409, 422, 500 — become a thrown
`CTGServerError`. The plain-string envelope has two producers, and
`CTGResponse::initRaw()` is one of them.

**Why.** `CTGServerError::toResult()` is typed `: array`, and lifecycle
step 8 passes its return straight to `_sendFailure` as the whole `result`
value. So a thrown error can only ever put a **map** in `result`. There
is no subclass hook and no configuration that changes it — the return
type is the wall.

The 401 arises in two different places in this library, and only one of
them is the gate:

1. In the **verifier** — the ten `TOKEN_*` types, plus a missing or empty
   bearer token. Lifecycle step 6 emits the envelope itself, byte for
   byte, and this library builds nothing.
2. In an **operation on a public method** — `REFRESH_TOKEN_UNKNOWN`,
   `REFRESH_TOKEN_EXPIRED`, `REFRESH_TOKEN_REUSED` thrown out of
   `refresh`, plus `/auth/refresh` arriving with no cookie at all.
   `POST /auth/refresh` authenticates off the refresh **cookie**, so it
   declares no `['auth' => true]`, so step 6 never runs for it and there
   is no gate to produce its 401.

Case 2 has no other mechanism, so `initRaw` survives for exactly that
envelope and nothing else. Recorded in the spec as JC-24 and as the
second half of RQ-6's ruling.

Note the consequence for the brief's framing of the header case: the one
userbase failure that carries a `Set-Cookie` — the clearing directive on
a reuse-detected `/auth/refresh` — is `REFRESH_TOKEN_REUSED`, which is a
*plain-string 401*. So 2.0's headers-on-a-thrown-error does **not**
replace the `raw()` workaround there; it stays a returned `initRaw` with
the header on the response. Headers on thrown errors are still surface
this library now has and did not, but today no endpoint reaches it.
Flagging that plainly rather than claiming a migration that did not
happen.

### `failure()` dispatches on the envelope shape — it throws or returns

**Context.** Two failure shapes, one call site repeated in 41 producers:
`return $http->failure($e);`.

**Choice.** `failure()` keeps its name, its signature
(`: CTGResponse`), and its uniform call site. It **throws**
`CTGServerError` for a map-shaped envelope and **returns** a
`CTGResponse` for the plain-string one. Its signature comment states both
in capitals.

**Why.** The alternative was two public members — `raiseFailure()` and
`unauthorized()` — which reads more honestly at the declaration and much
worse at the call site: it would put the envelope-shape rule into 41
catch blocks, where every future error type is a chance to pick the
wrong one. The shape rule already lives in `toHTTPError`, which is the
design doc's function and the thing the conformance cases assert; reading
it in exactly one place keeps it there. A method whose control flow
depends on its argument is a real cost, and it is paid once, in a method
whose whole job is "turn a core error into what the client sees."

### `expose_error_details` keeps one owner but changes its consumer

**Context.** Under 1.1 `CTGUserbaseHTTP::toHTTPError` did the `details`
gating and the same value was also handed to `CTGEndpoint` so
api-server's own pre-handler errors disclosed no more.

**Choice.** `failure()` now calls `toHTTPError($e, true)` — always
exposing — and hands the details to the `CTGServerError`, letting the
**server's** `expose_error_details` gate them at emission.
`toHTTPError` keeps its `?bool $expose` parameter unchanged.

**Why.** One configured value, and now exactly one place that reads it at
emission time, covering our errors and the lifecycle's through one code
path. `toHTTPError`'s parameter cannot be dropped: the design doc names
it and the conformance cases assert both settings against it directly.
The wire result is identical — 2.0's `toResult()` omits `details`
entirely when it is null or unexposed, matching the doc's shape, and it
is a `details => null` **correction** relative to 1.1.

### Producers are static methods on per-URL classes, not named functions

**Context.** The brief offered either named producer functions (the
api-server README's recommended layout, loaded through composer's `files`
autoload entry) or static methods on per-resource classes, and asked for
one applied consistently.

**Choice.** Static methods on 28 all-static classes in the existing
`CTG\Userbase\Endpoints` namespace, one class per URL, one method per
HTTP verb named for the verb. **No `files` autoload entry** — the
existing PSR-4 map already reaches them, and the spec's composer.json
section now says so explicitly rather than leaving its absence
unexplained.

**Why.** Forty-one named functions would be global-namespace surface in a
library meant to be embedded in someone's application, and namespacing
them would not help: PSR-4 cannot autoload a function, so a `files` entry
listing 28 paths would be required either way, and it would have to be
kept in step with the file tree by hand. Static methods autoload for
free, group by path exactly as the entry-point files do, and match the
two all-static classes that namespace already holds
(`CTGUserbaseCookie`, `CTGUserbaseValidators`). `compose()` takes values
and never paths, and the README says outright that the layout is a
recommendation and not a contract, so this is ours to choose. Recorded as
JC-25.

Class naming follows the CTG rule the brief cites: `CTGUserbase` plus the
path segments in PascalCase with acronyms uppercased —
`CTGUserbaseAuthMFAVerify`, `CTGUserbaseAdminGroupMember`. The query
parameter contributes nothing to the name.

### Shared server config is `CTGUserbaseHTTP::buildServerConfig()`, and `CTGUserbaseEndpoint` is deleted

**Context.** The brief suggested `CTGUserbaseHTTP::serverConfig(array, callable)`
and asked for the exact name to follow the naming conventions
(acronyms uppercase, verb-first).

**Choice.** `buildServerConfig(array $deployment, string $requiredScope = 'full'): array`,
an **instance** method. It takes the two values this library does not own
(`cors`, `max_body_size`) and supplies the three it does
(`acceptedContentTypes` forced to `['application/json']`,
`expose_error_details`, and `onAuth`).

**Why.** `serverConfig` is a noun; `buildServerConfig` is verb-first.
`init` was rejected because CTG reserves that prefix for a static factory
returning `static`, and this returns a config array. It takes the scope
name rather than a `callable` because the verifier is already
`CTGUserbaseHTTP::verifier()`'s job — passing a callable in would let an
entry point supply a verifier this library did not build, which is
exactly the widening the JSON-only forcing exists to prevent. Instance
rather than static because it reads `expose_error_details` and calls
`verifier()`, both of which are instance state.

`CTGUserbaseEndpoint extends CTGEndpoint` is **deleted**. It existed only
to force `acceptedContentTypes` into the config `CTGEndpoint::init()`
took; 2.0 moved that key to the server and left `CTGEndpoint::init()`
argumentless, so there is no config left to intercept and no reason for
the subclass to exist. JC-13, already struck once when 1.1 removed the
`_getContentType()` override, is annotated again rather than reclaimed.
Recorded as JC-26.

### Two token scopes under one `onAuth`: scope is a property of the path

**Context.** A 2.0 server has exactly one `onAuth` verifier. This library
needs two token scopes — `mfa_pending` and `full`. The brief asked how
per-method scope checks are expressed, offering a verifier that returns
scope-bearing claims with the handler or operation checking and throwing.

**Choice.** **No per-method scope check exists, and none may be added.**
Each entry-point file is its own server, so each gets its own verifier.
`buildServerConfig` defaults to `verifier('full')`, and the one entry
point that needs the other scope —
`public/auth/mfa/verify.php` — asks for it by name:
`$http->buildServerConfig($deployment, 'mfa_pending')`.

**Why.** Scope in this library is a property of the **path**, not of the
method: `mfa_pending` is accepted at `/auth/mfa/verify` and nowhere else,
and that path binds exactly one method. Per-URL composition means the
single-verifier constraint costs nothing here.

The alternative — a verifier returning scope-bearing claims with a check
downstream — was rejected on behavior, not taste. The design doc requires
a wrong-scope token to be **indistinguishable** from a missing one: 401,
`"Authorization token required"`, identical for missing, malformed,
unverifiable, expired, and wrong-scope. A handler-level or
operation-level check runs *after* the gate has already let the request
through, so it would have to reproduce that envelope from a public
method — the `initRaw` path — and any drift between the two spellings is
an oracle. Rejecting inside the verifier keeps one producer for that
envelope and makes the identity structural rather than maintained.

The spec states the constraint this creates: a second scope reaching a
second method of the same path would require a second server, hence a
second path, which the design doc's endpoint table does not have. If the
table ever grows one, this is where it breaks, and it breaks loudly.
Recorded as JC-27.

### Parameters-before-verb is called out as normative, not left to the code blocks

**Context.** 2.0 inverts 1.1's declaration order: a parameter is captured
by the **next** binding, so a declaration written after `->POST(...)` is
an orphan and `compose()` rejects the entry. The 1.1 spec's own example
wrote the handler first and the parameters after — the exact inverted
form.

**Choice.** The *Endpoint shape* section states the rule in prose, in
bold, with the failure mode named, rather than relying on readers to
notice that the code block changed order. Two composition-time failures
were also added to the Testing Posture as conformance cases in their own
right: a parameter declared after its verb, and a producer that binds no
verb.

**Why.** This is the one transcription error in the whole rebind that
turns a working declaration into a broken one while still looking right,
and the previous spec text is a working example of getting it backwards.
It fails at `compose()` rather than silently, which is why a case per
producer asserting the composed method map is worth writing.

### Validators: the fixed `'Validation failed'` message is a constraint on our predicates, not a spec change

**Context.** Post-review ruling 2a: api-server 2.0 contains a throwing
`check()` predicate and reports `CHECK_FAILED` with the fixed message
`'Validation failed'`, the original going to the error's `context`, which
never reaches the wire. The brief asked whether the doc's
validation-error expectations still hold.

**Choice.** They hold, and the spec now states the rule they hold
**under**: no `CTGUserbaseValidators` check predicate may throw. Three
are named as the ones a strict-typed closure would have made throw —
`roleNameList()`, `permissionStringList()`, `strictBool()` — and all
three test the value's shape first and return `false`.

**Why.** The design doc pins field-error messages for these parameters. A
throwing predicate would replace the validator's own message with
`'Validation failed'` in the 400 field map, which is a behavior
difference the doc does not permit. The reachable input is real and
unauthenticated: `?roles[]=x` hands an `array` to a closure typed for a
`string`. Returning `false` is both the fix and the thing already
required — this is a documented constraint, not a redesign.

The spec's existing `strictBool()` rationale (JC-22) is untouched:
`is_bool` returns `false` for everything it rejects and never throws, so
it was already conformant.

### `token()`/`claims()` null on public methods: nothing had to be rebound

**Context.** 2.0 contractually returns `null` from `token()` and
`claims()` on any method without `['auth' => true]`, whatever the request
carried. The brief asked whether any userbase endpoint read a token on a
public method — logout reading an optional bearer being the example — and
to rebind it to `headers('authorization')` or make the method
auth-required if so.

**Choice.** None did. No change was needed and none was made.

**Why.** Checked every operation signature in `CTGAuthOps` and
`CTGAdminOps`. The two public endpoints that authenticate a caller —
`/auth/logout` and `/auth/refresh` — do it off the refresh **cookie**:
`logout` takes `{refresh_token}` and `refresh` takes
`{refresh_token, ip, user_agent}`, neither takes an `actor`, and
`CTGRequest::cookies()` is unaffected by the auth gate. Every operation
that takes an `actor` is bound to a method carrying `['auth' => true]`,
where `claims()` is populated. The spec's fixed rule 3 now states the
2.0 contract and records the finding, so the next reader does not have to
re-derive it.

### `['auth' => true]` must be the boolean, and this is now stated

**Context.** Post-review ruling 1: 2.0 throws `\RuntimeException` at the
binding for an `auth` key holding anything that is not a `bool`,
including `null`. 1.1 tested `!== true` and failed **open** — a truthy
non-bool produced a public method.

**Choice.** Fixed rule 1 states it. No producer writes a truthy stand-in.

**Why.** It is a definition-time failure rather than a runtime one, so it
cannot reach a client — but the failure mode it replaces was a silently
public endpoint, which is worth one sentence in a spec whose entire
authorization story rests on that flag.

### `CTGCORSPolicy::validate()`'s new method check is noted as definition-time only

**Context.** 2.0 rejects a CORS method outside the HTTP set.

**Choice.** Noted in fixed rule 7 as a definition-time tightening that
changes no response.

**Why.** CORS values are deployment configuration this library passes
straight through, so the only thing that changes is that a deployment
with a typo'd method now fails at construction instead of serving. Worth
naming so a deployment that breaks on upgrade has an explanation here.

### The `Content-Type` filter in `failure()` is ours and stays

**Context.** The brief expected 2.0's collision rule to make the
hand-rolled `Content-Type` filter in `failure()` redundant.

**Choice.** It stays, and the spec now explains why the two halves differ
rather than asserting one rule for both.

**Why.** They genuinely differ. On the **thrown** half `_sendFailure`
emits the JSON content type and records `content-type` as automatic, so a
colliding entry in the error's header map is skipped by the library — the
filter would be redundant there. On the **`initRaw`** half
`definesContentType()` is `false` by design, precisely so a raw caller's
header survives; `content-type` never enters `_automaticHeaders`, and the
value in the response's map is the only one emitted. Without the filter a
caller-supplied `Content-Type` would win, because there is no automatic
name for the lifecycle to defend. My first draft of this paragraph
claimed the collision rule covered both halves; it does not, and the
corrected text is in the spec.

### Entry points moved to `public/`; `bootstrap.php` moved above it

**Context.** 1.1's layout put 28 scripts in `endpoints/` alongside
`endpoints/bootstrap.php`, with a note that the wiring file "sits outside
the document root in a real deployment" — which the layout itself
contradicted.

**Choice.** Entry points live in `public/`, which **is** the document
root. `bootstrap.php` sits at the package root, one level above, reached
as `dirname(__DIR__, 2) . '/bootstrap.php'`.

**Why.** It matches api-server 2.0's recommended layout, and it makes the
security property structural instead of a deployment instruction that the
shipped tree violated. It also removes the `admin/bootstrap.php` /
`bootstrap.php` name proximity, which is now a two-directory separation
rather than a footnote.

Two knock-on choices, both small and both stated in the spec because they
are the kind of thing a copied file gets wrong:

- `bootstrap.php` returns a **two-element list**,
  `[CTGUserbaseHTTP, deployment map]`, rather than the bare
  `CTGUserbaseHTTP` it returned under 1.1. Under 1.1 the endpoint script
  named `$cors`, `$max_body_size` and `$exposeErrorDetails` as loose
  variables the wiring file happened to leave in scope, which is not
  something a spec should ask for. One `require`, one destructure, no
  ambient variables.
- The autoload and bootstrap `require`s use `dirname(__DIR__, 2)` at
  two-deep paths and `dirname(__DIR__, 3)` at the four three-deep ones.
  It is the only line that differs across the twenty-eight entry points,
  so the spec names the four rather than showing one example and letting
  the rest be inferred.

### Deferred: nothing

No item in the brief was left unaddressed, and no change to the design
doc was found to be needed. The one place the rebind could not do what
was asked — replacing the `raw()` cookie-on-failure workaround with a
thrown error carrying headers — is logged in full in the first entry
above, because the failure in question is a plain-string 401 and the
substitution is not available for it.
