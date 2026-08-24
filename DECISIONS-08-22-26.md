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

---

## Scaffold

Judgment calls made bringing the repository up from `docs/` + `.gitignore`
to a built, green, empty-suite staging environment. No library source was
written; everything below is manifest, schema, vendoring, or container.

### `composer.json` follows the spec verbatim, plus two additions the spec's text cannot install without

**Context.** The spec's Pinned Dependencies section prints a complete
`composer.json`. Installed as printed, it fails on two counts.

**Choice.** The spec's text is reproduced key-for-key — name, version,
the `>=8.2` floor, the three-namespace `autoload` map, `CTG\Test\` in
`autoload-dev`, `ctg/php-test` in `require-dev`, no `files` entry. Two
keys the spec does not print were added, and nothing the spec prints was
changed.

**Why — `repositories`.** `ctg/php-test` is not on Packagist, so
`require-dev: {"ctg/php-test": "^2.2"}` resolves to nothing and the whole
install aborts. A `path` repository at `lib/ctg-php-test` makes it
resolvable from the copy the spec already requires to be there; composer
symlinks it into `vendor/ctg/php-test`. This is consistent with the
dependency table, which types the sibling pins as `(path/lib)`. The
`autoload-dev` PSR-4 entry is left exactly as the spec prints it — it now
duplicates the path package's own autoload, harmlessly, and removing it
would be an edit to spec text for a cosmetic reason. `ctg/php-db` and
`ctg/php-api-server` need no repository entry: the spec does not `require`
them at all, it reaches them by PSR-4 into `lib/`.

**Why — `config.policy.advisories.ignore-id`.** Composer 2.10 refuses to
install a package covered by a security advisory. `firebase/php-jwt` is
covered by **PKSA-y2cr-5h3j-g3ys / CVE-2025-45769** ("weak encryption"),
whose affected range is `<7.0.0` — every version the spec's `^6.10` can
select. So the spec's pin is uninstallable as written on a current
composer, not merely warned about.

**This is flagged, not resolved.** Widening the pin to `^7.0` is a spec
change and an engine-binding change — the spec's JWT section is written
against 6.x call shapes (`new Key(…, 'HS256')` at every decode site is a
release-gate audit) — so it is not a scaffolding decision. The advisory
is ignored **by id, with the reason inline in the manifest**, so the
install proceeds and the question stays visible. **Open question for the
spec owner: bump `firebase/php-jwt` to `^7.0` and re-audit the JWT
engine-binding section, or accept CVE-2025-45769 deliberately and record
that acceptance in the spec rather than in a composer config key.**

### `lib/` is a working-tree copy, matching what the siblings already do

`ctg-php-db/lib/ctg-php-test` and `ctg-php-api-server/lib/ctg-php-test`
are directory copies, not symlinks, so the three siblings were copied the
same way. `.git`, `vendor/`, `staging/`, `lib/` and `.claude/` were
excluded from each copy — the sibling copies carry their `.git`, but a
nested repository inside a gitignored directory buys nothing and a nested
`staging/` would be a second container definition sitting in the tree.

Versions vendored, each from a clean working tree:
`ctg-php-db` 2.0.0 (`e638594`), `ctg-php-api-server` 2.0.0
(`0db8533`, `git describe` → `2.0.0`, the commit the spec names),
`ctg-php-test` 2.2.0 (`50550c7`; the repo carries no tags, so the version
is read from its `composer.json`).

### `tests/run.php` is api-server's copy, not ctg-php-test's original

The two differ by one line: api-server passes
`['haltOnFailure' => false, 'timeout' => 30000]` to `start()` where the
`basic-runner` original passes only `haltOnFailure`. api-server's copy was
taken, per the brief. The conformance suite here is large and the runner
is single-process, so the per-pipeline timeout is the more useful default.

### The empty suite is genuinely green — no placeholder test was added

`php tests/run.php` with no `*Test.php` files reports
`Files: 0/0 passed` and **exits 0**: the glob returns `[]`, every counter
stays at zero, and the exit expression is satisfied. So the fallback the
brief allowed for — a trivial `CTGSmokeTest.php` — was not needed and was
not written. Nothing in `tests/` but the runner.

### Staging: the db service is MySQL 8.0 in the base compose file, not an overlay

**Context.** The template ships `mariadb:11` in `docker-compose.yml` and a
`docker-compose.mysql.yml` overlay that swaps in `mysql:8.0`; the overlay
is reachable only through `make up-mysql`. The spec's Testing Posture
names "`ctg-php-staging` MySQL 8.0 container as the fixture".

**Choice.** The `db` service in `docker-compose.yml` was changed to
`mysql:8.0` with the matching `mysqladmin ping` healthcheck, and
`docker-compose.mysql.yml` was deleted along with its two `make` targets.

**Why.** `make down`, `make test`, `make composer`, `make shell-db` and
`make ps` all invoke `docker compose` with no `-f`, which resolves to
`docker-compose.yml` alone. With the engine in an overlay, the stack a
developer starts and the stack every other target addresses are described
by different files — the healthcheck in particular would name
`healthcheck.sh`, which the MySQL image does not have. Putting the
project's actual engine in the base file makes every target agree, and
the overlay had no remaining purpose once it was the default.

### The schema is bind-mounted into the init directory, not copied into `data/`

`../schema/mysql.sql` is mounted read-only at
`/docker-entrypoint-initdb.d/01-schema.sql`, on top of the template's
`./data` mount. The alternative — copying the DDL into `staging/data/` —
would put a second copy of the schema in the tree, in a gitignored
directory, where it would silently drift from the committed one. The
template's own demo fixtures (`data/init.sql`, `data/guitars.sql`) were
removed; `data/scenarios/` is kept, so `make load-scenario` and
`make dump` still work.

Verified: all ten tables present on first start, both membership foreign
keys created, tables `utf8mb4_bin`.

### The Dockerfile override installs sodium as well as zip

The recorded zip override (libzip-dev + `docker-php-ext-install zip`) was
applied — this is the first CTG PHP library with runtime composer
dependencies, so it is the case that note anticipated. Two additions:

- `libsodium-dev` and `ext-sodium`. The spec requires `ext-sodium` for
  `Util\CTGSodiumSecretCipher`, and the base image has neither the
  extension nor the headers; `docker-php-ext-install sodium` fails at
  `configure` without the `-dev` package. Found by the build failing, not
  by reading.
- `libzip-dev` without `unzip`. Composer warns that it is falling back to
  the PHP zip extension and that archive permissions are lost. Nothing
  installed here ships an executable bit that matters, so the warning is
  accepted rather than adding another package.

### Ports 8096 / 8097 / 3318

Taken from the next free pair after `ctg-php-api-server` (8094/8095),
checked against every sibling `staging/.env` and against `docker ps`. The
DB port mapping the template ships was **kept** (the db/api-server
siblings dropped theirs) and set to 3318 — 3307 is `ctg-php-staging`,
3317 is `ctg-php-idp`. A host-reachable MySQL port is worth having on the
one library in this family whose storage layer is most of the delivery.
The full registry, including the DB ports, is written into
`staging/.env.example` so the next project can read it off one file.

### `src/` is directories and `.gitkeep`s only

The six subdirectories from the spec's File structure section exist with
`.gitkeep` markers, and `public/` likewise. `bootstrap.php` was **not**
created — the spec's Implementation Order puts it at step 14.4 as the
wiring template, and an empty file there would be indistinguishable from
an unfinished one. `schema/mysql.sql` needs no marker: it is real content,
lifted verbatim from the fenced block in the MySQL Schema section
(148 lines, comments included).

### The `firebase/php-jwt` pin is `^7.0` — ruling, and the 7.x binding it forced

**The CVE.** `firebase/php-jwt` is covered by **CVE-2025-45769**
(packagist advisory `PKSA-y2cr-5h3j-g3ys`, "php-jwt contains weak
encryption"), affected range `<7.0.0`. Every version the spec's original
`^6.10` could select is inside it, and composer 2.10 refuses to install a
package under a published advisory.

**The ruling** (coordinator, 2026-08-22): bump to `^7.0`. A credential
library must not pin into a range fully covered by a published CVE. The
advisory-ignore key added earlier in this same scaffold is **withdrawn**
— `config.policy.advisories` is gone from `composer.json`, and the
earlier entry above stands only as the record of a decision that has been
superseded. The `repositories` path entry for `ctg/php-test` stays; it
addresses an unrelated problem. Installed: **v7.1.0**. Composer now
reports "No security vulnerability advisories found."

**How the binding was rewritten.** Against the *installed* source under
`vendor/firebase/php-jwt/src/`, and against a diff of the 6.11.1 and
7.1.0 archives out of the container's composer cache — not against the
README or the changelog prose. Four differences touch this library:

| 7.x change | Where it lands | Binding |
|---|---|---|
| `validateHmacKeyLength` on **both** `sign` and `verify` (7.0) — HS256 needs ≥ 32 octets, else `DomainException('Provided key is too short')` | `issue` and `verify` | Nothing to change. The design doc's constructor step 3 already refuses a keyring secret under 32 octets, so both engine call sites are unreachable. Recorded because the eager check is now load-bearing twice: relax it and a typed `SIGNING_KEY_INVALID` at construction becomes an untyped `DomainException` at signing time. |
| Numeric `iat`/`nbf`/`exp` validation inside `decode` (7.0), **before** the signature check | `verify` step 4 | Falls into the existing catch-all → `TOKEN_MALFORMED`. |
| Numeric `nbf`/`iat`/`exp` validation inside `encode` (7.1) | `issue` step 4 | **New code.** `nbf` is not a reserved claim name, so `extra_claims: {nbf: "soon"}` reaches the engine. `issue` now wraps `encode` and maps `UnexpectedValueException` → `INVALID_ARGUMENT`. Without this an engine exception escapes untyped through a public method. |
| `ExpiredException::getTimestamp()` (7.0); `#[\SensitiveParameter]` on key arguments (7.0) | — | Unused and unreachable, respectively harmless: the expiry branch cannot fire here, and the attribute redacts secrets from stack traces without changing a call shape. |

**The clock hook survived, and was tightened anyway.** The brief
anticipated that 7.x might have removed the static timestamp hook. It did
not: `JWT::$leeway` and `JWT::$timestamp` are still public statics and
`decode` still opens with
`\is_null(static::$timestamp) ? \time() : static::$timestamp`. The spec
previously set only `$leeway`, on the reasoning that a ten-year leeway
makes every engine time comparison unreachable — which is true. It now
sets **both**, pinning `$timestamp` to `$this->_clock->now()` and
restoring both in a `finally`.

**Why bother, given the leeway already suffices.** Because "this library
never reads wall time" is stated absolutely — it is a release-gate grep —
and under the leeway-only form that statement was true by arithmetic
rather than by construction. A future engine version that changes what
`$leeway` gates would silently reintroduce `time()` into a decision path;
pinning the timestamp cannot be undone that way. The `finally` is not
optional either way: these are process-global statics on a third-party
class, and a `verify` that threw without restoring them would leave every
later decode in the process running with a ten-year leeway and a frozen
clock — including decodes belonging to some other library.

**What the design doc can no longer satisfy literally.** One thing, and
it is unobservable. `design-docs/userbase-design-doc.md` (not edited)
says of verify step 5 that the payload is checked for **presence only**
and that "no claim's format is re-validated here" — the argument being
that step 4's signature check has already established the payload is
exactly what this service signed. Under 7.x the engine re-validates the
*types* of `iat`, `nbf` and `exp` inside `decode`, and does it **before**
verifying the signature, so a token with a non-numeric `exp` raises
`UnexpectedValueException` → `TOKEN_MALFORMED` instead of reaching the
doc's step 8. It is a real ordering departure. It is also unreachable:
`issue` cannot mint such a token (`iat`/`exp` are ints from the clock and
a non-numeric `nbf` is now rejected at issue time), and forging one
requires a keyring secret — which is the doc's own reason for not
re-validating in the first place. Logged as JC-28, not worked around.

Everything else in the doc's JWT section binds to 7.x unchanged: the
eleven-step verify order, the single-element allowlist via
`new Key($secret, 'HS256')`, `kid`-based rotation, `encode`'s fourth
argument as the `kid` carrier, and the leeway rule applying to steps 8
and 9 only.

**Spec sites updated:** Pinned Dependencies table and prose; the printed
`composer.json` block (version, plus the `repositories` entry the
scaffold added, so the printed manifest and the shipped one agree);
`CTGJWTService`'s `ENGINE_LEEWAY` comment; Engine Bindings → JWT
(`issue` step 4, `verify` steps 4 and 5, and a new paragraph naming the
version the section is written against); JC-11; new JC-28; Release Gates
(a decode call site must save and restore both statics); Implementation
Order step 5. `README.md`'s dependency paragraph. The design doc was not
touched.

### Found while rebinding: `ENGINE_LEEWAY` was too small, and the bug predates 7.x

**Not a 7.x issue.** Verifying my own claims against the installed engine
rather than asserting them, I ran the neutralization the spec depends on
and it did not hold. This was equally wrong under 6.x; the rebind is only
what surfaced it.

**The bug.** `verify` step 4 sets `JWT::$leeway = self::ENGINE_LEEWAY`
with the stated intent that "the engine's `exp`/`nbf`/`iat` comparisons
can never fire", so that this service's ordered checks are the only ones
that decide. `ENGINE_LEEWAY` was `315360000` — ten years. But the engine
compares

```php
($timestamp - static::$leeway) >= $payload->exp          // expiry
floor($payload->nbf) > ($timestamp + static::$leeway)    // not-yet-valid
```

so a ten-year leeway neutralizes those only for claims **within ten years
of the clock**. Measured, with `JWT::$timestamp` pinned to `1755000000`:

| Token | `ENGINE_LEEWAY = 315360000` | `ENGINE_LEEWAY = PHP_INT_MAX >> 1` |
|---|---|---|
| `exp = 100` (expired long ago) | `ExpiredException` **fired** | decoded; engine stayed out |
| `nbf = 4000000000` (far future) | `BeforeValidException` **fired** | decoded; engine stayed out |

**Why it matters.** Both exceptions land in step 4's catch-all and become
`TOKEN_MALFORMED` (1000). The design doc requires `TOKEN_EXPIRED` (1007)
at step 8 and `TOKEN_NOT_YET_VALID` (1008) at step 9. So the wrong error
code is returned, and returned from the wrong step — a conformance
failure, not a cosmetic one. It is reachable by the most natural fixture
shape there is: a case that pins `exp` to a small literal, or `iat` to a
far-future one, against a realistic fixed clock.

**The fix.** `ENGINE_LEEWAY = PHP_INT_MAX >> 1`. Half of `PHP_INT_MAX`
cannot be closed by any representable timestamp, and — checked, not
assumed — `$timestamp ± (PHP_INT_MAX >> 1)` stays an `int` for any
timestamp under 2^62 rather than overflowing to float, so the comparisons
stay integer comparisons. `PHP_INT_MAX` itself would overflow on the
`nbf` side; the shift is what avoids it.

**Scope.** This is a correctness fix to a section I was already
rewriting, so it is made rather than merely flagged; it changes one
constant and the prose that justified the old value. It does not touch
the doc's step order, the leeway *policy* value (`leeway_seconds`, which
applies to steps 8 and 9 only and is untouched), or any error mapping.
Recorded in the spec at the constant, at verify step 4, and in JC-11.

---

## Tests

Judgment calls made writing the conformance suite (design doc
**Conformance Test Cases**, commit `9a75d84`) and the instruments it runs
on. Every entry is context, choice, why.

### Part A is library source, written as a test instrument

**Context.** The brief for batch 1 is conformance tests, but the doc's
first conformance section is **Test Doubles** — the fakes are "part of
the conformance contract" — and no pipeline can even load without
`CTGUserbaseError`, the fourteen `Interfaces`, and the fifteen `Testing`
doubles. Nothing under `src/Services`, `src/Util`, `src/Storage` or
`src/Endpoints` was written; those are the implementer's.

**Choice.** `src/CTGUserbaseError.php`, `src/Interfaces/` (14 files) and
`src/Testing/` (15 doubles + `CTGFixedGrants`) were implemented exactly
to the spec's Class Inventory, committed on their own, ahead of any test
file.

**Why.** The doubles are the only part of the library the tests
*execute* rather than *describe*: a pipeline asserting
`$recoveryCodes->calls('findByHash') === 1` is asserting about the
instrument as much as about the implementation. Writing them first, and
proving them through the Test Doubles pipelines, means a later red
pipeline is unambiguous — it is the missing service, never a broken fake.

### `throwOn()` and `calls()` are on every double, not only the memory ones

**Context.** The spec puts `calls(string $method): int` on "every memory
double" and `throwOn(string $method): static` on "every double".

**Choice.** Both are on all fifteen, including `CTGFixedClock`,
`CTGScriptedRandom`, the two hashers, `CTGIdentityCipher` and
`CTGRecordingMailer`. `CTGFixedGrants` has neither — it is not a double.

**Why.** They are one mechanism: a single private `_record($method)`
counts the call and then throws when the method is armed, so exposing the
counter costs nothing once `throwOn` exists, and it satisfies the spec's
own stated reason for uniformity — "a case never has to ask which doubles
happen to count". An armed call is **counted before it throws**: the call
happened, and a case asserting "the flow tried" must be able to see it.
Forced failures are `\RuntimeException`, not `CTGUserbaseError`: a
storage fault is not one of the fifty-three typed outcomes, and using a
typed error would let a flow's own catch swallow it.

### The recording surface is duplicated per class rather than extracted to a trait

The spec's `Testing` inventory is exactly fifteen doubles plus
`CTGFixedGrants`. A shared trait or base class would be a citizen of the
namespace the inventory does not name, so the ~15-line
`_calls`/`_throwOn`/`_record` block is repeated. Duplication here buys an
inventory that matches the spec file-for-file.

### `CTGScriptedRandom` throws when the script is exhausted

**Context.** The doc says `bytes(n)` "returns the next `n` octets from a
prearranged sequence supplied by the test" and is silent on running out.

**Choice.** `\RuntimeException` naming the offset and the script length.
It does not wrap, pad, or fall back to real randomness.

**Why.** Every alternative produces a *value*, and a case that
under-scripts would then assert against a value nothing chose —
precisely the failure mode the scripted source exists to eliminate.
`script()` replaces the sequence and rewinds; `consumed()` is added so a
case can assert how many octets an operation actually drew (the JTI
cases care: 16 octets, not 20).

### Storage doubles assign ids; `insert()` honours a supplied one where the port allows

`CTGMemoryGroupStorage` ids are a counter from 1, reset at construction —
storage-assigned, stable within a case, and never taken from the caller,
per the port. Its `insert()` **throws** on a duplicate name, standing in
for the unique index the MySQL binding carries; `findByName` is the read
side of the same rule.

`CTGMemoryUserStorage`, `CTGMemoryRefreshTokenStorage` and
`CTGMemoryOneTimeTokenStorage` assign `u1…`, `rt1…`, `ott1…` **only when
the record carries no id**. Their ports return a string id whose
generation the design doc never fixes, and the conformance cases name
users as `"u1"` directly, so a supplied id has to survive. Recovery-code
ids are always storage-assigned (`rc1…`): `replaceAllForUser` takes
hashes, not records, so nothing else could assign one.

### Every double takes `{records?: [ARRAY]}` and seeds through its own `insert`

Seeding runs the same code path a case's `insert()` would, so a seeded
record and an inserted one are shaped identically. The call counters and
`modifiedIds()` are **cleared after seeding**, so `calls()` measures the
case and not its fixture.

### `CTGMemoryPermissionStorage` reaches roles through a bound `RoleStorage`

**Context.** `renameInRoles` and `removeFromRoles` are cascades over the
*role* table. In the MySQL binding both tables are in one database; an
in-memory permission map has no such reach.

**Choice.** A `roles` key in its config, typed `Interfaces\RoleStorage`.
Unbound, both cascades are no-ops returning 0. Bound, they read `list()`
and write `update(name, permissions, scoped)` — the port's own methods,
never a back door — and return the number of roles touched, leaving
non-holders unwritten.

**Why.** The doc requires the cascade to be one storage operation rather
than a flow-level loop; keeping it inside the storage double preserves
that shape, and going through the contract means a case can still count
what the cascade touched.

### `CTGParityHasher`'s parity is a property of construction, not of measurement

`hash()` emits
`$argon2id$v=19$m=65536,t=4,p=1$<22-char salt>$<43-char digest>`, and
`dummyHash()` is memoized at construction from a NUL-prefixed literal
through the **same** encoder. Algorithm, version, cost fields and salt
length are therefore identical between the two by construction, which is
exactly what the doc's parity case asserts, and no wall-clock measurement
is involved. The encoder is deterministic so `verify()` can re-derive;
that is a property of the fake, not a claim about a real KDF.
`CTGCountingHasher` keeps the deliberate space in `"hash: dummy"`, with
the reason recorded on the constant so nobody "fixes" it.

### `CTGFixedGrants::claims()` returns all ten claim keys

**Context.** The spec's signature lists `permissions?`,
`scoped_permissions?`, `group_ids?`, `sub?`, `scope?` as parts and says
the method "returns a full claim array" — silent on `iat`, `exp`, `jti`.

**Choice.** All ten keys of the `$claims` shape, with `iat`/`exp`/`jti`
defaulted (`0`, `0`, thirty-two zeroes) and every one overridable.

**Why.** "Full claim array" against a shape the spec pins at ten keys
reads as all ten, and the scoped-authority actors that use this fixture
read only the three list claims, so filler values are inert for them. A
case that asserts on the envelope supplies it. **Flagged for the spec
owner:** if `claims()` was meant to be the seven-key actor envelope, this
is the one place to correct it.

### Ambiguity resolved: `listByIds` ordering

The design doc says `listByIds` returns the subset "in that same order",
where the antecedent is `list`'s name-ascending order; the PHP spec says
"in name-ascending order" outright. The double implements
name-ascending, with the id as a tiebreak. The reading where "that same
order" means *the caller's* id order is available in the doc's wording
but is ruled out by the spec sentence, and a caller-ordered result would
make a group listing non-deterministic under a duplicated id.

### Part B: what "red" is allowed to look like

Every pipeline in batch 1 that names a service is red, because
`src/Services` and `src/Util` are the implementer's. What was verified
instead, on every run of `cd staging && make test`:

- **every file loads** — 0 aborted, so no parse error, no undefined
  symbol at build time, no bad return shape;
- **every failure traces to a missing class** — the error text on a red
  result is `Class "…" not found`, or a downstream `on null` from the
  stage that could not build a subject. Nothing fails for a reason that
  would survive the implementation landing.

Final state of the batch: 141 pipelines, 12 files, 24 pipelines green
(the doubles, and the TOTP fixture's self-check), the rest red for the
one legitimate reason.

### The eager-evaluation trap, hit and fixed

A predicate argument is evaluated at pipeline **build** time, not per
execution, so `CTGTestPredicates::equals($state->getSubject()[...])`
reads a `$state` that does not exist yet — and because `tests/run.php`
`require`s each file at script scope, the failure is a **whole-file
abort**, not one red pipeline. It was hit in eight places across three
files (the ones comparing one part of the subject with another), and
fixed the same way api-server fixed it: the comparison moves inside the
assert closure and the predicate becomes `isTrue()`.

The suite is now clean of the pattern —
`grep -n 'CTGTestPredicates::[a-zA-Z]*(\[\?\$state' tests/*.php` returns
nothing, which is the mechanical form of the check.

### Fixtures that must not be the implementation

Three cases need a value the implementation is the natural source of.
Each is produced **test-side** instead, from the published algorithm:

- **Forged JWTs.** `alg: none`, `alg: HS512`, a missing `kid`, a missing
  claim, a tampered signature or payload, a foreign `iss`/`aud`, a list
  `aud` — `issue()` cannot produce any of them. `CTGJWTVerifyTest`
  carries a five-line HS256 signer over the same keyring secret.
- **TOTP codes for an arbitrary step.** The window and replay cases need
  the correct code for steps `n-2 … n+1`, which no table holds.
  `CTGTOTPWindowTest` derives them by RFC 4226 dynamic truncation, and
  its **first pipeline proves the derivation against the six published
  RFC 6238 Appendix B vectors** before anything else uses it. That
  pipeline is green today and is the reason the derived codes can be
  trusted while the service does not exist.
- **The leading-zero code.** The doc's `"000123"` is illustrative, not a
  value any fixed secret produces. The case searches steps for the first
  code beginning `000` and asserts on that one, then re-submits it with
  the leading zeros stripped.

The RFC 6238 **vector** cases themselves use the doc's literal values
only — clock, step, eight-digit vector, six-digit expectation — and the
secret is written as its published base32 constant
`GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`. For the same reason,
`generateSecret`'s scripted twenty octets are the ASCII string
`12345678901234567890`, so the expected base32 is a published constant
rather than a value this suite computed for itself.

### Cases bound at a different level than the doc states them

Three cases could not be bound literally in batch 1. Each is bound at
the level where the behavior is actually observable, and named here.

- **"`confirmMFA` run twice (after an intervening disable and setup) —
  the first code set no longer redeems; only the second does."**
  `confirmMFA` is a `CTGAuthOps` flow, and Auth Flows are not in this
  batch. Bound as: generate a set, `replaceAllForUser`, generate a
  second, `replaceAllForUser` again — then the first set's codes are
  `RECOVERY_CODE_INVALID` and the second's redeem. **The flow-level
  binding belongs in the batch that owns `confirmMFA` and should be
  added there; this is the storage-level half of it.**
- **"Two concurrent rotations of `t1`."** A single-process fake suite has
  no concurrency. Bound as two sequential rotations of the same token:
  exactly one returns, the second is `REFRESH_TOKEN_REUSED`, and the
  presented token never yields two live successors. That is the doc's
  *observable* requirement; the atomicity requirement behind it is a
  storage-level obligation the staging suite over MySQL is where it can
  actually be exercised.
- **"`one_time_ttl` omitting `password_reset` — succeeds, with the
  documented default of 1800 filled in."** Nothing exposes the resolved
  ttl map, so "filled in" is asserted through the only place it shows:
  `issueOneTimeToken('u1','password_reset')['record']['expires_at']`
  equals `now + 1800`.

### Spec gap: `Util\CTGPasswordHasher`'s constructor is never declared

The Engine Bindings section says `dummyHash` is
`$this->hash(bin2hex($random->bytes(32)))` computed once at
construction, which means the hasher takes a bound `RandomSource` — but
neither the Class Inventory nor the Configuration Map declares
`CTGPasswordHasher`'s config keys, and the shared configuration map's
`hasher` entry is the hasher itself, not its construction.

The suite assumes `CTGPasswordHasher::init(['random' => …])`, by analogy
with every other constructed citizen. **Open for the spec owner:** name
the key (and whether cost options are configurable) in the Class
Inventory. If it is anything other than `random`, three pipelines in
`CTGPasswordHasherContractTest.php` need the key changed and nothing
else. The same gap, more mildly, covers `Util\CTGBase32Codec`, which the
suite constructs with `new CTGBase32Codec()` and no arguments.

### The Password Hasher Contract runs against the port, not one binding

The doc's three cases say "one bound hasher". Each is asserted against
the production `Util\CTGPasswordHasher` **and** against the doubles that
can exhibit the property — which is why the doc ships a
parameter-parity double at all: `CTGCountingHasher`'s `"hash: dummy"`
carries no algorithm field, so parity is unassertable on it. Parity is
compared **structurally** — every `$`-delimited field except the salt
value and the digest, plus the salt *length* — never by wall clock,
which the doc explicitly says is neither required nor expected.

### "Any port unbound" means the fourteen contracts, not the five services

The Eager Construction case reads "Auth flows with **any port** unbound".
The pipeline enumerates the fourteen `Interfaces` bindings — `clock`,
`random`, `hasher`, `cipher`, `mailer` and the nine storages — and
asserts `INVALID_ARGUMENT` for each with the binding's name in `msg`.
The five collaborating services (`jwt`, `totp`, `permission_service`,
`recovery`, `token_lifecycle`) are bindings in the same map but are not
*ports*, and the doc's word is "port", so they are not enumerated by that
case. If the spec owner intends the service bindings to be covered by
the same case, it is a two-line change to the array.

### Ambiguity resolved: does `generate()` persist?

`CTGRecoveryCodeService::generate` returns `{codes, hashes}` and the doc
says nothing about storing them; `redeem` reads storage. The suite
therefore treats storage as the **caller's** job — every redeem pipeline
calls `replaceAllForUser` explicitly after generating — and asserts
nothing about `generate` writing. An implementation that also persisted
inside `generate` would fail those pipelines' setup, which is the
correct outcome if the reading is right and a fast signal if it is not.

### Ambiguity resolved: `resolveOneTimeToken` under a non-one-time purpose

The doc gives `consumeOneTimeToken(t, "mfa_pending")` →
`INVALID_ARGUMENT` and states that `resolveOneTimeToken` "rejects on
exactly the same grounds as `consumeOneTimeToken` … with the same error
types". The suite therefore asserts `INVALID_ARGUMENT` for
`resolveOneTimeToken(t, "mfa_pending")` too, by that sentence rather
than by a case of its own.

### Boundaries pinned to the second, in both directions

Where the doc gives one side of a comparison, the pipeline pins both, so
an off-by-one cannot pass:

| Rule | Rejects at | Passes at |
|------|-----------|-----------|
| `now > exp + leeway` | 1931 | 1930 |
| `iat > now + leeway` | 969 | 970 |
| refresh `expires_at <= now` | `now + refresh_ttl` | `now + refresh_ttl - 1` |
| one-time `expires_at <= now` | 2800 | 2799 |

### Batch 2 runs on a shared fixture class, not per-file closures

**Context.** Batch 1's files each declared their own construction
closures, because each exercised one service with three or four
bindings. Every Auth Flows case needs the *whole* world — fourteen
ports, five services and a `CTGAuthOps` over one shared configuration
map — which is ~60 lines of construction per file.

**Choice.** `tests/CTGUserbaseFixture.php`, a `final class
CTG\Userbase\Tests\CTGUserbaseFixture` of static helpers, required
explicitly by each batch-2 file (`require_once __DIR__ . '/...'`) and
aliased `Fixture`. It is not globbed by `tests/run.php`, whose pattern is
`*Test.php`. It carries `world()` (the bound world plus the config map),
`userRecord()`/`mfaUserRecord()`, `actor()`/`actorWithout()`,
`type()`/`error()`/`result()`, `events()`/`eventNames()`, the RFC 4226
code derivation, `adminOps()` and `http()`.

**Why.** Duplicating construction fourteen times is fourteen chances to
omit one binding and get a pipeline that passes for the wrong reason —
exactly the failure `CTGFixedGrants` exists to prevent one level down.
Batch 1's per-file closures stay as they are; nothing was retrofitted.

**Nothing in the fixture is called at file scope by a test file.** Every
`world()` build happens inside a stage or assert closure, so a service
class that does not exist yet produces one red pipeline rather than a
whole-file abort — the property batch 1 established and this batch had to
preserve across a shared constructor.

### The scripted random stream is digests of a counter, not a repeated byte

Batch 1 scripted `str_repeat("\xAA", n)` because each file drew a handful
of octets and asserted the exact token. A single shared `random` binding
across a whole flow draws for the jti, the opaque tokens, the recovery
codes and the TOTP secret in one run, and a repeated byte would make
every one of them **identical** — a case asserting "the successor is a
different token" would pass or fail for reasons having nothing to do with
the implementation. The stream is
`hash('sha256', 'ctg-userbase-fixture:' . $i, true)` concatenated, which
is distinct per draw and fixed across runs. No batch-2 case asserts an
exact token literal; they assert relationships (this plaintext hashes to
that record), which is what the flows actually promise.

### The MFA-enabled user is seeded with the RFC 6238 secret through the identity cipher

`CTGIdentityCipher` makes `totp_secret_enc` **be** the base32 secret, so
`Fixture::mfaUserRecord()` seeds
`GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` directly and every case can derive
the correct code for any step with `Fixture::totpCode()`. The alternative
— enrolling through `setupMFA`/`confirmMFA` in every MFA case — would
make eleven MFA Verify pipelines depend on two flows they are not about.
`CTGMFASetupTest` does enrol through the flows, because there the
enrolment *is* the case, and it derives its codes from the secret
`setupMFA` returned rather than from a fixture literal.

### Password Policy: one pipeline per case, three flows inside it

The doc's Password Policy section opens with a standing instruction —
"Run each case against `register`, `changePassword`, and
`resetPassword`; all three must produce the identical error for the
identical input". Each pipeline therefore runs its candidate through all
three flows and asserts on the **set** of outcomes
(`array_unique` over the three types) before asserting each one. A policy
implemented in `register` and forgotten in `resetPassword` fails at the
comparison, which is where the doc puts the requirement — three separate
pipelines per case would each pass and the divergence would go unseen.

### Doc conflict: the attempt delay throttles the MFA five-failures case

**Context.** The Attempt Delay policy applies to `verifyMFA`, keyed by
`claims.sub`, with three free failures. MFA Verify's case "five wrong
codes — the fifth is rejected with `MFA_ATTEMPTS_EXCEEDED`" needs five
*evaluated* submissions against one challenge token. The fourth would be
`TOO_MANY_ATTEMPTS` and would never reach `recordJTIFailure`, so as
literally written the two cases cannot both hold in one run.

**Choice.** The five-wrong-codes pipeline advances the fixed clock by
`attempt_retry_delay` between submissions, so each is evaluated and the
JTI counter really does reach `mfa_max_failures`. Same for the
Attempt Delay section's own `verifyMFA` case, which stays at one clock
value and asserts the throttle instead.

**Why.** Both policies are real and both are stated; the conflict is only
in the implicit "five submissions in a row at one instant". Advancing the
clock is the only way to observe the JTI cap at all, and it changes
nothing the case is about. **Flagged for the doc owner:** the MFA Verify
case would read more precisely as "five wrong codes, each outside the
attempt delay window".

### `forgotPassword`'s throttle is only ever inherited

`forgotPassword` applies `checkAttempt(email)` but its steps never
`login_attempts.record(...)` a failure — there is no failure for it to
record, since it has no credential to be wrong about. So the doc's case
"`verifyMFA` and `forgotPassword` apply the identical policy, keyed by
user id and normalized email respectively" is only reachable through
failures some *other* email-keyed flow put on the record. The pipeline
binds it that way: three failed logins, then a throttled
`forgotPassword`, submitted as `' USER@Example.com '` so the
normalization is part of what is asserted. Noted rather than treated as a
gap — the behavior is right, the case just cannot stand alone.

### Two cases reach outside the Auth Flows class, because the doc states them here

- **`bootstrapAdmin` applies the policy under the fixed identifier
  `"bootstrap"`** is stated in Attempt Delay but is a `CTGAdminOps`
  operation. Bound here, through `Fixture::adminOps($world)`, which
  builds `CTGAdminOps` over the same shared config plus the
  `auth_operations` binding.
- **"The 401 response for a reuse rejection contains no `details` field
  in either `expose_error_details` setting"** is stated in Refresh and
  Logout but is the endpoint layer's `toHTTPError`. Bound here, through
  `Fixture::http($world, $expose)`.

Both are one pipeline each and neither anticipates the batches that own
those classes: the administration and endpoint sections have their own
cases and these do not duplicate them.

### "The credential is never examined" is bound the way the doc states it

Three cases say a credential was not looked at — the throttled login, the
throttled `bootstrapAdmin`, and `disableMFA` rejecting on
`TOTP_NOT_ENABLED` before the password. None of them is directly
observable, so each is bound through the counting hasher and through the
outcome:

- the throttled fourth login submits the **correct** password and is
  still `TOO_MANY_ATTEMPTS`, and `verifyCalls()` is unchanged across it;
- the throttled fourth `bootstrapAdmin` submits the **correct** secret
  and is still `TOO_MANY_ATTEMPTS`, with no user inserted. The secret
  comparison is `hash_equals` inside the operation and is not routed
  through any double, so "was never compared" is asserted as "buying
  nothing", which is the observable half;
- `disableMFA` on a non-MFA account asserts `verifyCalls() === 0`.

### "Exactly one storage read in the catch path" is bound as a delta

The doc's provenance case counts storage calls "across the reuse
rejection". The pipeline snapshots `users->calls('findById')`,
`refresh_tokens->calls('findByHash')` and
`refresh_tokens->calls('findById')` **after** the setup rotation and
**before** the replay, then asserts the deltas: exactly 1, exactly 1, and
exactly 0. The middle one is the rotation's own lookup, which the catch
frame is not responsible for; the last is what fails an implementation
that re-reads the presented token to find its owner.

### The `confirmMFA`-twice case, bound at the flow level as batch 1 asked

Batch 1 bound "the first code set no longer redeems; only the second
does" at storage level (two `replaceAllForUser` calls) and recorded that
the flow-level half belonged to the batch owning `confirmMFA`. It is now
`CTGMFASetupTest`'s last pipeline: enrol, disable with a TOTP code,
enrol again, then **redeem through `disableMFA`** — a first-set code is
`RECOVERY_CODE_INVALID` and a second-set code succeeds. `disableMFA` was
chosen as the redeeming flow over `verifyMFA` because it needs no login
round trip and no challenge token, so the case fails for exactly one
reason.

### The clock is advanced one period between a confirm and a later TOTP submission

`confirmMFA` writes `totp_last_step`, so a TOTP code submitted at the
same clock value in the *next* operation is a replay and would be
`TOTP_CODE_REPLAYED`. Every `CTGMFASetupTest` pipeline that confirms and
then disables advances the clock by `totp_period`. The replay rule has
its own cases (batch 1's TOTP window file, and the `resetPassword`
replayed-code case here); it is not what these pipelines are about.

### Profile: "neither operation accepts a `user_id`" is bound as an outcome

The doc's case is a statement about the input surface, and the spec's
signatures carry no such key — so there is no error type to assert and no
rejection the doc promises. The pipeline submits `user_id: 'u2'` to both
operations with two users seeded and asserts the **consequences**: no
read ever returned `u2`'s profile, `u2`'s name is untouched, and `u2`
never appears in `modifiedIds()`. Whether a conforming implementation
ignores the key or rejects it with `INVALID_ARGUMENT` is deliberately
left open; both pass, and both are safe.

### `resetPassword` resets the attempt counter — stated twice, bound twice

The case appears in both Attempt Delay and Password Forgot and Reset. It
gets a pipeline in each, because the rule is one case per doc bullet and
the two sections set it up differently (the Attempt Delay one goes
through twenty failures and a second factor; the reset one through three
failures and a plain non-MFA reset).

### `wrongCode()` is window-aware

A fixed literal like `'000000'` can be the correct code for some step by
coincidence, and the accepting window is four steps wide (`n-2` through
`n+1` under `totp_window: 1` plus the replay rule's reach). The fixture's
`wrongCode(?int $now)` derives the codes for all four reachable steps and
returns the first six-digit repdigit that is none of them, so a wrong
code is wrong by construction rather than by luck.

### Boundaries pinned to the second, in both directions (batch 2)

Continuing batch 1's table, for the boundaries this batch reaches:

| Rule | Rejects at | Passes at |
|------|-----------|-----------|
| reset token `expires_at <= now` | `now + 1800` | `now + 1799` |
| revert token `expires_at <= now` | `now + 604800` | `now + 604799` |
| mfa challenge `now > exp + leeway` | `now + 331` | `now + 330` |
| attempt delay `now - last < retry_delay` | `T + 899` | `T + 900` |

### Final state of the batch

14 files, 157 pipelines, added to batch 1's 12 files and 141 pipelines:
**26 files, 298 pipelines, 0 aborted** under `cd staging && make test`.
24 pipelines green (batch 1's doubles and the TOTP fixture self-check);
every other pipeline is red for the one legitimate reason — the error on
a red result is `Class "…" not found` for a `Services` or `Util` citizen,
or a downstream `on null` from the stage that could not build a world.
The eager-evaluation grep
(`grep -n 'CTGTestPredicates::[a-zA-Z]*(\[\?\$state' tests/*.php`)
returns nothing; it caught one occurrence in `CTGMFASetupTest` during the
batch, fixed the same way batch 1 fixed its eight.

### Batch 3 extends the shared fixture rather than forking it

`CTGUserbaseFixture` gains `ADMIN_PERMISSIONS`, `STORAGE_METHODS`,
`admin()`, `roleRecord()`/`groupRecord()`/`permissionRecord()`,
`permissionWorld()`, `adminWorld()`, `armAll()`, `allRoles()` and
`allGroups()`, and `world()` now seeds the permission registry from a
`permissions` key. Every addition is additive; no existing helper
changed shape, so batches 1 and 2 are untouched.

`permissionWorld()` exists because the Permission Resolution, Scoped
Resolution and predicate sections are stated against
`CTGPermissionService` **directly** — building the whole fourteen-port
world for `resolvePermissions([])` would make those pipelines depend on
five services the case says nothing about. `armAll()` exists because
five separate cases say "with every storage double configured to throw
on any method", and naming the ~60 contract methods by hand in each is
where an omission hides.

### `effectiveRoles([], [0])`: the second half needs a group storage the doubles cannot build

**Context.** The doc requires both halves of "zero is an ordinary
identifier": `[]` when no group has id `0`, **and** that group's roles
when one does. `CTGMemoryGroupStorage` assigns ids from a counter
starting at 1 and overwrites any supplied id, so a group at id `0` is
unconstructible through it.

**Choice.** The first half runs on the memory double. The second half
runs on a nine-line anonymous `Interfaces\GroupStorage` declared in
`CTGPermissionResolutionTest.php`, holding one read-only group at id
`0`; its writers throw.

**Why.** The alternative was to drop half a case the doc explicitly says
to assert twice ("assert both halves"). The anonymous class is still a
fake and still goes through the port; it is local to the one pipeline
that needs it and is not a citizen of `src/Testing`, so the spec's
fifteen-double inventory is unaffected. **Flagged for the spec owner:**
if `CTGMemoryGroupStorage` should honour a supplied id the way
`CTGMemoryUserStorage` does, this pipeline collapses to one world.

### The Reserved Roles "fresh deployment" case: two bindings chosen

The case is "a fresh deployment with empty role storage: `register` a
user, then `login`, then `GET /me` — succeeds".

- **`register` produces a `pending` account, which `login` refuses.**
  The pipeline verifies the address through the token the mailer
  recorded, between the two. The case is about zero role configuration,
  not about the pending gate, which has its own cases.
- **"GET /me" is bound as `getProfile` with the actor built from the
  access token the login returned** — `$jwt->verify($token)` handed
  straight to `getProfile`, which is exactly what the endpoint layer
  does with it. The endpoint layer is batch 4's; this does not
  anticipate it.

### "Identical in type, message, and status" is bound as type + msg + data

The Missing-Target Rule's pair cases say a scoped actor's two refusals
are "identical in type, message, and status". Status is the endpoint
layer's mapping **of the type**, and every pair in the section carries
the same type, so the pipelines compare `type`, `msg` and `data` and let
the HTTP half follow. Comparing statuses directly would pull
`toHTTPError` into a `CTGAdminOps` section for no added coverage.

### The two `adminListUsers` clamp cases seed 201 users

`limit: 5000` clamped to 200 is not observable against five users: every
clamp returns the same five. The clamp pipeline therefore seeds 201
records and asserts exactly 200 come back, and the `offset: -3` half
asserts the page starts at the first record. It is the only pipeline in
the batch with a population that large, and it is deliberate — a clamp
asserted below its own ceiling asserts nothing.

### "A resource gated on that string admits them" is bound as `hasPermission`

The Application-Permission Lifecycle's steps 4 and 5 talk about a
protected resource admitting the holder and refusing the admin. This
library has no resource, and the design doc is explicit that a resource
"matches literal strings" by asking the predicate. The pipeline
therefore asks `hasPermission($claims, 'inventory:write')` of each
token — that predicate **is** the gate — in addition to asserting the
claim contents.

### Doc/spec conflict: `listPermissions` with the registry throwing

**Context.** The doc's Permission Registry section says
"`listPermissions` with permission storage configured to throw — the
reserved entries still resolve". The PHP spec gives `listPermissions`
no catch: the operation reads the registry with `list()` and returns the
reserved twenty-two followed by what it read.

**Choice.** Bound **literally**: the double is armed on `list` and the
pipeline asserts the twenty-two reserved entries come back.

**Why.** The doc is the source of truth for behavior, and the sentence
is unambiguous about the outcome. An implementation that propagates the
storage fault will fail this one pipeline and nothing else, which is
exactly the signal wanted. **Flagged for the doc/spec owners:** either
`listPermissions` swallows a registry read failure and returns only the
reserved catalogue — in which case the spec should say so, and say
whether the same applies to `listRoles` — or the doc's sentence means
only "the reserved entries need no storage read", in which case the case
should be restated as `isRegistered`/`reservedPermissions` resolving
under a throwing registry. The suite cannot tell which from the text.

### The reserved-permission family is registered without rows, and the cases rely on it

Every application permission the Role CRUD and Group CRUD sections
compose is **seeded into the registry**, because the registry check
precedes `mayGrant`: an unregistered `posts:write` would make every
subset-rule case fail as `PERMISSION_NOT_FOUND` and none of them would
be about what it says it is. Where a case is about a reserved string
(`profile:read` in Composition Against the Registry) the registry is
left empty on purpose, which is the case's whole point.

### Group-membership cases pick a group conferring nothing where the delegation gate is not the subject

`addGroupMember`/`removeGroupMember` run `mayDelegateGroup` at step 4,
**before** the user is looked up at step 5. The "unknown `user_id`
whatever form the actor holds `groups:update` in" case therefore uses a
group conferring no roles for its scoped-only actor: against a group
conferring `editor`, that actor would be refused at step 4 and the
pipeline would assert `USER_NOT_FOUND` against a `PERMISSION_DENIED`
that is also correct. The same reasoning picks group `1` (roles `[]`) in
the Scoped Authority "enrolling into a group they are already in adds no
reach" case.

### `updateGroup`'s add-and-remove case needs three roles, not two

The doc states two adjacent cases: `weak_group_admin` submitting
`["reader"]` over `["editor"]` (the removal half fails though the
addition passes), and "a single submission that both adds a permitted
role and removes a forbidden one". Bound literally they are the same
call. The second pipeline therefore starts from a group conferring
`["editor", "author"]` and submits `["author", "reader"]`, so `author`
is genuinely untouched, `reader` is a permitted addition and `editor` is
a forbidden removal — and the assertion that **neither** change landed
is expressible. **Flagged for the doc owner:** the two bullets read as
one case; the second is worth restating with a role that survives the
edit.

### The "corrected value" halves of Unknown Stored Value run on fresh worlds

The section's last case is "in every one of the five, correcting the
stored value to `active` makes the same call succeed". For `verifyEmail`
and `resetPassword` the corrected half reuses a one-time token the
refused call already saw, and nothing in the doc says whether a call
refused with `ACCOUNT_LOCKED` consumed it first. Both halves would then
be asserting the consumption order rather than the revert. Each of those
two corrected halves therefore runs on its own freshly built world with
its own token. The refusal halves are unchanged and still assert that
the account was not activated and the password hash did not move.

### Batch 3 does not re-bind what batch 2 already reached for

`bootstrapAdmin`'s attempt-policy case is stated in Attempt Delay and is
bound in `CTGAttemptDelayTest`; `CTGBootstrapAdminTest` says so in its
header and does not repeat it. The Administrator Bootstrap section's own
nine cases are all new.

### Final state of the batch

19 files, 288 pipelines, added to batches 1 and 2's 26 files and 298
pipelines: **45 files, 586 pipelines, 0 aborted** under
`cd staging && make test`. The same 24 pipelines are green (batch 1's
doubles and the TOTP fixture self-check); every pipeline in this batch
is red for the one legitimate reason — the error on a red result is
`Class "…" not found` for a `Services` or `Util` citizen, or a
downstream `on null` from the stage that could not build a world.

The eager-evaluation grep
(`grep -n 'CTGTestPredicates::[a-zA-Z]*(\[\?\$state' tests/*.php`)
returns nothing; it caught two occurrences in this batch
(`CTGPermissionCascadesTest` and `CTGUnknownStatusTest`, both comparing
one part of the subject with another), fixed the way batches 1 and 2
fixed theirs. A second mechanical check was added for this batch —
duplicate `stage`/`assert` labels inside one pipeline, which
`CTGTest::init` rejects at build time and which surfaces as a
**runner-level abort**, not a red pipeline. Three occurrences in
`CTGGroupMembershipTest` were found and renamed that way.


### Batch 4 instruments: a seam-owning server subclass, not a new double

**Context.** The Endpoint Layer cases are request-shape-in /
response-shape-out. Under the CLI SAPI `header()` is a no-op and
`headers_list()` returns `[]`, so an emitted response cannot be read
back, and the seams that wrap ambient request and response state belong
to `CTGAPIServer` — not to anything in `src/Testing`.

**Choice.** `tests/CTGUserbaseTestServer.php` carries two classes: a
`CTGUserbaseTestServer extends CTGAPIServer` overriding the eleven
seams, and a `CTGUserbaseEndpoints` helper that composes a producer
class's static methods over a fixture world through
`CTGUserbaseHTTP::buildServerConfig` and serves one request. Neither is
a library citizen; the file is not globbed by `tests/run.php`.

**Why.** It is exactly api-server 2.0's documented Testing → Subclass
Hook Pattern, and `lib/ctg-php-api-server/tests/CTGAPIServerLifecycleTest.php`
already runs on it. Adding a sixteenth `src/Testing` double would have
put a transport concern inside a library whose Release Gate 1 keeps
transport at the edge.

Two details of the harness are load-bearing:

- **The captured body is `?STRING`, `NULL` when nothing was written.**
  A 204 must carry "no body at all", which is not the same as `''`, and
  a name-keyed header map cannot represent a repeated line — so
  `Set-Cookie` assertions read an ordered `[name, value]` list instead.
- **The refresh cookie's name is spelled out as a literal** rather than
  read from `CTGUserbaseCookie::NAME`. The harness has to be able to
  build a request before the class under test exists; the design doc
  fixes the name, so the literal is the contract, not a shortcut.

### Every serve builds its own world, and CORS comes from a fixed policy

The deployment map the harness hands `buildServerConfig` names a single
origin, credentials, and a 1 MiB body cap, and every request presents
that origin. Two consequences the cases rely on: the CORS headers a
response earns are observable (a wildcard policy would emit no `Vary`
and no credentials header), and `max_body_size` is non-zero so the
413 path exists even though no case exercises it.

### The 28 producer class names were derived, and only six are stated

**Context.** The spec names `CTGUserbaseAuthLogin`,
`CTGUserbaseAuthMFAVerify`, `CTGUserbaseMe`, `CTGUserbaseMeEmailConfirm`,
`CTGUserbaseAdminUser` and `CTGUserbaseAdminGroupMember`, and gives the
rule for the other twenty-two: `CTGUserbase` + the path segments in
PascalCase with acronyms uppercased.

**Choice.** The remaining twenty-two were derived by that rule and
written into the test files —
`CTGUserbaseAuthRegister`, `CTGUserbaseAuthVerifyEmail`,
`CTGUserbaseAuthRefresh`, `CTGUserbaseAuthLogout`,
`CTGUserbasePasswordForgot`, `CTGUserbasePasswordReset`,
`CTGUserbaseMFASetup`, `CTGUserbaseMFAConfirm`, `CTGUserbaseMFADisable`,
`CTGUserbaseMePassword`, `CTGUserbaseMeEmail`,
`CTGUserbaseMeEmailRevert`, `CTGUserbaseMeSessions`,
`CTGUserbaseMeSession`, `CTGUserbaseAdminBootstrap`,
`CTGUserbaseAdminUsers`, `CTGUserbaseAdminRoles`,
`CTGUserbaseAdminRole`, `CTGUserbaseAdminGroups`,
`CTGUserbaseAdminGroup`, `CTGUserbaseAdminPermissions`,
`CTGUserbaseAdminPermission`.

**Why.** A test file has to name the class it composes. **Flagged for
the implementer:** if any of the twenty-two lands under a different
name, the affected file goes red for the wrong reason — rename the
`use` line, not the case.

### `readRefreshCookie`'s four cases are bound against `CTGRequest::cookies()`

**Context.** The design doc's Endpoint Layer names three cookie
operations and gives four conformance cases for the reader. The PHP
spec's Cookie handling section **deletes** the reader —
"`CTGUserbaseCookie` has no reader" — and states that
`CTGRequest::cookies()`'s rules are the doc's `readRefreshCookie` rules
verbatim.

**Choice.** The four reader cases run against
`(new CTGRequest(...))->cookies('refresh_token')`, which is what an
endpoint actually calls. They are green today, since api-server is
vendored.

**Why.** Binding them to a method the PHP binding does not have would
have made four cases permanently red against a correct implementation.
The behavior asserted is the doc's, unchanged: first `=` separates,
names are case-sensitive, values are opaque, a pair with no `=` is
dropped, absent and empty both yield null. **Flagged for the doc/spec
owners:** the doc's three-operation list and the spec's two-method class
disagree in surface, not in behavior; the doc could say the reader may
be satisfied by the platform's request object.

### `GET /admin/users/u1` "must not resolve" is bound as its observable consequence

**Context.** The doc says the path-segment form "is not an endpoint of
this API and must not resolve". Under this binding a path resolves to a
file in `public/` and a server serves one path, so there is no router to
ask, and the harness composes producers rather than matching URLs.

**Choice.** Bound as the two things a client can actually observe: the
item endpoint reads its identifier from the query string and refuses a
body-supplied one with `{"id":"Required"}`, and the collection endpoint
declares no identifier at all, so an `id` on `/admin/users` returns the
whole listing rather than one profile.

**Why.** The unroutable path is a deployment fact — no file exists at
`public/admin/users/u1.php` — and asserting it would be asserting about
Apache. The behavioral half is what a conforming implementation could
get wrong, and that is what is bound.

### Item-endpoint sweep: five endpoints, four files

The doc's "assert for all five item endpoints — user, group, role,
permission, session — and for the membership endpoint" is spread across
the four group files that own those paths (`CTGEndpointAdminUsersTest`,
`CTGEndpointAdminGroupsTest`, `CTGEndpointAdminRolesTest`,
`CTGEndpointAdminPermissionsTest`) plus `CTGEndpointSessionTest`, one
pipeline each, rather than gathered into a single sweep pipeline. Each
asserts the same three things: the query form resolves, a body-supplied
identifier does not, and an absent one is a 400 keyed `id` or `name`.

### Three files carry cases no single endpoint group owns

`CTGEndpointMappingTest` binds the Error mapping bullets against
`toHTTPError` directly, in both `expose` settings, because that is how
the doc words them ("a `GROUP_NOT_FOUND` **reaching the mapping**").
`CTGEndpointCookieTest` binds the three cookie operations.
`CTGEndpointCrossCuttingTest` binds the three obligations that are about
every response rather than one endpoint: no body anywhere carries a
refresh token, the CORS headers are on all seven status kinds, and a
non-JSON body is refused at every path.

Two mapping bullets are bound end to end instead, because they are
stated about a response rather than about the function: the
`/password/forgot` enumeration case and the
`PASSWORD_POLICY_VIOLATION` exposure case, both in
`CTGEndpointPasswordTest`, and the Subset Rule refusal, in
`CTGEndpointMappingTest` through `PATCH /admin/user?id=` — "the response
does not name which role tripped it" cannot be asserted about a status
and an envelope shape alone.

### `scoped` is asserted at both layers, deliberately

`POST /admin/roles` without `scoped` is a **400** parameter failure here
and an `INVALID_ARGUMENT` **422** in `CTGRoleCRUDTest`, which calls
`createRole` directly. Both are correct and the spec says so; the pair
is the thing that catches an implementation that pushed the check
entirely to one layer. The uncoerced-string case asserts six values in
one pipeline — `"true"`, `"false"`, `0`, `1`, `null` all 400, real
`false` accepted — because a lenient boolean would pass a case that
tested only `"true"`.

### Endpoint cases the doc does not state, and why four were added anyway

The Endpoint Layer conformance block states no case for
`/admin/bootstrap`, `/mfa/*`, `/password/reset`, `/auth/verify-email` or
`/me/email/*`. Four pipelines were added outside the block, each from a
normative statement elsewhere in the two documents rather than invented:
the bootstrap row of the endpoint table (201 + profile) and its
`ADMIN_EXISTS` mapping, the `/me/email/revert` row of the cookie table,
and the spec's Endpoint Binding rule 5 (a malformed `name` on
`PUT /admin/permission` is a 400 keyed `name`, never a 404). Each names
its source in the file header.

### Batch 4 does not re-bind what batch 2 already reached for

The "401 reuse response carries no `details` in either
`expose_error_details` setting" case is bound in `CTGRefreshLogoutTest`,
where the doc states it. `CTGEndpointMappingTest` asserts the reuse
family's byte-identity and says so rather than repeating it.

### Final state of the batch

14 test files and one instrument, 102 pipelines, added to batches 1–3's
45 files and 586 pipelines: **59 files, 688 pipelines, 0 aborted** under
`cd staging && make test`. 43 pipelines are green — batches 1–3's 24,
the fifteen Error Construction pipelines (which run against
`src/CTGUserbaseError.php`, already written), and the four
`readRefreshCookie` pipelines (which run against the vendored
`CTGRequest`). Every other pipeline in this batch is red for the one
legitimate reason: the error on a red result is `Class "…" not found`
for a `Services`, `Util` or `Endpoints` citizen, or a downstream
`on null` from the stage that could not build a world.

Both mechanical checks are clean. The eager-evaluation grep
(`grep -n 'CTGTestPredicates::[a-zA-Z]*(\[\?\$state' tests/*.php`)
returns nothing and caught nothing in this batch — every cross-part
comparison was written inside its assert closure from the start. The
duplicate stage/assert label check returns nothing.

## Tests — final state

The consolidated list of open doc and spec questions raised across all
four conformance batches, so the implementer and the document owners
have one place to look. Each is stated in full in its own entry above;
what follows is the question and where it bites.

**Doc conflicts — two.**

1. **The attempt delay throttles the MFA five-failures case.** MFA
   Verify's "five wrong codes — the fifth is `MFA_ATTEMPTS_EXCEEDED`"
   cannot hold at one instant, because the fourth submission is
   `TOO_MANY_ATTEMPTS` and never reaches `recordJTIFailure`. The
   pipeline advances the clock by `attempt_retry_delay` between
   submissions. *Suggested wording:* "five wrong codes, each outside the
   attempt delay window."
2. **`listPermissions` with the registry throwing.** The doc says the
   reserved entries still resolve; the PHP spec gives `listPermissions`
   no catch. Bound literally to the doc. *Either* the operation swallows
   a registry read failure and returns only the reserved catalogue — and
   the spec should say so, and say whether `listRoles` does the same —
   *or* the doc's sentence means only "the reserved entries need no
   storage read", and the case should be restated against
   `isRegistered` / `reservedPermissions`. The suite cannot tell which.

**Spec gaps — three.**

3. **`Util\CTGPasswordHasher`'s constructor is never declared.** The
   Engine Bindings section requires a bound `RandomSource` for
   `dummyHash`, but no config keys are stated. The suite assumes
   `init(['random' => …])`. If it is anything else, three pipelines in
   `CTGPasswordHasherContractTest.php` change one key. The same gap
   covers `Util\CTGBase32Codec`, constructed as `new CTGBase32Codec()`.
4. **`CTGMemoryGroupStorage` cannot hold a group at id `0`.** The doc
   requires both halves of "zero is an ordinary identifier"; the double
   assigns ids from a counter at 1 and overwrites a supplied one, so the
   second half runs on an anonymous `GroupStorage` local to
   `CTGPermissionResolutionTest`. If the double should honour a supplied
   id the way `CTGMemoryUserStorage` does, that pipeline collapses to
   one world.
5. **The doc's `readRefreshCookie` has no PHP counterpart.** The spec
   deletes the reader and pins the behavior to `CTGRequest::cookies()`;
   the four reader cases are bound there. The doc could say the reader
   may be satisfied by the platform's request object.

**Bindings a document owner may want to confirm — five.**

6. **`listByIds` ordering.** The doc's "in that same order" is
   ambiguous; the spec's "name-ascending" settles it, and the doubles
   implement name-ascending with the id as tiebreak.
7. **`generate()` does not persist.** Recovery-code storage is treated
   as the caller's job; every redeem pipeline calls `replaceAllForUser`
   explicitly. An implementation that persisted inside `generate` fails
   those pipelines' setup.
8. **`resolveOneTimeToken` under a non-one-time purpose** is asserted as
   `INVALID_ARGUMENT`, by the doc's "rejects on exactly the same
   grounds" sentence rather than by a case of its own.
9. **`forgotPassword`'s throttle is only ever inherited.** It applies
   `checkAttempt(email)` but records no failure of its own, so the
   "identical policy, keyed by user id and normalized email" case is
   only reachable through failures another email-keyed flow recorded.
   The pipeline binds it that way.
10. **The twenty-two derived producer class names.** Only six of the 28
    are stated in the spec; the rest follow its naming rule. A different
    name in the implementation turns a whole file red for the wrong
    reason.

**Not a conflict, recorded so it is not "fixed":** the three error type
names that must NOT exist — `PASSWORD_BREACHED`,
`REFRESH_TOKEN_REVOKED`, `GROUP_NAME_INVALID` — are guarded by three
pipelines in `CTGErrorConstructionTest.php`. Adding any of them would
pass every other case in the suite while diverging from the design.

## Tests — staging

Judgment calls made writing the staging suite — the nine
`CTGStaging<Name>StorageTest.php` files, `CTGStagingFlowTest.php` and the
`CTGStagingFixture.php` they share, running the real
`CTG\Userbase\Storage\CTGMySQL*Storage` classes against
`schema/mysql.sql` in the `ctg-php-staging` MySQL 8.0 container. Every
entry is context, choice, why.

### The skip gate is a CTGTest subclass, not a runner flag or an early return

**Context.** The brief requires the staging files to LOAD everywhere and
to skip cleanly when there is no database, so the all-fakes suite stays
meaningful without the container. ctg-php-test's skip mechanism is
`CTGTest::skip(targetLabel, condition)` — a directive naming an existing
operation label, validated at `start()`. There is no pipeline-level or
file-level skip, and no public accessor for a pipeline's labels, so
nothing outside the builder can enumerate what to gate.

**Choice.** `CTGStagingTest extends CTGTest` in `tests/CTGStagingFixture.php`
overrides `stage`, `assert` and `chain` to append the operation and then,
when `CTGStagingFixture::available()` is false, a `skip` for exactly that
label. Every staging pipeline is built with `CTGStagingTest::init` instead
of `CTGTest::init`; nothing else in the files changes.

**Why.** It gates at the only place that knows the labels — the builder —
and it reports through the framework's own counters: `skipped`, not
`passed` and not `aborted`. The alternatives were worse. Returning `[]`
from the file reports zero pipelines and looks identical to a file
nobody wrote. Wrapping every file's pipelines in one outer pipeline with
one skipped `chain` collapses nine files' worth of pipeline counts into
nine. A runner change is out of scope and would be a ctg-php-test change
made for one consumer.

`CTGTest`'s constructor is `private` and `init()` is `return new static(...)`
— the subclass works because the `new static` call site is inside
`CTGTest`, where the constructor is declared. That is load-bearing and
would break if `init` were ever moved out of the class.

**Availability is probed once.** `available()` memoizes a single
`CTGDBConn::init` plus `SELECT 1`, catching `\Throwable` and turning
every failure mode — no container, wrong credentials, no driver — into
one `false`. A dead container therefore costs one connection attempt for
the whole run rather than one per pipeline, and no staging file can
abort at load time for want of a database.

### `reset()` truncates with FOREIGN_KEY_CHECKS off, and runs inside `storages()`

**Context.** Each pipeline needs the ten tables empty. TRUNCATE is
refused outright on any table named by a foreign key — `users` and
`user_groups` both are — whether or not the referencing table holds
rows, so a FK-safe *order* is not sufficient on its own.

**Choice.** `SET FOREIGN_KEY_CHECKS = 0`, truncate all ten in
child-before-parent order anyway, then `SET FOREIGN_KEY_CHECKS = 1` in a
`finally`. `CTGStagingFixture::storages()` calls it before constructing
the storages, so every pipeline's first stage starts from an empty
schema without saying so.

**Why.** TRUNCATE resets AUTO_INCREMENT, which DELETE does not: group
ids restart at 1 in every pipeline, so a case can assert that the second
insert's id exceeds the first without depending on what ran before it.
The declared order is kept even though the checks are off, because it is
the order a reader would need if the flag were ever dropped.

### Staging cases never choose an id for a random-keyed table

**Context.** `CTGMemoryUserStorage::insert` honours a caller-supplied
`id` and assigns one only when it is absent; the spec's Storage
implementation notes say the MySQL bindings generate
`bin2hex($random->bytes(16))` inside the storage class and are silent on
what happens to a supplied `id`.

**Choice.** `CTGStagingFixture::userRecord`, `permissionRecord`,
`refreshRecord` and `oneTimeRecord` carry NO `id` key, and every case
takes the id `insert` returns. `roleRecord` and `groupRecord` are
unaffected — `roles` is keyed by name and `user_groups` is
AUTO_INCREMENT. `jtiRecord` takes the jti explicitly, because the jti IS
the key and the caller mints it.

**Why.** It is the one behaviour the spec does not pin, so a staging
case that supplied an id would be asserting an unstated rule and would
go red against a conforming implementation. Taking the returned id also
matches how every service calls these methods.

### Storage failures are asserted as `CTGDBError`, by class

**Context.** The spec is explicit that `CTGDBError` is not translated:
there is no error type in the 53-type table for a storage failure and
adding one is forbidden, so it propagates unchanged. Six of this
schema's constraints — `uq_users_email`, the `roles` primary key,
`uq_user_groups_name`, `uq_permissions_name`, `uq_refresh_hash` /
`uq_refresh_parent`, `uq_ott_purpose_hash`, `uq_recovery_user_hash` and
the `used_jtis` primary key — are only reachable as a thrown failure.

**Choice.** `CTGStagingFixture::threw(callable)` returns the throwable's
class name or `'NO_THROW'`, and the uniqueness cases assert
`CTG\DB\CTGDBError::class`. There is no attempt to assert a message or a
SQLSTATE.

**Why.** The class is the contract; the message is the driver's. A case
asserting `'23000'` or the text of MySQL's duplicate-key error would
break on a MySQL point release without anything in this library having
changed.

### The junction is written only through `users.update(['group_ids' => …])`

**Context.** The brief asks for the membership-FK behaviour "the way the
spec says". The spec says two different things for the two directions:
`fk_members_user` / `fk_members_group` are `ON DELETE CASCADE`, so
deleting either parent removes the row; but membership *writes* go
through `INSERT IGNORE`, which **downgrades a foreign-key violation to a
warning** — "a caller writing the junction directly gets no error and no
row."

**Choice.** The insert-side case writes `group_ids => [4242]` through
`users.update` and asserts three things: nothing was raised, no junction
row exists, and the user reads back with `group_ids => []`. The
delete-side cases assert the cascade through raw `COUNT(*)` reads of
`user_group_members`. No case inserts into the junction directly.

**Why.** Asserting a thrown FK error on the write side would contradict
the spec and would go red against a conforming `INSERT IGNORE`
implementation. The raw count is what tells a dropped row from a stored
one, since the storage's own read would report `[]` either way.

### The wildcard-escape hazard is asserted three ways, not one

**Context.** The spec pins one conformance case for the `JSON_SEARCH`
escape argument: `ops_role` versus `opsxrole`, over users and again over
groups. The all-fakes suite expresses it through
`CTGMemoryUserStorage::modifiedIds()`, which the real storages do not
have.

**Choice.** Staging asserts it by reading the surviving role lists back
out of the tables: a user holding only `opsxrole`, a user holding both,
a group conferring only `opsxrole`, a group conferring both — plus the
returned change count, which is the observable that replaces
`modifiedIds()`. A fourth case does the same for `%` (`a%b` versus
`axxxb`), and `CTGStagingFlowTest` runs the whole thing through
`deleteRole` so the two cascades are seen together.

**Why.** An implementation that drops the escape argument strips
`opsxrole` from the lookalike holder AND returns a change count one too
high, so both halves of the assertion move together; the count alone
would also catch a statement that matched the right rows for the wrong
reason. Percent is added because a role name cannot contain one but
`removeRoleFromAll` is a storage method and must not assume its argument
passed validation — which is exactly what the spec says about escaping
the pipe.

### `revokeChain`'s count is asserted against a chain that is partly spent

**Context.** The return value is "the number of rows THIS call revoked",
with the `revoked_at IS NULL` predicate on the UPDATE and not on the
SELECT — already-revoked members are chain members but are not counted.

**Choice.** Three cases. A chain built the way `rotateRefreshToken`
builds one (each rotation revokes its predecessor) is revoked from its
MIDDLE link: the count is 1, and the two already-revoked links keep
their ORIGINAL `revoked_at` stamps rather than being restamped. A wholly
live three-link chain returns 3, and revoking it again returns 0 with no
stamp moved. A second, unrelated chain in the same table is untouched.

**Why.** The middle-link case is the one that fails an implementation
that puts the predicate on the SELECT (which would return 0 and leave
the live descendant live) and also the one that fails an implementation
that walks only one direction. The unchanged stamps are what distinguish
"not counted" from "counted but re-revoked".

### The same-second attempt case is asserted directly

**Context.** `countFailuresSince`'s strict `>` against the last success
is a deliberate reading of "since the last success", and the spec says
so in as many words: a failure recorded in the same whole second as a
success is not counted, because the alternative counts a failure that
may have preceded the success.

**Choice.** A case records a success and a failure at the identical
clock instant, asserts 0, then records one a second later and asserts 1.
Every timestamp in the file comes from the injected fixed clock.

**Why.** It is the one comparison where a plausible implementation
(`>=`) passes every other case in the file, and the fixed clock is what
makes "the same whole second" expressible at all.

### The flow file re-asserts nothing the all-fakes suite already pins

**Context.** `CTGStagingFlowTest` could restate any conformance case
over real storages.

**Choice.** Eight pipelines, each about a fact that has to survive the
trip through MySQL: the register→verify→login lifecycle landing as real
rows in four tables; rotation as a parent/successor pair in
`refresh_tokens`; reuse detection with `revoked_count` read back from
the thrown error and from the dispatched mail; bootstrap→role→group→
membership reaching a resolved GRANTS and then an issued access token's
`group_ids` claim; `deleteRole` cascading through both `users` and
`user_groups` with the `opsxrole` lookalike surviving; `deleteGroup`
emptying the junction; and `adminDeleteUser` ending sessions by
revocation rather than by a foreign key — `refresh_tokens` has none.

**Why.** The per-storage files own the contract methods. What the flow
file owns is the cross-table facts, which is where a real database can
disagree with nine in-memory maps that each behave perfectly on their
own.

### One connection, one CTGDB, nine storages

**Context.** The spec gives each storage `['db' => CTGDB, 'random' => RandomSource]`.
`revokeChain`, `renameInRoles`, `removeFromRoles` and the membership
reconciliation are transactional, and `CTGDBConn` owns transaction
state.

**Choice.** `storages()` builds one `CTGDBConn` (memoized on the
fixture), wraps it in one `CTGDB`, and hands that same instance to all
nine storages along with one shared `CTGScriptedRandom`.

**Why.** Two connections would put a storage's transaction and another
storage's read on different sessions, which is not how the library is
deployed and would make `renameInRoles`'s `FOR UPDATE` locks
unobservable. The shared random source is also what the real bootstrap
does, and the fixture's octet stream is digests of a counter, so no two
draws collide — which matters more here than in the all-fakes suite,
because `uq_recovery_user_hash` turns a repeated draw into an insert
failure rather than a duplicate map entry.

### Mechanical checks

Both are clean across `tests/CTGStaging*.php`. The eager-evaluation grep
(`grep -n 'CTGTestPredicates::[a-zA-Z]*(\[\?\$state' tests/*.php`)
returns nothing — every cross-part comparison in the staging files is
written inside its assert closure and returns a bool. The duplicate
stage/assert label check returns nothing; it matters more here than in
the conformance batches, because a duplicate label would also collide
with the skip gate's per-label directive and turn `INVALID_SKIP` into a
whole-file abort.

## Implementation

Judgment calls made implementing **batch 1** — everything in `src/Util/`
plus `CTGJWTService`, `CTGTOTPService`, `CTGRecoveryCodeService`,
`CTGTokenLifecycle` and `CTGPermissionService`. Every entry is context,
choice, why. Nothing under `tests/` was touched.

### `verify` step 1 counts three segments but only requires TWO of them non-empty

**Context.** The spec's `verify` step 1 reads "`explode('.', $token)`
must yield exactly 3 **non-empty** segments … otherwise
`TOKEN_MALFORMED`". The design doc's conformance case immediately below
it says "token whose header says `alg: none` **and which carries an
empty signature**" → `TOKEN_ALGORITHM_MISMATCH`, and
`CTGJWTVerifyTest` forges exactly that token: `header.payload.` with a
third segment of zero length.

**Choice.** The shape gate requires three segments and a non-empty
**header** and **payload**; an empty signature segment passes it and
dies at step 2 on the algorithm instead.

**Why.** Read literally, step 1 makes the `alg: none` case unreachable —
every unsigned token would report `TOKEN_MALFORMED` and the doc's case
could never pass. The doc is the sole behavioral authority and it states
the outcome directly, twice (Error-to-HTTP table row "Token with
`alg: none`" and the conformance case), so the spec's word "non-empty"
is read as covering the two segments a header decode actually needs.
The security property the step exists for is untouched: the signature is
still verified by the engine at step 4, and a token with a *wrong*
non-empty signature is `TOKEN_SIGNATURE_INVALID` as before. **For the
spec owner:** step 1's wording could say "three segments, with a
non-empty header and payload".

### Error types for the JWT construction checks the doc does not type

**Context.** The doc's Jwt → Construction gives `SIGNING_KEY_INVALID`
for exactly three things: a non-`HS256` algorithm, an empty keyring or
an `active_key_id` naming no entry, and a keyring secret under 32
octets. The Configuration Map additionally makes `issuer` and
`audience` non-empty and `leeway_seconds` non-negative "validated at
construction by JWT", and names no error type for them.

**Choice.** The three keyring/algorithm rules throw
`SIGNING_KEY_INVALID`; `issuer`, `audience`, `leeway_seconds` and the
`clock` / `random` bindings throw `INVALID_ARGUMENT`, each naming the
key in `msg`.

**Why.** `SIGNING_KEY_INVALID` is a statement about signing material,
and an empty issuer is not signing material. `INVALID_ARGUMENT` is the
type the Eager Construction Validation case already uses for every
other misconfigured scalar and every unbound port, so this keeps one
rule across all five services.

### `issue`'s rejection order, and the two arguments the doc types but does not error

**Context.** `issue`'s step 0 is the GRANTS presence check, explicitly
"before anything else happens". The doc also types `subject` as
"non-empty" and `ttl_seconds` as "a positive integer" without naming an
error for either, and gives `TOKEN_SCOPE_INVALID` for a bad scope and
`INVALID_ARGUMENT` for a reserved name in `extra_claims`.

**Choice.** The order is: GRANTS presence → `subject` non-empty →
`scope` → `ttl_seconds` positive → `extra_claims` reserved names. The
two untyped rules throw `INVALID_ARGUMENT`.

**Why.** Step 0's "before anything else" is normative and is the only
ordering the doc fixes; the rest are independent and no conformance
case distinguishes them. `INVALID_ARGUMENT` is what the doc calls every
other caller error about the arguments to this method.

### `rotateRefreshToken`'s `previous` is the spent record, assembled without a re-read

**Context.** Step 6 returns "the spent record". The record was read at
step 1, before revocation; steps 4 and 5 then mint the successor and
revoke the presented token.

**Choice.** `previous` is the step-1 record with `revoked_at` and
`replaced_by_id` set to the values step 5 just wrote — assembled in
memory, not re-read from storage.

**Why.** "Spent" describes the record's state after step 5, so
returning the step-1 copy unchanged would hand back a record the caller
could mistake for live. Re-reading it would add a `findById` to the
happy path that no case asks for and that the provenance-counting cases
elsewhere in the suite are hostile to. The same reasoning governs
`issueRefreshToken` and `issueOneTimeToken`, which build the full
Data-Shapes record locally and fill `id` from `insert`'s return rather
than reading the row back.

### `Util\CTGPasswordHasher` takes `random`, plus optional `algo` and `options`

**Context.** The spec gap recorded under "## Tests" — the Class
Inventory declares `Consumes: random (RandomSource), algo?, options?`
in its constructor comment but the Configuration Map never states the
keys, and the suite assumes `init(['random' => …])`.

**Choice.** Implemented exactly as the Class Inventory comment reads:
`random` is required (`INVALID_ARGUMENT` naming it when absent), `algo`
defaults to `PASSWORD_ARGON2ID` where the constant is defined and
`PASSWORD_BCRYPT` otherwise, and `options` defaults to `[]`. Both are
resolved once and reused, and the dummy is computed once from
`bin2hex($random->bytes(32))`.

**Why.** It is the only reading that satisfies both the Engine Bindings
paragraph (a bound `RandomSource`, a once-computed dummy, one resolved
algorithm) and the suite's construction shape. **Still open for the
spec owner:** whether the two optional keys belong in the Configuration
Map at all.

### `CTGBase32Codec` and `CTGSodiumSecretCipher` failures are `INVALID_ARGUMENT`

**Context.** The spec says `decode` "throws `INVALID_ARGUMENT` on a
character outside `ALPHABET`" but names no type for the cipher's
"`false` → throw".

**Choice.** `INVALID_ARGUMENT` for a decrypt authentication failure, for
a ciphertext too short to carry a nonce, and for a key that is not 32
raw octets.

**Why.** The operation layer is required to treat a decrypt failure as
an internal error and never as an invalid code, which it does by not
catching it — so the type only has to be *a* typed userbase error
rather than a native one, and `INVALID_ARGUMENT` is the type this
library uses for every other malformed input. No conformance case
observes it: `CTGIdentityCipher` is what every case binds.

### The `Util` constructors that consume nothing still take `array $config`

`CTGSystemClock` and `CTGSystemRandom` declare
`__construct(array $config = [])` and ignore it, matching
`CTGBase32Codec`, whose spec text says the argument "exists so the class
is constructed like every other Util citizen". Uniform construction is
what lets a caller build the whole Util set from one loop.

### `resolveGrants` reads a role's definition twice, deliberately

The partition in step 2 needs each name's `scoped` flag and
`resolvePermissions` in steps 3 and 4 needs its permission list, so a
stored name reaches `roles.findByName` twice. The spec authorizes this
outright ("a conforming implementation may resolve each name once and
reuse the record, and must not treat a second read as a behavioral
difference"), and no case counts role reads. Left as two reads because
caching them would put a second code path between the partition and the
resolver for no observable gain.

### `mayDelegateRole`'s unresolvable-name branch calls `mayGrant` with the empty list

The three-way table in the spec says the `null` branch passes `false` as
the form. Implemented as `mayGrant($actor, [], false)` rather than a
bare `return true`, so the branch stays a call into the one predicate
that decides delegation, exactly as the spec argues ("it still has to be
*a* value, and passing the global form keeps the branch from being a
place where a later edit could quietly widen something").

### `staging/Makefile`'s test timeout raised from 300 to 900

The full suite spends ~295s of container time, which sat one truncation
away from `timeout 300` killing the run mid-file. Raised to 900 in the
gitignored local `staging/Makefile`, as batch 1's brief permits.

### Batch 1's target files, and what is still red in them

Every pipeline in the batch-1 target files is green except eleven that
reach `CTGAuthOps` or `CTGAdminOps`, which are batch 2:

| File | Green | Red | Red pipelines |
|------|-------|-----|---------------|
| `CTGEagerConstructionTest` | 18 | 7 | the seven "Auth flows with …" pipelines |
| `CTGReservedRolesTest` | 5 | 3 | the six-refusal pair (`CTGAdminOps`) and the fresh-deployment flow (`CTGAuthOps`) |
| `CTGScopedResolutionTest` | 10 | 1 | the closing case, stated about a token and reached through `login` |

`CTGPasswordHasherContractTest`, `CTGJWTIssueTest`, `CTGJWTVerifyTest`,
`CTGTOTPVectorsTest`, `CTGTOTPWindowTest`, `CTGTOTPEnrollmentTest`,
`CTGRecoveryCodesTest`, `CTGRefreshTokenLifecycleTest`,
`CTGOneTimeTokensTest`, `CTGSingleUseJTITest`,
`CTGPermissionResolutionTest` and `CTGPermissionPredicatesTest` are
fully green.

**No test in this batch is believed to be wrong.** The one place a test
and the spec's letter disagreed — the empty signature segment — is the
first entry above, and the design doc settles it in the test's favour.

---

Judgment calls made implementing **batch 2** — `CTGAuthOps` and
`CTGAdminOps`. Same shape: context, choice, why. Nothing under `tests/`
was touched.

### The shared configuration validation and the password policy are one implementation, reached through two public statics on `CTGAuthOps`

**Context.** The spec says both operation classes consume the **same**
map and validate it "identically, so a value can never mean two things"
([JC-17]). `CTGAdminOps` also needs the password policy (`bootstrapAdmin`
and `adminCreateUser` both apply it) and the email rule. The Class
Inventory declares neither as a member of either class.

**Choice.** `CTGAuthOps::validateSharedConfig(array): array` and
`CTGAuthOps::compositionPattern(string): string` are **public statics**,
called from `CTGAdminOps`'s constructor and password check. The email
rule and the profile projection are duplicated privately in
`CTGAdminOps`, because each is six lines and neither has a
configuration to keep in step.

**Why.** "Validated identically" is a property that only one
implementation can guarantee; two copies of a twelve-branch scalar
validator is where the two classes drift. The alternative — routing the
check through the bound `auth_operations` instance — does not work,
because `CTGAdminOps` validates its own map **in its constructor**,
before it has looked at any binding, and an operation class that
delegated its eager validation to a sibling would not fail at
construction when the sibling was the thing left unbound. **For the
spec owner:** the Class Inventory should either declare these two
statics on `CTGAuthOps` or say which class owns the shared validator.

### `auth_operations` is consumed for exactly one thing: `checkAttempt`

The one binding that crosses between the classes is used by
`bootstrapAdmin` step 2 — `$this->_auth->checkAttempt("bootstrap")` —
and nowhere else. That is the only design-doc step in the
administration table that reaches an Auth Flows operation, and
`checkAttempt` is the one Auth Flows method whose signature is
positional and public. Every other administration operation is
self-contained.

### The reuse-path dispatch is wrapped so a mailer failure cannot change the error

**Context.** Refresh and Logout's case "with the mailer configured to
throw, the reuse rejection still carries both detail values and the
chain is still revoked" arms `CTGRecordingMailer::throwOnSend` and
expects `REFRESH_TOKEN_REUSED` to reach the caller unchanged. The doc
gives no explicit instruction about a throwing mailer on that path.

**Choice.** The `REFRESH_REUSE_DETECTED` dispatch inside `refresh`'s
catch frame is wrapped in `try { … } catch (\Throwable) {}`. Nothing
else in the library swallows a mail failure.

**Why.** It is the same argument the doc makes one line earlier for the
null owner: "a notification with nowhere to go must not turn a detected
theft into a fatal error … the chain is already revoked, the caller must
still receive `REFRESH_TOKEN_REUSED`". A mailer that throws is a
notification with nowhere to go. The guard is scoped to that one
dispatch, so every other flow still fails loudly if its mailer does.

### `listPermissions` swallows a registry read failure; nothing else does

**Context.** The doc's Permission Registry case is "`listPermissions`
with permission storage configured to throw — the reserved entries still
resolve", and the suite binds it literally (see `## Tests`, "Doc/spec
conflict"). The PHP spec gives `listPermissions` no catch, and RQ-4
confirms storage failures propagate.

**Choice.** `listPermissions` reads the registry through a private
`_registeredPermissions()`, which returns `[]` when the port throws a
non-`CTGUserbaseError` throwable and re-throws a `CTGUserbaseError`
unchanged. The reserved twenty-two are assembled without any storage
read and come back either way.

**Why.** The design doc is the sole behavioral authority and the
sentence states an outcome. The catch is one method wide and cannot
reach `listRoles`, `adminListUsers` or any other listing. **Flagged for
the spec owner**, as `## Tests` already flags it: either the spec should
say `listPermissions` degrades to the reserved catalogue, or the doc's
sentence should be restated.

### `adminUpdateUser`'s forbidden-key check runs after the two-stage check, not before

The doc's step order is 0 (permission), 1 (load plus stage two), 2 (only
three fields are updatable). Implemented in that order, so a caller with
no authority learns nothing about which keys the operation would have
refused — and the Scoped Authority case that arms every storage double
and calls all eight target-ful operations sees no read at all.

### `bootstrapAdmin` records the successful attempt after the insert, not before

Step 8 reads "record a successful attempt and return the profile". The
record is written after `users.insert` so that a storage failure during
the insert does not leave a success on the attempt ledger that would
clear the delay for the next caller. No case observes the order.

### Membership is written as a plain list; the ascending order is the storage boundary's

`addGroupMember` appends and `removeGroupMember` filters and re-indexes,
exactly as the spec's snippet does. Neither sorts: "ascending by id" is
a property of what `UserStorage` returns (JC-19 and
`CTGMemoryUserStorage::_assemble`), and sorting in the operation would
put the same rule in two places with only one of them tested.

### The `updateGroup` union is deduplicated by first occurrence

`array_values(array_unique(array_merge(current, submitted), SORT_STRING))`
— a role named in both halves is checked once rather than twice. The
gate is a conjunction, so this is not observable; it is written this way
so the loop reads as "every name whose delegability this edit depends
on".

### Tests believed wrong, with the reason each is unsatisfiable

Four pipelines in the batch-2 target files are red, and none of them is
red because of an implementation choice this batch could make
differently.

1. **`CTGMFAVerifyTest` — "Valid mfa_token, five wrong codes".** The
   pipeline advances the fixed clock by `attempt_retry_delay` (900s)
   between submissions so each is evaluated, per the conflict recorded
   in `## Tests`. But the challenge token's own life is
   `mfa_pending_ttl` (300s) plus `leeway_seconds` (30s), so the **second**
   submission, at `T + 900`, is already `TOKEN_EXPIRED` —
   `verifyMFA` step 2 verifies the token before step 3's attempt check
   and before step 8's failure counter. The case as written needs five
   evaluated submissions inside a 330-second window while the attempt
   policy allows three, and the two cannot both hold. **The doc-level
   fix** is either to raise `mfa_pending_ttl` for this one pipeline's
   world (`Fixture::world(['config' => ['mfa_pending_ttl' => 10000]])`),
   or to configure `attempt_free_failures: 5` and leave the clock still.
   The JTI cap itself is already pinned at storage level by batch 1's
   `CTGSingleUseJTITest`.

2. **`CTGAttemptDelayTest` — "A successful login resets the counter"**,
   and 3. **`CTGAttemptDelayTest` — "refresh after twenty failed
   logins … login itself is still throttled at that moment".** Both
   place failures at the **same clock value as a preceding success**,
   and `CTGMemoryLoginAttemptStorage::countFailuresSince` skips every
   attempt whose `created_at` is `<= lastSuccess`. That `<=` is the
   design doc's own wording — "counts only failures **more recent than**
   the identifier's last success" — and it is *required* by two other
   pipelines that pass (`CTGAttemptDelayTest`'s "A completed
   resetPassword likewise resets the counter" and `CTGPasswordResetTest`'s
   "resetPassword resets the attempt counter for that account"), both of
   which put the failures and the success at the same instant in the
   *other* order and expect the count to be zero. A timestamp-keyed
   ledger cannot distinguish the two orders at one second's resolution,
   so the four cases are mutually inconsistent as written. **The fix** is
   in the two failing pipelines: advance the fixed clock by one second
   between the success and the failures that follow it. No
   implementation choice satisfies all four.

4. **`CTGBootstrapAdminTest` — "The created administrator can
   immediately login without verifying their email".** Its closing
   assertion is `eventNames($mailer) === []`, which is a statement about
   *verification* mail but is written over the whole mailer log. The
   login that precedes it is the account's first, from a device no
   active refresh token matches, so `startSession` dispatches
   `NEW_DEVICE_LOGIN` — which `CTGLoginTest` and
   `CTGSessionStartRenewalTest` both require, the latter explicitly for
   "the very first startSession for a user with no tokens at all". **The
   fix** is to assert the absence of `EMAIL_VERIFICATION` rather than the
   emptiness of the log.

`CTGRefreshLogoutTest`'s last pipeline — "The 401 response for a reuse
rejection contains no `details` field" — is also red, and is not a wrong
test: it reaches `CTGUserbaseHTTP::toHTTPError` through
`Fixture::http()`, which is **batch 4**'s class. `## Tests` records that
this one case was deliberately bound in batch 2's file because the doc
states it there.

### Batch 2's target files, and what is still red in them

| File | Green | Red |
|------|-------|-----|
| `CTGEagerConstructionTest` | 25 | 0 |
| `CTGReservedRolesTest` | 8 | 0 |
| `CTGScopedResolutionTest` | 11 | 0 |
| `CTGRegistrationTest` | 10 | 0 |
| `CTGPasswordPolicyTest` | 15 | 0 |
| `CTGEmailVerificationTest` | 3 | 0 |
| `CTGLoginTest` | 11 | 0 |
| `CTGAttemptDelayTest` | 15 | 0 (was 2; see `## Arbitration`) |
| `CTGMFAVerifyTest` | 11 | 0 (was 1; see `## Arbitration`) |
| `CTGSessionStartRenewalTest` | 7 | 0 |
| `CTGRefreshLogoutTest` | 16 | 1 (the endpoint case, batch 4) |
| `CTGMFASetupTest` | 12 | 0 |
| `CTGPasswordResetTest` | 20 | 0 |
| `CTGPasswordChangeTest` | 5 | 0 |
| `CTGSessionManagementTest` | 6 | 0 |
| `CTGEmailChangeTest` | 14 | 0 |
| `CTGProfileTest` | 11 | 0 |
| `CTGRoleCRUDTest` | 32 | 0 |
| `CTGRoleDeletionCascadeTest` | 14 | 0 |
| `CTGSubsetRuleTest` | 15 | 0 |
| `CTGGroupCRUDTest` | 26 | 0 |
| `CTGGroupDeletionCascadeTest` | 11 | 0 |
| `CTGGroupMembershipTest` | 13 | 0 |
| `CTGScopedAuthorityTest` | 24 | 0 |
| `CTGPermissionRegistryTest` | 15 | 0 |
| `CTGPermissionCascadesTest` | 8 | 0 |
| `CTGRegistryCompositionTest` | 6 | 0 |
| `CTGPermissionLifecycleTest` | 5 | 0 |
| `CTGBootstrapAdminTest` | 9 | 0 (was 1; see `## Arbitration`) |
| `CTGAdminUsersTest` | 22 | 0 |
| `CTGUnknownStatusTest` | 10 | 0 |
| `CTGZeroRolesTest` | 15 | 0 |

**Suite totals.** 421 green and 5 red across the 32 target files;
**600/791 pipelines, 0 aborted** across the whole suite under
`cd staging && make test`, up from 212/791 at the start of the batch.
Batch 1's twelve fully-green files are still fully green, and the 186
pipelines still red outside the target set are the endpoint files
(batch 4's `CTGUserbaseHTTP` and the producer classes) and the staging
files (the nine `CTGMySQL*Storage` classes), neither of which this batch
implements.

**Release gates.** Gate 9: `grep -c scoped_permissions
src/Services/CTGAuthOps.php` is **0**; the only hits in `src/` are
`CTGPermissionService`'s predicates, `CTGJWTService`'s claim and grant
key lists, `CTGFixedGrants`, and the **two** in `CTGAdminOps`, which are
`adminListUsers`'s and `listGroups`'s filtered branches. Gate 10: every
write to `users.roles`, `users.group_ids`, `roles.permissions`,
`roles.scoped` and `user_groups.roles` in `CTGAdminOps` sits below a
`mayGrant` / `mayDelegateRole` / `mayDelegateGroup` call — the two
exemptions are `bootstrapAdmin`'s `roles: ["admin"]` and `register`'s
`roles: ["user"]`, both fixed in code with `group_ids: []`. `CTGAuthOps`
writes neither `roles` nor `group_ids` anywhere outside `register`'s
insert.

---

Judgment calls made implementing **batch 3** — the nine
`src/Storage/CTGMySQL*Storage.php` classes against `schema/mysql.sql` in
the staging container. Every entry is context, choice, why. Nothing
under `tests/` was touched.

### `JSON_SEARCH`'s escape character is a LITERAL `'|'`, not a bound parameter — MySQL refuses the placeholder

**Context.** The spec is emphatic on this point and gives the statement
with **four** bound values, the second of which is "the one-character
string `|` (a pipe)" as `JSON_SEARCH`'s escape-character argument,
"bound rather than written into the SQL". It argues the case at length:
a `'\\'` literal reads differently under `NO_BACKSLASH_ESCAPES` and is
triple-escaped by the time it has been through PHP, a SQL literal and
LIKE, while "a bound parameter is delivered to the server verbatim
whatever `sql_mode` is set".

**Choice.** The pattern stays bound; the escape character is written
into the statement text as the literal `'|'`. Three bound values, in
order: the escaped pattern, `updated_at`, and the unescaped name for
`JSON_CONTAINS`. Both statements — `CTGMySQLUserStorage` over `users`
and `CTGMySQLGroupStorage` over `user_groups` — do it identically, and
each carries a NOTE saying why.

**Why.** MySQL 8.0 rejects a placeholder in that argument outright:
`SQLSTATE[HY000]: General error: 1210 Incorrect arguments to ESCAPE`.
The escape argument of `LIKE` — and of `JSON_SEARCH`, which is a LIKE
match — must be a constant expression; it is resolved when the statement
is prepared, before any value is bound, so there is no binding that can
satisfy it. Every `removeRoleFromAll` pipeline in the staging suite
errored on this before the change and passes after it.

**The spec's reasoning survives the change, because the pipe does.** The
whole argument against a literal was about the *backslash*: a backslash
in a SQL string literal is read by the string parser before LIKE ever
sees it, and `sql_mode` decides how. A pipe has no meaning to the string
parser, to LIKE, or to PHP, so `'|'` in the statement text arrives at
`JSON_SEARCH` as one pipe under every `sql_mode` — which is the property
the spec chose the pipe for in the first place. Escaping order in
`_likePattern` is unchanged: pipe first, then `%` and `_`.

**For the spec owner:** the MySQL Schema table's "four bound values"
row and the `JSON_SEARCH is a LIKE match` subsection need amending —
value 2 cannot be a placeholder in MySQL. The *choice* of character
should stay exactly as argued.

### Transactions are raw `START TRANSACTION` / `COMMIT` / `ROLLBACK`, because a storage is handed a `CTGDB` and not a `CTGDBConn`

**Context.** Four operations are transactional by spec —
`users.update`'s junction reconciliation, `revokeChain`, `renameInRoles`
and `removeFromRoles` — and `CTGDBConn` is where `beginTransaction()` /
`commit()` / `rollBack()` live. The construction shape the spec fixes
(and `CTGStagingFixture::storages()` builds) is
`['db' => CTGDB, 'random' => RandomSource]`, and `CTGDB` exposes no
accessor for the connection it wraps.

**Choice.** Each transactional method issues
`$db->execute('START TRANSACTION')`, does its work, `COMMIT`s, and
`ROLLBACK`s in a `catch (\Throwable)` before rethrowing.

**Why.** It is the only route to a transaction through the given
binding. It is also safe with this driver: `CTGDBConn` sets
`ATTR_EMULATE_PREPARES => false`, MySQL 8.0 accepts all three as
prepared statements, and they are non-row-producing so `execute()` takes
them — verified in the container before the first storage was written.
Because `PDO::beginTransaction()` is never called, `PDO::inTransaction()`
is not tracking these boundaries; nothing in this library asks it to.
The alternative — widening the construction shape to take a `CTGDBConn`
as well — would change a contract the spec pins and the staging fixture
already builds against. **For the spec owner:** if transactions should
be driven through `CTGDBConn`, either the construction shape or
`CTGDB` needs a way to reach it.

### `insert` honours a caller-supplied id and mints one only when it is absent or empty

**Context.** The spec says ids are generated `bin2hex($random->bytes(16))`
"inside the storage class" and is silent on a supplied `id`; the staging
suite deliberately supplies none (DECISIONS → Tests — staging). But
`CTGAuthOps::register` and `CTGTokenLifecycle` pass `'id' => ''` and take
the return value, and `CTGAdminOps::createPermission` mints the id itself
and passes it **non-empty**, then returns that same value to its caller.

**Choice.** `$id = (string) ($record['id'] ?? ''); if ($id === '') { mint }`
— in `users`, `permissions`, `refresh_tokens`, `one_time_tokens`. It is
the memory doubles' rule, and it is the only one under which
`createPermission`'s returned entry names the row it wrote.
`user_groups` is the stated exception: a supplied `id` is **ignored**
outright, because the spec requires the id to come from
`AUTO_INCREMENT` and "never a caller-supplied value".

**Why.** Minting unconditionally would break `createPermission`; the
staging suite cannot see the difference either way, and the operation
layer can.

### `removeRoleFromAll` stamps `updated_at` from `time()`; the other writes do not touch it

**Context.** The `removeRoleFromAll` statement the spec gives binds
`updated_at` as its third value, but a storage class is constructed with
`db` and `random` only — there is no `Clock` in the construction shape,
and the method takes no instant. `RoleStorage::update`,
`PermissionStorage::rename` and the two `PermissionStorage` cascades
take no instant either, and the spec does not say they write one.

**Choice.** The two `removeRoleFromAll` statements bind `time()`.
`RoleStorage::update`, `PermissionStorage::rename`,
`renameInRoles` and `removeFromRoles` leave `updated_at` at whatever the
row already carried.

**Why.** The statement is prescribed with the column in its `SET`, so
some value must be supplied, and the wall clock is the only one
available — no conformance case observes it, and the alternative (adding
a `clock` binding) changes the construction shape. The four silent
methods take the opposite default for the same reason: the spec
prescribes no `updated_at` write for them, the memory doubles write
none, and "observably equivalent to the double" is the standard this
batch is held to. **For the spec owner:** either the storages should
take a `Clock`, or `removeRoleFromAll` should carry an `$at` parameter —
a wall-clock read inside a storage class is the one place in this
library where time is not injected.

### There is no shared storage base class

**Context.** All nine classes repeat the same twelve-line constructor
and, between them, three small private helpers (`_shape`, a JSON list
decode, a LIKE-pattern escape).

**Choice.** Nine files, no ancestor, each helper private to the class
that uses it.

**Why.** The Class Inventory and the File structure both say
`Storage/ (9 CTGMySQL*Storage)`, and a tenth class in that namespace is
a class the spec does not describe. The duplication is small, entirely
private, and each copy is free to differ — `users` and `user_groups`
escape LIKE patterns, `one_time_tokens` decodes a JSON *map* rather than
a list, and `roles` reads a `TINYINT` back as a `bool`. Extracting it
would put a shared class between a port binding and its contract for
about forty lines.

### `random` is required by all nine, including the four that never draw from it

`roles` is keyed by name, `user_groups` and `login_attempts` are
`AUTO_INCREMENT`, and a jti is minted by the caller — those four classes
never call `$random->bytes()`. They still take it and still refuse
construction without it (`INVALID_ARGUMENT`, naming the binding), because
the spec's Class Inventory says "Each takes
`['db' => CTGDB, 'random' => RandomSource]`" and the staging fixture
builds all nine from one loop-shaped literal. Uniform construction is
what lets a deployment wire the set without knowing which of them mints
anything.

### `revokeChain`'s recursive CTE walks both directions by joining the row it is standing on

**Context.** MySQL's recursive CTE may reference itself exactly once in
the recursive member and not inside a subquery, which makes "follow
`parent_id` and `replaced_by_id` **upwards** as well as downwards"
awkward: the CTE carries ids, and going up needs the *current member's*
own link columns.

**Choice.** The recursive member joins `refresh_tokens` twice — once as
`m` on `m.id = c.id` to recover the member's own links, once as `r` for
the candidate — with
`r.parent_id = c.id OR r.replaced_by_id = c.id OR r.id = m.parent_id OR r.id = m.replaced_by_id`.
`UNION` (distinct) terminates it on a cycle.

**Why.** It references the CTE once, needs no `JSON_TABLE` or
`WITH … UPDATE`, and holds on the MySQL 8.0 / MariaDB 10.5 floor the
spec sets. The staging suite's middle-link case is what proves the
upward arm: revoking from the middle of a spent chain must reach the
live descendant *and* the already-revoked ancestor.

### `incrementFailure` is an UPDATE then a read, and reports 0 for an unrecorded jti

`UPDATE used_jtis SET failure_count = failure_count + 1 WHERE jti = ?`
returns 0 affected rows when the jti is not in the ledger, which is the
contract's "returns 0 and creates nothing"; only when it changed a row
does the method read the new value back. The alternative — read, add
one, write — would be two statements with a race between them for the
same result.

### Every storage failure is `CTGDBError`, unwrapped

No `try`/`catch` translates a `CTGDBError` anywhere in `src/Storage/`.
The transactional methods catch `\Throwable` solely to issue a
`ROLLBACK` and rethrow the same object. This is the spec's rule
("`CTGDBError` is not translated"), and it is what the staging suite's
eight uniqueness cases assert by class.

### Batch 3's target files, and what is still red in them

All ten staging files are fully green:

| File | Pipelines green | Red |
|------|-----------------|-----|
| `CTGStagingUserStorageTest` | 22 | 0 |
| `CTGStagingRoleStorageTest` | 9 | 0 |
| `CTGStagingGroupStorageTest` | 12 | 0 |
| `CTGStagingPermissionStorageTest` | 11 | 0 |
| `CTGStagingRefreshTokenStorageTest` | 13 | 0 |
| `CTGStagingOneTimeTokenStorageTest` | 7 | 0 |
| `CTGStagingRecoveryCodeStorageTest` | 8 | 0 |
| `CTGStagingLoginAttemptStorageTest` | 6 | 0 |
| `CTGStagingUsedJTIStorageTest` | 7 | 0 |
| `CTGStagingFlowTest` | 8 | 0 |

**Suite totals.** 103 green and 0 red across the ten target files;
**707/791 pipelines, 0 aborted** across the whole suite under
`cd staging && make test`, up from 604/791 at the start of the batch.
The 84 pipelines still red are all in the endpoint files and all
report the same cause — `Class "CTG\Userbase\Endpoints\CTGUserbaseHTTP"
not found` (82) and `CTGUserbaseCookie` (2) — which is **batch 4**, not
yet written. No test was found to be wrong, and no test was changed.

**Wall clock.** The full suite takes **4m59s** (`time make test`,
container time, 900s Makefile timeout — comfortable). Of that, the
staging files are the overwhelming majority: 103 pipelines, each of
which truncates all ten tables in its first stage, is ~10 TRUNCATEs ×
103 plus the schema work, and the all-fakes suite that used to be the
whole run finished in well under a minute. **Nothing can be done about
it without touching `tests/`** — `reset()` lives in
`CTGStagingFixture::storages()` and is called by every pipeline, and the
brief forbids editing that file. For the record, the two things that
would help if the fixture were ever in scope: `DELETE FROM` instead of
`TRUNCATE` for the eight tables whose AUTO_INCREMENT nothing asserts
(TRUNCATE is DDL and commits per table; DELETE on an empty table is
nearly free), or one `SET FOREIGN_KEY_CHECKS = 0` / restore around the
whole run rather than around each reset. Both are fixture changes, and
the AUTO_INCREMENT reset is load-bearing for `user_groups` — the group
cases assert ids restarting at 1 — so `user_groups` would have to keep
its TRUNCATE either way.

---

## Arbitration

The four pipelines the batch-2 implementation flagged as unsatisfiable
were arbitrated and all four analyses accepted: **each contradicted a
design-doc rule that other, passing pipelines depend on.** The minimal
fix was applied to each, in one commit of its own, touching no assertion
beyond the one named. The implementation was not changed.

| # | File / pipeline | Change | Doc rule it restores |
|---|-----------------|--------|----------------------|
| 1 | `CTGMFAVerifyTest` — "Valid mfa_token, five wrong codes" | The world is built with `attempt_free_failures: 6` and the clock **stands still** for all six submissions, instead of advancing 900s between them | **Purpose Values / the MFA challenge's life.** The challenge token is good for `mfa_pending_ttl` (300s) plus `leeway_seconds` (30s). Advancing past `attempt_retry_delay` put every submission after the first outside that window, so `verify` step 2 answered `TOKEN_EXPIRED` before the JTI counter was reachable — and `CTGMFAVerifyTest`'s own "Expired mfa_token" pipeline requires exactly that expiry to fire at `T + 331`. Configuring the attempt policy out of the way leaves both rules exercised, each where it belongs. |
| 2 | `CTGAttemptDelayTest` — "A successful login resets the counter" | `clock->set(NOW + 901)` between the success and the two failures that follow it | **Attempt Delay Policy.** "`countFailuresSince` counts only failures **more recent than** the identifier's last success." A failure recorded in the same second as the success is not more recent than it, so the counter read 0 where the pipeline expected 2. |
| 3 | `CTGAttemptDelayTest` — "refresh after twenty failed logins … login itself is still throttled" | `clock->advance(1)` between the opening successful login and the twenty failures | The same rule as #2. All twenty failures shared the successful login's timestamp, so none of them counted and the closing login was never throttled. |
| 4 | `CTGBootstrapAdminTest` — "The created administrator can immediately login without verifying their email" | The closing assertion compares `events($mailer, Mailer::EMAIL_VERIFICATION)` to `[]`, instead of `eventNames($mailer)` to `[]` | **Mail Events → `NEW_DEVICE_LOGIN`, dispatched by `startSession` only.** The login this pipeline performs is the account's first, from a device no active refresh token matches, so the notification is required — `CTGSessionStartRenewalTest` states it outright for "the very first `startSession` for a user with no tokens at all", and `CTGLoginTest` asserts it too. The pipeline's subject is verification mail, and it now says so. |

**Note on #1's `6` rather than `5`.** The arbitration named
`attempt_free_failures: 5`, which is one short: the **sixth** submission
— the one whose whole point is to be answered `MFA_TOKEN_CONSUMED` —
must itself pass `checkAttempt` to reach `verifyMFA` step 4, and five
failures are on the ledger by then, so `5` throttles it into
`TOO_MANY_ATTEMPTS`. `6` is the smallest value that does what the
arbitration asked: put the attempt policy entirely out of this
pipeline's way. Nothing else about the instruction changed.

After the arbitration the three files are fully green:
`CTGMFAVerifyTest` 11/0, `CTGAttemptDelayTest` 15/0,
`CTGBootstrapAdminTest` 9/0 — **424 green, 1 red across the 32 target
files.** The one remaining red is `CTGRefreshLogoutTest`'s closing
pipeline, which reaches `CTGUserbaseHTTP::toHTTPError` — **batch 4's
class, not yet written**. It is not a wrong test and needs no fix.

### Batch 4: the endpoint layer's judgment calls

**`totpCode()` exists and has no call site.** The spec declares
`CTGUserbaseValidators::totpCode(int $digits)`, and the design doc's
endpoint table types `code` as "TOTP code rule" — but Endpoint Binding
rule 6 names `code` and `recovery_code` among the parameters that use
`opaque()`, so that an empty submission produces the core's
`TOTP_CODE_INVALID` rather than a parameter failure. Rule 6 is the
narrower and later statement and it is the one implemented; `totpCode()`
is written to the spec's signature and declared by no producer. The
alternative reading would also have been unimplementable as stated:
`$digits` is `totp_digits`, and `CTGUserbaseHTTP`'s config — which the
spec fixes at five keys — carries no TOTP configuration, so a producer
had no source for the argument other than a literal `6`.

**`name` uses `CTGValidator::string()`, and a `null` cannot reach the
core through the boundary.** The doc types `name` as "optional, string"
on `/auth/register`, `PATCH /me`, `POST /admin/users` and
`PATCH /admin/user`. `updateProfile` and `adminUpdateUser` both accept
`name: null` as "clear the stored name" (`$input['name'] === null ? null
: (string) …`), which a non-empty-string validator refuses with a 400.
**Flagged for the doc/spec owners:** either the parameter is "optional,
nullable string" or clearing a name is deliberately reachable only from
a direct caller. Nothing in the conformance suite reaches it either way,
and the stricter reading was taken because it is the one the doc's word
"string" states.

**Optional parameters are declared without endpoint-side defaults, and
their absence is carried by omission.** `roles` on `POST /admin/groups`
is the case the spec rules on (rule 3: the default lives in
`createGroup`, not at the endpoint), and the same reasoning covers
`limit`/`offset` on `GET /admin/users` and `status`/`email_verified`/
`roles` on `POST /admin/users`, which the doc's table also gives
defaults for. Every one of those defaults already exists in the core,
identically, so declaring it twice would leave the core's own default
unexercised and let a direct caller and an HTTP caller diverge silently.
Producers therefore copy an optional parameter into the operation input
only when `$request->params()` actually carries the key — which matters,
because the operations distinguish absent from null with
`array_key_exists`.

**`/auth/refresh` with no cookie raises `REFRESH_TOKEN_UNKNOWN` rather
than hand-building a 401.** The doc requires the plain-string 401 without
calling the operation. Constructing the error and returning
`$http->failure()` produces exactly that envelope through the one code
path that owns the shape rule, and the operation is still never called —
asserted in `CTGEndpointAuthTest` as `refresh_tokens->calls('findByHash')
=== 0`. The alternative — a bespoke `initRaw` at the call site — would
put the envelope-shape rule in a second place.

**`/auth/logout` emits the clearing directive on both branches.** The
doc's cookie table says logout "reads the cookie; clears it", and says
of the no-cookie case only that the answer is 200 with the identical
body and the operation is never called. Clearing unconditionally is
idempotent, keeps the two branches' responses identical in headers as
well as body, and cannot revoke anything, since nothing is read.

**No endpoint supplies `current_refresh_token`.** `changePassword`,
`revokeOtherSessions`, `listSessions` and `confirmEmailChange` all accept
it, and it is the parameter that spares the caller's own session from a
mass revocation. It is not reachable at the boundary: the refresh cookie
is scoped `Path=/auth/refresh`, so a browser never presents it to
`/me/password` or `/me/sessions`, and the doc's cookie table names
exactly two endpoints that read the cookie. The endpoints therefore pass
the parameter nowhere, and a mass revocation from `/me/password` ends
the calling session too. See "Tests believed wrong" for the one
conformance case this collides with.

**`buildServerConfig` writes exactly the five keys the spec names.** It
does not forward `cors_validated`, so the server validates the policy the
deployment handed it; a deployment passing an already-exported policy
map pays one `fromArray()->validate()` per request, which is the
posture api-server's own default takes.

### Batch 4: tests believed wrong, with the reason each is unsatisfiable

Three pipelines are red against an implementation that follows the spec,
and each is red because of one assert that contradicts something else the
suite or the spec requires. None was worked around in `src/`.

**`CTGEndpointMappingTest` — "A SESSION_NOT_OWNED — 404, byte-identical to
a SESSION_NOT_FOUND response", the assert "and the two are identical".**
The map-shaped envelope carries the error's own `type` — that is the
whole reason the spec rebound to api-server 2.0's open type set ("this
library's own type names — `PERMISSION_DENIED`, `GROUP_NOT_FOUND`,
`TOTP_CODE_REPLAYED` — go out verbatim"), and the same file's
walk-every-type pipeline asserts that every map envelope carries `type`
and `message`. Two envelopes whose types differ can therefore never be
`===`. What the doc's identity claim can be true of is the **status and
the client message**, which are `404` / `"Resource not found"` for both,
and the absence of `details` — all of which the surrounding asserts
already check and all of which pass. **Fix:** compare
`['status', envelope['message']]`, or drop the whole-envelope `===`.

**`CTGEndpointMappingTest` — "A GROUP_NOT_FOUND — 404, byte-identical to a
USER_NOT_FOUND response", the asserts "identical to the user failure with
details hidden" and "and identical with details exposed".** The same
contradiction, and this one is also in direct conflict with
`CTGEndpointAdminGroupsTest`'s "DELETE /admin/group?id= for an unknown id
… 404" pipeline, which asserts `result.type === 'GROUP_NOT_FOUND'` on the
wire and passes. Both cannot hold. The spec's Endpoint Binding section
states the wire type normatively, so the endpoint case is the one kept.
The two `details`-absence asserts in the same pipeline pass unchanged.
**Fix:** the same as above.

**`CTGEndpointPasswordTest` — "POST /me/password succeeding — the cookie is
untouched, and the caller's session still refreshes afterwards", the
assert "and the caller's session still refreshes afterwards"
(computed 401, expected 200).** `changePassword` revokes every session of
the account except the one named by `current_refresh_token`; the fixture's
`$pwChange` sends a bearer token and **no cookie at all**, so no
implementation can name a session to spare, and the login's refresh token
is revoked along with the rest. The preceding four asserts — the 200, the
`password_changed` shape, and the absence of any `Set-Cookie` — all pass
and are the case's actual subject. **Fix:** send the login's cookie on the
`/me/password` request and have the endpoint forward it as
`current_refresh_token`; note that this also requires deciding whether an
endpoint outside `/auth/refresh` may read a cookie the browser will never
send it (`Path=/auth/refresh`), which is the open question logged under
"No endpoint supplies `current_refresh_token`".

### Batch 4: the entry points verified against the running staging container

`php -l` is clean for all 28 files under `public/` and for `bootstrap.php`
(container PHP 8.3.30). Beyond the lint, the deployment shape was
exercised end to end against the staging Apache container, whose
`DocumentRoot` is `/var/www/html/public`, with the seven `USERBASE_*`
values supplied through a temporary `SetEnv` conf (removed afterwards):

- `POST /auth/login.php` with `{"email":"user@example.com"}` →
  **400**, `{"success":false,"result":{"password":"Required"}}`, carrying
  `Access-Control-Allow-Origin`, `Vary: Origin`,
  `Access-Control-Allow-Credentials: true` and
  `Content-Type: application/json; charset=utf-8`.
- the same with a valid password against the empty staging schema →
  **403**,
  `{"success":false,"result":{"type":"INVALID_CREDENTIALS","message":"Invalid credentials"}}`
  — a real MySQL round trip through the nine `CTGMySQL*Storage` classes.
- the same body form-encoded → **400**,
  `{"success":false,"result":{"type":"INVALID_CONTENT_TYPE","message":"Unsupported content type"}}`
  — the forced `acceptedContentTypes` doing its job in a real request.
- `GET /me/` with no bearer token → **401**,
  `{"success":false,"result":"Authorization token required"}` — the
  plain-STRING envelope from the lifecycle's own step-6 gate, and
  `DirectoryIndex index.php` resolving the directory entry point.

Two wiring corrections came out of that pass, both in `bootstrap.php` and
neither in the library: `CTGSodiumSecretCipher` takes `random` as well as
`key`, and `CTGDBConn`'s user field is `username`, not `user`.

## Arbitration (orchestrator, end of batch 4) — three pipelines LEFT RED on purpose

Suite: 788/791, 0 errored, 0 aborted. The three reds are design questions for the user, not test defects; no assertion was weakened.

1. **`CTGEndpointMappingTest` — SESSION_NOT_OWNED byte-identical to SESSION_NOT_FOUND** and **GROUP_NOT_FOUND byte-identical to USER_NOT_FOUND.** The design doc's Missing-Target Rule ("not permitted, never not there"; "choose the status constant across everything the caller may not see") exists to make the two cases indistinguishable to a client. api-server 2.0's open type set puts the userbase's own `type` on the wire, so the envelopes differ by type — an existence oracle through the `type` field that the status choice was meant to close. OPTIONS: (a) the wire type for the "may-not-see" family is the not-found type (SESSION_NOT_OWNED → reported as SESSION_NOT_FOUND; scoped-holder 403s likewise collapse) — doc + spec amendment, `toHTTPError` maps; (b) accept the leak and rewrite the two pipelines to compare status/message/details only. Orchestrator's recommendation: (a) — the type field is the whole channel the rule was guarding. NOT applied; user to rule.
2. **`CTGEndpointPasswordTest` — "/me/password … the caller's session still refreshes afterwards".** `changePassword` spares `current_refresh_token`, but the refresh cookie is `Path=/auth/refresh`, so `/me/password` can never receive it; no endpoint supplies `current_refresh_token` (see batch-4 implementation entry). The doc's expectation is unsatisfiable under its own cookie-path rule. OPTIONS: (a) identify the caller's session from the access token (`jti` → refresh chain) in `changePassword` — doc + spec amendment; (b) widen the cookie path (rejected on CSRF-surface grounds by the doc); (c) drop the expectation. Orchestrator's recommendation: (a). NOT applied; user to rule.

---

## Review

An independent implementation review of HEAD `f74cc89` — the reviewer wrote
none of the code. Baseline on entry: **788/791**, 0 errored, 0 aborted.
Baseline on exit: **795/798**, the same three deliberate reds, plus seven
new pipelines in `tests/CTGReviewRegressionTest.php`. No existing assertion
was weakened and no existing test file was edited.

Everything below is either **FIXED** (with the reasoning) or **LOGGED** (a
ruling the user or the spec owner must make). Doc and spec defects are
logged, never edited.

### FIXED — `deleteRole` deleted the registry row before it cascaded

`CTGAdminOps::deleteRole` ran `roles.delete($name)` first and the two
cascades after it. Probed with `users.removeRoleFromAll` armed to throw:
the role row was **gone** and both the holder and the conferring group
still carried the name. That state is not merely untidy — it re-opens the
door the design doc's Rejected Paths table nails shut:

> Re-creating a deleted role to restore its holders | **Not possible**;
> deletion cascaded the name out of every user record

Under the old order it *was* possible. Measured: after the failed cascade,
`createRole('ops', ['users:delete'])` succeeded and `u9` — who had never
been granted anything — resolved `users:delete` on their next token.

The fix is order only: both cascades, then the row. It matches what
`adminDeleteUser` already does and says in its own comment ("the cascade
runs BEFORE the delete, so a failure partway through leaves the account
present but stripped rather than absent with live credentials") and what
`deleteGroup` already does (`removeGroupFromAll` then `delete`). `deleteRole`
was the one of the three written the other way round. A partial cascade now
leaves the role **present**, which resolves correctly and is reversible.

Nothing in the suite asserted the order — `CTGRoleDeletionCascadeTest` and
`CTGRoleCRUDTest` assert call *counts* (exactly one per side), which the
reordering preserves. Three new pipelines cover it.

### FIXED — Release Gate 2: the deployment template logged plaintext one-time tokens

`bootstrap.php`'s default `Mailer` did `error_log(... json_encode($data))`.
The payload of `EMAIL_VERIFICATION`, `PASSWORD_RESET_LINK`,
`EMAIL_CHANGE_VERIFY` and `EMAIL_CHANGE_NOTICE` carries the **plaintext
single-use token**, so a fresh deployment wrote password-reset credentials
into the SAPI error log. Measured through the recording mailer:

    PASSWORD_RESET_LINK -> user@example.com  {"token":"50f583c5…","expires_at":2800,…}

Gate 2 is "no plaintext refresh token, reset token, recovery code, or TOTP
secret is written to **any log**, error message, or response body other
than the one result object specified for it". A log line is not that
result object, and log files outlive the thirty-minute reset window.

The default now redacts the values of `token`, `revert_token`, `secret` and
`recovery_codes` and logs everything else. It is a template binding that
delivers nothing either way; the `WARNING` above it now says so, and the
new README "Deploying" section repeats it. A real `Mailer` still receives
the whole payload, which is the carve-out the gate intends.

**Nothing else leaked.** Every mail payload was walked: only the four token
keys above and `/mfa/setup`'s `secret` carry credential material, and each
is the design doc's specified delivery for it.

### FIXED — Release Gate 1: three storage classes read the wall clock

`grep` for the platform primitives returned three hits outside
`src/Util/`:

| File | Site |
|------|------|
| `CTGMySQLUserStorage::removeRoleFromAll` | `time()` bound to `updated_at` |
| `CTGMySQLGroupStorage::removeRoleFromAll` | the same |
| `CTGMySQLRecoveryCodeStorage::replaceAllForUser` | `time()` bound to `created_at` |

The first two are logged above under *"`removeRoleFromAll` stamps
`updated_at` from `time()`"*, which correctly flags the gate for the spec
owner. **The third was not disclosed** and is the one that matters more:
`created_at` on a recovery code is the only record of when a code set was
issued, and a conformance run cannot control it.

Gate 1 is "no code path reads a clock … other than through the
substitutable ports … a conformance run must be able to replace every one
of them." The three classes now take an **optional** `clock` binding
defaulting to `CTGSystemClock::init()`. Optional, not required, because the
construction shape `{db, random}` is what the spec fixes and what
`CTGStagingFixture::storages()` builds — requiring a clock would break
every caller written against the spec. `bootstrap.php` passes the real one.
The eighth new pipeline greps `src/` and asserts the hit set outside
`src/Util/` is empty, so the gate is now enforced mechanically rather than
by a note.

**For the spec owner:** the storages' construction shape should name
`clock?` explicitly, or `removeRoleFromAll` should carry an `$at`
parameter. The optional binding is the smallest change that satisfies the
gate without contradicting the spec; it still wants blessing.

### FIXED — `NAME_PATTERN` accepted a trailing newline

`'/^[a-z0-9][a-z0-9_-]{0,63}$/'`. PCRE's `$` also matches immediately
**before a final newline** unless the `D` modifier is set, so the pattern
accepted `"editor\n"` — and `"admin\n"`, which `_rejectReservedRole`'s
strict `in_array(…, true)` does not catch. Measured: `createRole` with
`name: "admin\n"` succeeded and wrote a role row.

It is not an escalation — `"admin\n"` resolves as itself, confers only what
`mayGrant` allowed, and the pipe-escaped `JSON_SEARCH` cascade handles it
correctly — but it is a validation rule that does not enforce what it
states, in the one library where the stated rule is the contract. The
anchor is now `\z`. `CTGUserbaseValidators::NAME_PATTERN` aliases the same
constant, so both layers moved together. Two new pipelines cover it,
including the 64/65-character boundary, which is unchanged.

### FIXED — an over-long `User-Agent` was a 500 on `/auth/login`

`refresh_tokens.user_agent` is `VARCHAR(512)` and `ip` is `VARCHAR(45)`.
Both are filled from request headers with no length bound anywhere above
them. The staging MySQL runs `STRICT_TRANS_TABLES` (the 8.0 default), so an
over-long value is error 1406, which surfaces as a `CTGDBError` — not a
`CTGUserbaseError` — falls past every endpoint's `catch`, and lands in
api-server's generic **500**. Measured against the real storage class:

    user_agent 600 chars => CTG\DB\CTGDBError: SQLSTATE[22001] … 1406 Data too long

Any client sending a `User-Agent` longer than 512 octets could not log in,
verify a second factor, or refresh — three unauthenticated paths turned
into 500s by a header the client chooses. `CTGMySQLRefreshTokenStorage`
now bounds both values to their column in `_columnValue`. These are the two
values the design doc calls "opaque — never parsed, resolved or
geolocated", so bounding them is lossless in the only sense the library
uses them for: `_isNovelDevice`'s comparison stays exact for every value
that fits, which is every real one.

### FIXED — the deployment template's CORS wildcard guard did not fire

`bootstrap.php` built `origins(array_map('trim', explode(',', $env(…))))`
— a **list**. `CTGCORSPolicy::export()` refuses a wildcard combined with
credentials, but its guard is `$this->_origins === '*'`, a string identity
test, so a one-element list `['*']` slips past it. It is not exploitable:
`_headers()` then does `in_array($origin, ['*'], true)`, which matches no
real `Origin`, so the policy silently allows **nothing** and every browser
call fails with no error naming the cause. `bootstrap.php` now refuses `*`
outright at wiring time with a message saying why. Credentials are not
negotiable here — the refresh cookie requires them.

### FIXED — `README.md` said the repository was not implemented

It read "currently **scaffolded, not implemented**: `src/` holds the
directory skeleton … and nothing else", and said `make test` reports
`Files: 0/0`. Both were true at the scaffold commit and false at `f74cc89`.
Rewritten: a Status section stating what is implemented and what the three
reds are, the real `make test` line, and a new **Deploying** section
tabulating all eleven `USERBASE_*` / `DB_*` values with the two things a
deployment must replace. The `Mailer` warning and the CORS wildcard rule
are both stated there.

### LOGGED — `register` has a timing oracle the doc does not carve out

Design doc §7 requires registration's outcomes to be independent of whether
an account exists, and states it as "same result shape, same value, same
absence of error". It says nothing about cost. The implementation follows
it exactly — and the fresh branch calls `hasher.hash()` while both
collision branches do not. Measured:

    hash() calls: existing-active = 0    fresh = 1

With Argon2id that is tens of milliseconds, trivially separable over a few
samples, and it makes `POST /auth/register` a working account-existence
oracle for any address. This is the *same* attack §7 closes on `login` by
running `verify` against `dummyHash` on the no-user branch — a symmetry the
doc drew for login and did not draw for register.

**Not fixed, because it is a doc question, not a code defect.** The cheap
answer is for the collision branches to perform one real `hasher.hash()` of
the submitted password and discard it; the cost is one KDF invocation on a
path that already sends mail. The alternative reading is that registration
is a documented carve-out and the oracle is accepted. **The user must
rule.** `login`'s parity was verified and holds: `verify` runs once on both
branches and `dummyHash` supplies the hash on the no-user branch.

### LOGGED — `claimJTI` and `consumeOneTimeToken` are not atomic

Neither the conformance suite nor the staging suite exercises concurrency,
and two single-use ledgers are read-then-write:

- `CTGTokenLifecycle::claimJTI` does `find`, then `insert` when absent,
  then `markConsumed`. **`login` already inserts the JTI row** when it
  issues the challenge, so the `insert` branch is not the one that runs:
  two concurrent `/auth/mfa/verify` calls presenting the same challenge
  both `find` a row with `consumed_at === null`, both pass the check, and
  both `markConsumed`. One MFA challenge, two sessions.
- `CTGTokenLifecycle::consumeOneTimeToken` has the same shape:
  `resolveOneTimeToken` reads `used_at`, `markUsed` writes it. Two
  concurrent `/password/reset` calls with one token both succeed.

`rotateRefreshToken` is **not** affected — `uq_refresh_parent` makes exactly
one successor survive and the loser takes the reuse path, which the spec
calls out deliberately. The two above have no equivalent constraint.

**Not fixed, because it needs a port change and therefore a spec change.**
Closing it requires the write to be the check: `markConsumed` /
`markUsed` become conditional (`… WHERE jti = ? AND consumed_at IS NULL`)
and **return the affected-row count**, with the operation raising
`MFA_TOKEN_CONSUMED` / `RESET_TOKEN_USED` on zero. Both are typed `-> VOID`
in `Interfaces\UsedJTIStorage` and `Interfaces\OneTimeTokenStorage`.
Recommended, but it is the spec owner's call — and the in-memory doubles
move with it.

### LOGGED — confirming the spec defect the implementers reported

The `JSON_SEARCH` escape-argument placeholder was re-tested independently
against the staging MySQL 8.0.45:

    SELECT JSON_SEARCH(…, 'one', ?, ?)  =>  1210 Incorrect arguments to ESCAPE

The implementers' ruling above is correct and the spec's "four bound
values" row is wrong. The hazard it guards is also real and the guard
works: with the literal `'|'` escape, pattern `ops|_role` matches `ops_role`
and not `opsxrole`; unescaped, `ops_role` matches `opsxrole`. No change.

### LOGGED — `INVALID_ARGUMENT`'s own message reaches the client ungated

Five mapped types carry `null` as their client message, so `toHTTPError`
substitutes `$e->msg`, and `expose_error_details` does not gate it — it
gates `details` only. Most of those messages are fine and deliberate. Two
name internals:

    422 {"type":"INVALID_ARGUMENT","message":"CTGSodiumSecretCipher: authentication failed"}

Reachability is low — `SecretCipher::decrypt` fails only on a corrupt or
re-keyed `totp_secret_enc`, and `CTGBase32Codec::decode` is not reachable
from request input — so this is a note, not a fix. If the class-name prefix
is unwanted on the wire, the `Util` runtime failures are the two to
reword. The design doc's "core errors mapped to generic client messages"
would prefer it.

### LOGGED — over-long `name` is still a 500

`users.name` is `VARCHAR(255)`; `name` is validated as
`CTGValidator::string()` with no length rule, because neither the doc nor
the spec states one. A `PATCH /me` with a 300-character name is the same
1406 → 500 as the `User-Agent` case. It was **not** fixed the same way:
truncating a person's display name silently is worse than refusing it, and
inventing a length limit is a product decision, not a review finding. The
recommendation is a 255-character rule on the `name` validator, producing a
400 keyed `name`. Unlike the `User-Agent` case this is authenticated and
self-inflicted, which is why it is logged rather than patched.

### Release Gates — the eleven audits

| # | Gate | Result |
|---|------|--------|
| 1 | Clock and random only through the ports | **FAIL on entry, PASS after fix** — three `time()` sites; now enforced by a pipeline |
| 2 | No plaintext token/code/secret in any log, message or body | **FAIL on entry, PASS after fix** — `bootstrap.php`'s default mailer. Library itself was clean |
| 3 | JWT decoder invoked with a single-element allowlist | **PASS** — one `JWT::decode` call site, `new Key($secret, $this->_algorithm)`, and the header `alg` is compared before it |
| 4 | `hasher.verify` on every `login`, no-user branch included | **PASS** — measured 1 call on both branches, `dummyHash` on the no-user branch, `CTGParityHasher` covers the parity |
| 5 | Constant-time comparison everywhere it matters | **PASS** — `hash_equals` on the TOTP code, the bootstrap secret, and `listSessions`' current-session test. No `==` on credential material |
| 6 | Refresh cookie attributes, and no plaintext refresh token in a body | **PASS** — `HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh`, `Max-Age` from the injected clock, and the clearing directive is byte-identical but for the value. No response body carries it |
| 7 | No permission **test** consults storage | **PASS** — `hasPermission`, `hasPermissionInAnyForm`, `hasPermissionOver` read claims only; the two storage readers are `mayDelegateRole` and `mayDelegateGroup`, neither of which reads the target user |
| 8 | Permission tested first, before any storage read | **PASS** — all twenty operations probed with an actor holding **neither list** and every storage double armed to throw: twenty `PERMISSION_DENIED`, zero throws |
| 9 | No scoped permission satisfies a targetless check | **PASS** — `scoped_permissions` is read in `CTGPermissionService` and in exactly two places in `CTGAdminOps`, the two filtered listings. `CTGAuthOps` never reads it. Now asserted by a pipeline |
| 10 | Every authority-moving path passes the Subset Rule | **PASS** — a scoped-only actor holding all sixteen admin permissions was driven through every widening route; every one that would place global authority is `PERMISSION_DENIED`. The two it may do (`updateGroup`, `addGroupMember` on a group it belongs to, with a **scoped** role) confer nothing it does not already hold |
| 11 | No permission string reaches a role without `isRegistered` | **PASS** — `createRole` and `updateRole` both route `permissions` through `_requireRegisteredPermissions`, which is the only writer of a role's list besides the two registry cascades, which only remove or rename |

### Token handling — what was probed and did not break

`alg: none` (with and without a third segment, and mixed case) →
`TOKEN_ALGORITHM_MISMATCH`. `RS256` header → the same. A token signed with
keyring key `k2` but claiming `kid: k1` → `TOKEN_SIGNATURE_INVALID`. An
absent `kid`, and a `kid` injected as an **array** → `TOKEN_KEY_UNKNOWN`
with no type juggling. A non-active keyring entry still verifies, which is
what rotation needs. `JWT::$leeway` and `JWT::$timestamp` were confirmed
restored on the throwing path as well as the returning one. `extra_claims`
rejects every reserved name and the non-numeric `nbf` the 7.x signer
refuses.

One observation, not a defect: `nbf` is not a reserved claim, so a trusted
caller may put one in `extra_claims`, and `verify` never reads it — the
engine's own `nbf` check is neutralized by `ENGINE_LEEWAY` and the doc's
ordered steps do not include one. Only trusted code calls `issue`, so
nothing untrusted reaches it, but a caller who sets `nbf` expecting it to
be enforced will be disappointed. Worth one sentence in the doc.

### Cascade ordering under a throwing storage — the other two are correct

Probed alongside `deleteRole`. `deleteGroup` with `users.removeGroupFromAll`
armed leaves the **group row present**. `adminDeleteUser` with
`recovery_codes.deleteAllForUser` armed leaves the **user row present**,
which is the outcome its own comment names. Both fail safe. Only
`deleteRole` did not.

### Fail-closed behaviour — confirmed, and confirmed not written

An unknown stored `status` (`"quarantined"`) at login → `ACCOUNT_LOCKED`,
`users->calls('update') === 0`, stored value unchanged. An empty `roles`
with no group → `ACCOUNT_LOCKED`, same zero writes. `bootstrapAdmin` with a
**locked** admin present → `ADMIN_EXISTS`: `existsWithRole` carries no
status predicate, so locking the last administrator does not re-open the
bootstrap. That is the right answer and it is worth pinning — the opposite
would be a full takeover path for anyone holding `users:update`.

### `permissions:create` is effectively root, and the doc says so

Confirmed by probe: a holder of global `permissions:create` + `users:update`
can grant any user the reserved `admin` role, because `mayGrant` step 1
short-circuits on it. This is documented at length ("Why `permissions:create`
widens it") and is intended. Flagging it only because the doc's own summary
sentence — "**grants access to nothing**" — is true of the permission in
isolation and misleading in combination: it grants access to nothing, and
authority over everything. Worth a clause.

### Rulings the user must make

1. **`register`'s timing oracle** — close it with a discarded `hasher.hash()`
   on the collision branches, or accept and document it as a third carve-out.
2. **`claimJTI` / `consumeOneTimeToken` atomicity** — change the two port
   methods to conditional writes returning a row count, or accept the
   concurrent-use window.
3. **The optional `clock` binding on the three storages** — bless it in the
   spec's construction shape, or replace it with an `$at` parameter on
   `removeRoleFromAll` and `replaceAllForUser`.
4. **A length rule for `name`** — 255 to match the column, or leave it and
   accept the 500.
5. **The three pre-existing reds** — unchanged and still open, exactly as the
   previous Arbitration entry states them.

## User rulings (2026-08-23)

1. **register timing oracle → (a) CLOSE.** Collision branches (existing active, pending re-register) call `hasher.hash($password)` and discard the result, so every branch performs the same KDF work. Doc: parity sentence under Registration ("register performs the same hashing work on every branch") + conformance case (collision branch → `hash()` called exactly once). Spec: mirror.
2. **JTI / one-time-token atomicity → (a) CONDITIONAL WRITE.** `UsedJTIStorage::markConsumed(jti): int` = `UPDATE … SET consumed=1 WHERE jti=? AND consumed=0`, returns affected rows; `OneTimeTokenStorage::markUsed(...)`: int likewise. Services keep the read for error-type discrimination (unknown vs used) but the write's row count is the arbiter: 0 → MFA_TOKEN_CONSUMED / ONE_TIME_TOKEN_ALREADY_USED. Memory doubles mirror. Doc: interface contracts + conformance cases (second consume of same token → 0 rows → the error). Spec: interfaces, storages, statement list.
3. **Storage clock → (a) REQUIRED `clock` on all nine storages** (same uniformity precedent as `random`); no `time()` fallback anywhere in Storage/. Spec construction shape + bootstrap.php already passes it.
4. **User `name` length → (a) VALIDATE at 255** (column width is the rule, as for role/permission/group names). Enforced in the operations (register, adminCreateUser, updateProfile, adminUpdateUser), error INVALID_ARGUMENT with a clear message; endpoint validator may also bound it. Doc: Validation Rules row + conformance case; spec mirrors.
5. **Missing-Target vs wire type → (a) COLLAPSE ON THE WIRE.** Operations keep throwing the precise internal type; `CTGUserbaseHTTP::toHTTPError` maps the may-not-see family to the not-found wire type (SESSION_NOT_OWNED → SESSION_NOT_FOUND; scoped-holder foreign-target and nonexistent-target 403s share one type+message). Doc: "wire type" column in the error→HTTP table + rule sentence; spec: mapping table. The two red CTGEndpointMappingTest pipelines become green as written.
6. **changePassword current-session identity → (a) FROM THE ACCESS TOKEN.** The caller's session is identified by the access token's claims (jti → refresh chain binding minted by startSession/renewSession); `changePassword` spares that chain and no longer takes `current_refresh_token`. Apply the SAME mechanism to every "all sessions except mine" operation (session management: revokeOtherSessions etc.) so there is one session-identity rule. Requires: claim/column linking access jti → chain (add if absent), a storage lookup, doc + spec amendments; the red CTGEndpointPasswordTest pipeline becomes green as written.
7. **Plain-string 401 with Set-Cookie → (a) LEAVE the returned `initRaw` for now.** Immediately after userbase is settled: api-server 2.1 adds a string-result error form (e.g. `CTGServerError::unauthenticated(string $message, array $headers = [])` whose envelope `result` is the string) so the userbase throws uniformly and `failure()` loses its two-shape dispatch. Recorded as an untracked TODO in ctg-php-api-server (not versioned yet).
8. **Wording/consistency batch → ACCEPTED as listed** (doc items: verify step-1 wording; MFA five-codes case outside the delay window; register→verify→login in the Reserved Roles case; listPermissions catch in spec; forgotPassword records no own failure. Spec items: JSON_SEARCH literal escape; raw transaction statements; CTGPasswordHasher ctor config; memory doubles honor supplied ids; readRefreshCookie = CTGRequest::cookies(); all 28 producer class names listed. api-server spec: ArgumentCountError sentence corrected.)

**Application order:** design doc amendments (rulings 1–6, 8) → userbase spec → implementation + tests (target 798/798) → re-review of the changed surfaces → then api-server 2.1 (ruling 7).

### Orchestrator rulings while applying (2026-08-23)
- Already-used one-time-token error stays purpose-dependent (RESET_TOKEN_USED / VERIFICATION_TOKEN_INVALID) — no new type.
- GROUP_NOT_FOUND vs USER_NOT_FOUND are not a hiding pair; that CTGEndpointMappingTest pipeline is to be arbitrated to status/message/details identity (not byte-identical).
- `confirmEmailChange` (and `revertEmailChange` if applicable) drop `current_refresh_token` and revoke ALL sessions — unauthenticated + no cookie reachable → no caller session identifiable → fail toward revocation.

## Spec amendment (2026-08-23)

`docs/spec.md` rebound from design doc `9a75d84` to **`7d273cf`**, header re-pinned and marked "Spec revision 2026-08-23". Spec only; `src/` and `tests/` untouched. Judgment calls made while applying, in the order the rulings are numbered.

### `markConsumed` keeps its `at` argument — the ruling's shorthand is not the signature

The ruling writes `UsedJTIStorage::markConsumed(jti): int`, but the design doc's port table (and the existing interface, and every call site) is `markConsumed(jti, at) -> int`: the timestamp the write stamps is supplied by the caller from the bound clock, exactly as `OneTimeTokenStorage::markUsed(id, at)` does. The spec binds `markConsumed(string $jti, int $at): int` — the doc's shape, with the return type changed and nothing else. Dropping `at` would have put a clock read inside the storage, which ruling 3 forbids in the same breath.

### `sessionOfActor` is public and positional on `CTGAuthOps`

The doc's Auth Flows contract table lists it as an operation, so it is public; it takes a claim array rather than an `array $input` map, so it joins `checkAttempt` / `startSession` / `renewSession` as a positional method. Spec: `sessionOfActor(array $actor): ?array`. The Auth Flows mapping count moves 23 → 24.

### The wire-type collapse is a constant map, `CTGUserbaseHTTP::WIRE_TYPES` — JC-30

`toHTTPError` already dispatches through two class constants (`AUTH_TYPES`, `MAPPING`), so the collapse is a third: `['SESSION_NOT_OWNED' => 'SESSION_NOT_FOUND']`, read once while building the map-shaped envelope as `WIRE_TYPES[$e->type] ?? $e->type`. One entry today; the scoped-holder 403 pair needs none, because `_requireOver` already throws one type with one message on both branches. Recorded in the mapping table's new **wire type** column and as a rule paragraph.

### `GROUP_NOT_FOUND` / `USER_NOT_FOUND`: the spec's "byte-identical" claim was corrected, not deleted

The old spec asserted byte-identity for that pair. Per the orchestrator ruling it now asserts identity in **status, message, and `details`**, and states that the two keep their own wire types because nothing is hidden between them. Byte-identity is now claimed for `SESSION_NOT_OWNED` / `SESSION_NOT_FOUND` alone.

### No endpoint-layer `name` validator — JC-29

The doc permits one as an *additional* check. Adding it would convert the specified 422 `INVALID_ARGUMENT` into a 400 parameter failure keyed `name` for exactly the input the doc's conformance case pins at the operation level — an observable status change, not a second line of defence. The four `name` parameters keep `CTGValidator::string()`; the rule lives in `register`, `updateProfile`, `adminCreateUser`, `adminUpdateUser` as `mb_strlen($name, 'UTF-8') > 255`. Code points, because the spec already measures length that way and `VARCHAR(255)` under utf8mb4 is 255 characters.

### The doubles' race arrangement is named `forceUnchanged()` — JC-31

The doc requires the in-memory one-time-token and used-JTI doubles to report `0` from the write while the read still shows the record unspent, and names no method. One boolean per double (`forceUnchanged(bool $on = true): static`) is enough, since each has exactly one conditional write; `static` keeps it chainable beside `throwOn`.

### `access_jti` is `CHAR(32) NULL` with a plain index, not `UNIQUE`

A jti is `bin2hex(random->bytes(16))`, the width `used_jtis.jti` already uses. NULLable because the column is unset between `insert` and `bindAccessJTI`, and because a record minted before the column existed carries none — which Session Identity reads as "cannot identify the caller" and therefore as sparing nothing. `UNIQUE` was refused: it would make a re-bind a write failure rather than a no-op and buys nothing over uniqueness that already holds by construction.

### `JSON_SEARCH`'s escape argument: the spec was wrong, the code is right

The old bound-values table bound the escape character as value 2. MySQL refuses a placeholder there — it must be a constant readable at prepare time — and the implementation writes the literal `'|'` inline. The spec now says three bound values plus one inline literal, on both statements (`users` and `user_groups`), and says why the pipe is still the right character.

### Transactions are raw statements, stated in the storage notes

`CTGDB` exposes no transaction handle and no `CTGDBConn`, so `START TRANSACTION` / `COMMIT` / `ROLLBACK` go through `execute()` with the rollback in a catch. Added as a row of Storage implementation notes naming the five multi-statement operations that use it.

### `Util\CTGPasswordHasher`'s config map is now declared

The class inventory listed the constructor's consumed keys but nothing declared the map. Engine Bindings → Password hashing now shows `init(['random' => …, 'algo'? , 'options'?])`, with `random` required (it is what `dummyHash` is built from) and the key deliberately outside the library configuration map.

### `verify` step 1 restated to match doc and code

Was "exactly 3 non-empty segments". Now: three segments, **header and payload** non-empty, signature segment untested at this step, with the doc's reason — an `alg: none` forgery must reach step 2 and be reported as `TOKEN_ALGORITHM_MISMATCH`.

### Two wording items had no spec surface to bind

The doc's MFA five-failures case (each submission outside the attempt-delay window) and the Reserved Roles fresh-deployment case (`register` → **`verifyEmail`** → `login` → `GET /me`) are conformance-case wordings. This spec states no conformance cases — Testing Posture says the doc's section is the test source of truth and that the spec "adds no cases and softens none" — so there was nothing to restate. Both are already bound in `tests/`, and the doc is the authority the suite reads.

### Release Gate 1's grep narrowed in the spec's own words

Testing Posture previously allowed `time()` hits in `Util` **and** `Storage`. With ruling 3 the allowed set is `Util` alone; `random_bytes`/`random_int`/`mt_rand` still allow both. Gate 4 now names `register` alongside `login`, audited by counting `hash` invocations.

### Not amended, deliberately

`schema/mysql.sql` itself was not touched (spec-only task); the spec's DDL block carries `access_jti` and `idx_refresh_access_jti`, and the file has to follow when the implementation batch runs. `src/Testing/CTGMemoryGroupStorage::insert` still overwrites a supplied id — the spec now states that both doubles honour one, which is a change the implementation batch owes.

---

## Applying the rulings (2026-08-23)

The six user rulings that touch code, plus the two wording items with an
implementation surface, applied to `tests/` and `src/`. Tests were
committed **red** first, per the application order the rulings state,
then one commit per ruling to green. Judgment calls follow, in the order
the rulings are numbered.

Final state: **826/826 pipelines, 3417 results, 0 failed, 0 errored, 0
aborted**, 70/70 files. The three formerly-deliberate reds are all green
as written — see "The three pre-existing reds", below.

### Session Identity is unreachable from a hand-built actor, so the fixture had to grow a way in

**Context.** Every case about "mine versus the rest" now depends on the
`jti` binding, which only `startSession` and `renewSession` write.
`CTGFixedGrants::claims()` fills `jti` with a constant
(`'000…0'`) that names no refresh record, so an actor built by
`Fixture::actor()` can never be identified — and the existing session
fixtures minted their tokens through
`token_lifecycle->issueRefreshToken`, which does not bind anything.

**Choice.** `CTGUserbaseFixture::session($world, ?$userId, $device)`
starts a session the way `login` starts one — through
`$world['auth']->startSession(...)` — and returns
`{state, actor, token, jti, record}`, where `actor` is the claim array
that access token actually carries, verified through the world's own
`CTGJWTService`. `Fixture::sessions($world, $count)` mints several a
second apart, each from its own device, and leaves the clock at
`NOW + 10`.

**Why.** A case that hands an operation `session()['actor']` is handing
it exactly what an endpoint would hand it, which is the only way the
binding is exercised at all. And the *absence* of a binding is not lost:
`Fixture::actor()` is now precisely the "caller cannot be identified"
arrangement, so the doc's three null cases (`changePassword`,
`listSessions`, `revokeOtherSessions`) are written with the fixture
helper that already existed.

### `Fixture::sessions()` replaced `issueRefreshToken` in two files, but not in a third

`CTGSessionManagementTest`'s `$smWorld` and the Password Change identity
cases moved onto `Fixture::sessions()`. `CTGPasswordChangeTest`'s
`$pcWorld` did **not**: its three remaining pipelines assert
"nothing was mailed", and `startSession` dispatches `NEW_DEVICE_LOGIN` on
a novel device. Those pipelines are about the credential check and the
policy check, not about session identity, so they keep the cheaper
fixture and the assertion stays exact.

### The verifyMFA race case submits ONCE

**Context.** The doc's case is "the same arrangement reached through
`verifyMFA` … rejected, `MFA_TOKEN_CONSUMED`, no session is started". The
first draft called `verifyMFA` twice — once to capture the return value,
once to capture the error type.

**Choice.** One submission, with the error object and the (never
assigned) return value both captured from it.

**Why.** The first submission verifies the TOTP code before reaching
`claimJTI`, and verifying advances `totp_last_step`. A second submission
with the same code is therefore `TOTP_CODE_REPLAYED` — a true answer to a
different question. The case is about one call, and it is now written as
one call.

### `adminCreateUser` holds the validated display name in `$displayName`

`foreach ($roles as $name)` sits between the `name` validation and the
record assembly, so a `$name` local was silently overwritten with the
last delegated role and every created user came out named `user`. Caught
by the new 255-boundary case, which asserted the stored length. The
variable is `$displayName`, with a comment saying why.

### `CTGMemoryGroupStorage` mints on absent / NULL / `''`, and **not** on `0`

**Context.** The spec says the doubles keep "a non-empty `id` present on
the record" and mint "only when the key is absent or empty". Under PHP's
own notion of empty, `0` is empty.

**Choice.** The double mints when the key is absent, `null`, or the empty
string. A supplied `0` is kept, and the counter is advanced past any
supplied id so a later storage-assigned one cannot collide.

**Why.** The `effectiveRoles([], [0])` conformance case exists precisely
to establish that zero is an ordinary identifier and not a sentinel, and
it is the case this amendment was flagged for. Treating `0` as empty
would have kept the group-at-zero fixture unconstructible and left the
anonymous `GroupStorage` in `CTGPermissionResolutionTest` in place —
which is the thing the ruling asked to remove.

### `tests/run.php` takes an optional filename filter

**Context.** The runner globbed every file, and the suite takes minutes;
iterating on one conformance file meant running all seventy.

**Choice.** `$argv[1]`, when present, restricts the glob to files whose
basename contains it. With no argument the behaviour is byte-for-byte
what it was.

**Why.** It diverges from "api-server's copy, verbatim" (see "## Tests"),
which is a real cost. It is taken because the alternative — a
throwaway runner living outside version control — is a file that has to
be rewritten from memory every time, and because the added branch cannot
affect a full run. Flagged for the spec owner: if the provenance rule is
absolute, this is the one line to revert.

### Storage tests: the refresh record's key count moved from eleven to twelve

`CTGStagingRefreshTokenStorageTest` asserts the Data Shapes key order
exactly. `access_jti` sits after `parent_id` and before `user_agent`, in
the schema's own column order, so `$rtKeys` and the assertion label both
moved to twelve.

### `findByAccessJTI` is asserted to ignore liveness, deliberately

The doc says the read "searches the whole table" and leaves ownership to
the caller. A staging pipeline binds a jti, revokes the record, and
asserts the read still returns it. Without that case an implementation
could add `AND revoked_at IS NULL` and pass everything else — and would
then silently spare nothing for a caller whose chain had been revoked and
reissued, which is a behaviour change disguised as an optimisation.

### The three pre-existing reds

All three are green as written; none was weakened.

1. **`SESSION_NOT_OWNED` byte-identical to `SESSION_NOT_FOUND`** — green
   under ruling 5's `WIRE_TYPES`. The pipeline gained two asserts: that
   the envelope reports `SESSION_NOT_FOUND`, and that the thrown error
   still carries `SESSION_NOT_OWNED` for internal consumers.
2. **`GROUP_NOT_FOUND` byte-identical to `USER_NOT_FOUND`** — rewritten
   per the orchestrator ruling to assert identity in **status, message
   and `details`**, plus that each keeps its own wire type and that the
   two are therefore *not* byte-identical. Nothing is hidden between
   them, so the collapse does not apply.
3. **`/me/password` … the caller's session still refreshes** — green
   under ruling 6, and rewritten to the doc's amended wording: three
   logins, the change carrying only the first login's bearer token, no
   `Set-Cookie` on the response, that session's refresh 200 and the other
   two 401.

### Release gates, re-run

- **Gate 1** — `grep -rn '\btime()' src/` returns two hits, both in
  `src/Util/CTGSystemClock.php`, plus one comment in
  `CTGUserbaseHTTP` saying not to. `CTG\Userbase\Storage` returns
  nothing, fallbacks included. `random_bytes` / `random_int` /
  `mt_rand` hit only `src/Util/CTGSystemRandom.php`.
- **Gate 4** — ten `_hasher->` call sites. `login` verifies on both
  branches (`dummyHash` on the no-user branch); `register` hashes once on
  the fresh branch and once, discarded, on the collision branches. Both
  audited by counting invocations.
- **Gate 9** — `scoped_permissions` is read in
  `hasPermissionInAnyForm`, `hasPermissionOver`, `mayGrant`'s scoped
  branch, and the two filtered listings (`adminListUsers`,
  `listGroups`). `hasPermission` reads `permissions` and nothing else.
- **Gate 10** — the authority-moving writes are unchanged by this batch.
  `adminCreateUser`'s `roles` is downstream of its `mayDelegateRole`
  loop, the membership write is downstream of `mayDelegateGroup`, and
  the two exemptions (`register`, `bootstrapAdmin`) still assign a
  role fixed in code and no group.
- **Mechanical checks** — the eager-evaluation grep
  (`grep -n 'CTGTestPredicates::[a-zA-Z]*(\[\?\$state' tests/*.php`)
  returns nothing, and no pipeline carries a duplicate stage or assert
  label. Both were run before every commit; the grep caught one new
  assertion in `CTGStagingRefreshTokenStorageTest` and it was rewritten
  to compare inside the closure.

### Live-curl sanity for `/me/email/confirm`

`php -l` clean for all 28 files under `public/` and for `bootstrap.php`.
Against the staging Apache container, with the seven `USERBASE_*` values
supplied through a temporary `SetEnv` conf (removed afterwards) and a
user, a live refresh record and an `email_change` token seeded straight
into MySQL:

- `POST /me/email/confirm.php` with an unknown token → **422**,
  `{"type":"VERIFICATION_TOKEN_INVALID","message":"Invalid or expired token"}`
  — a real round trip through all nine storages, each now constructed
  with the required clock.
- `POST /me/email/confirm.php` with the seeded token, **carrying no
  cookie** → **200**, the profile under the new address, and
  `Set-Cookie: refresh_token=; Max-Age=0; Path=/auth/refresh; Secure; HttpOnly; SameSite=Strict`.
- `POST /auth/logout.php` emits that header **byte for byte**.
- The seeded refresh record carried `revoked_at` afterwards:
  `confirmEmailChange` spared nothing, in a real request.

---

## Re-review (2026-08-23)

Independent review of the six ruling commits (`833b56f..296d56e`, `src/`
`public/` `bootstrap.php` `schema/`) against `docs/spec.md` revision
2026-08-23 and design doc `7d273cf`. Reading plus throwaway probes run
against the staging container — real MySQL, real storages, including two
overlapping PDO transactions on separate connections. The probes were
deleted afterwards and the database left empty.

**Verdict: one defect, cosmetic; three test gaps, filled. The ruling
surfaces are correct and, where they fail, they fail closed.**

### What the probes established

**Session identity.** `sessionOfActor` checks the owner, not only the
`jti`: an actor whose `sub` is one account and whose `jti` names a
refresh record belonging to another resolves to `null`, so
`revokeOtherSessions` spares nothing of the caller's own and leaves the
other account's session untouched. Rotation binds the successor and does
**not** unbind the predecessor, which is safe in every direction: a
replayed pre-rotation access token resolves the *revoked* predecessor, so
every consumer spares a dead record and therefore spares nothing live.
`changePassword` with an unbindable `jti` revokes everything and returns
`password_changed` — it does not throw, which is the specified answer.
`access_jti` is a plain index (`Non_unique = 1`): two records can carry
one value, a re-bind is an ordinary UPDATE, and no write can fail on it.
`revokeSession` still checks `user_id` against `actor.sub` and still
throws `SESSION_NOT_OWNED`.

**Conditional writes.** Sequentially, `markUsed` and `markConsumed`
return 1 then 0, and 0 for an id or jti naming nothing; the winner's
timestamp survives. Under two overlapping transactions on two
connections, the second `UPDATE … AND <col> IS NULL` **blocked for the
2.01s the first held the row and then returned 0** — no deadlock, no
double success, and the committed timestamp is the first caller's. Both
tables. `forceUnchanged()` exists only on the two doubles in
`CTG\Userbase\Testing`; it is on no interface and no MySQL binding, so it
cannot be reached from a production wiring.

**Wire-type collapse.** Driving every one of the 44 `MAPPING` keys
through `toHTTPError`, exactly one envelope type differs from its
internal type: `SESSION_NOT_OWNED → SESSION_NOT_FOUND`. The two
envelopes are byte-identical, the thrown error still carries
`SESSION_NOT_OWNED`, no collapse target is itself a collapse key, and
with `expose_error_details` true the envelope — `details` included —
never contains the string `SESSION_NOT_OWNED`. `failure()` applies the
map, since it emits `$envelope['type']`.

**register parity.** On all four branches — fresh, pending resend, active
collision, locked collision — the bound hasher records exactly **one**
`hash` invocation, and on the three collision branches the existing user
row is byte-identical before and after.

**`name` at 255.** Accepted at 255 and rejected at 256 through all four
writers; `null` still clears where the doc allows it; the 422 the mapping
promises is what comes out. Measured in code points: 255 four-octet
characters are accepted and stored, and a 128-grapheme string of 256 code
points is rejected. Against the real column, that name reads back as
`CHAR_LENGTH` 255 / `OCTET_LENGTH` 1020 — the column counts characters,
so the rule counting characters is the one that tracks it.

**Storage clock.** `grep -rn '\btime()' src/Storage/` is empty, as are
`microtime`, `date(` and `new DateTime`; the only `time()` in `src/` is
`CTGSystemClock`. `bootstrap.php` constructs one `CTGSystemClock` and
passes that same instance to all nine storages and to all five services.

**Spec conformance.** The four amended statement texts match the spec's
storage-notes table verbatim; `sessionOfActor` matches the spec's code
block line for line; the 28 producer class names in the spec's route
table are exactly the 28 endpoint classes on disk and the 28 files under
`public/`.

### The one defect, fixed

**`bootstrap.php` passed `clock` to `CTGPasswordHasher::init`.** Ruling 3
binds the clock to the nine **storages**; `CTGPasswordHasher`'s declared
construction shape is `{random, algo?, options?}` and it reads no clock.
The key was silently ignored, so nothing misbehaved — but the line
declares a dependency the class does not have, and the spec's Engine
Bindings section now states that map explicitly. Removed, with a comment
saying why the hasher is not on the storage list.

### Three test gaps, filled — 826 → 830 pipelines

1. **`sessionOfActor`'s ownership check had no case.** Every existing
   case exercised a `jti` that names the caller's own record or names
   nothing; deleting the `user_id` comparison would have left the suite
   green. `CTGSessionManagementTest` now presents one user's claims
   carrying another user's session `jti` and asserts the resolve is
   `null`, that the `jti` nonetheless names a real record (so the `null`
   is the ownership check and not a missing binding), that the caller
   loses all three of their own sessions, and that the other account's is
   untouched.
2. **The stale-binding consequence had no case.** `CTGSessionStartRenewalTest`
   pins that `findByAccessJTI` on a pre-rotation `jti` no longer names
   the live record, but nothing pinned what an operation then does.
   `CTGSessionManagementTest` now rotates one chain and presents the
   pre-rotation access token to `revokeOtherSessions`: the stale `jti`
   still resolves, the record it resolves is the revoked predecessor, and
   nothing is left active.
3. **The name rule had no multibyte case.** All four writers were pinned
   at 255 and 256 *ASCII* characters, so `strlen` in place of `mb_strlen`
   would have passed every one. `CTGProfileTest` now uses 255 and 256
   four-octet characters, asserting 255 code points and 1020 octets
   stored, and `CTGStagingUserStorageTest` pins the same value through the
   real `VARCHAR(255)` column — which is what ties the operation's unit of
   measure to the column's.

### Logged, not fixed

- **Doc/spec:** the "wire type" rule is applied to one pair, but the same
  shape — a deliberately uniform client message with a discriminating
  `type` — exists in two other families the doc assigns "the error's own
  type": the 422 token family (`RESET_TOKEN_UNKNOWN` /
  `RESET_TOKEN_EXPIRED` / `RESET_TOKEN_USED` / `VERIFICATION_TOKEN_*`)
  and the 403 code family (`TOTP_CODE_INVALID` / `TOTP_CODE_REPLAYED` /
  `RECOVERY_CODE_INVALID` / `RECOVERY_CODE_ALREADY_USED`). In both, the
  `type` tells a caller whether the value it presented was *real but
  spent* rather than merely wrong. The doc is internally consistent —
  it says the generic message exists so the mapping "never becomes an
  oracle for anything the error type does not already reveal", which
  concedes the type as the authority — and both oracles are behind an
  unguessable 32-octet token or a known-valid TOTP code, so the exposure
  is small. Raised for the spec owner as a question, not filed as a bug.
- **Spec precision:** the Session Identity table's "with a record: the
  caller's chain survives" row is true for a live binding and misleading
  for a stale one, where the record resolved is a revoked predecessor and
  nothing live is spared. The behaviour is correct and fail-closed; the
  sentence describes only the common case. Worth a clause.
- **Not a defect:** `findByAccessJTI` is `… LIMIT 1` with no `ORDER BY`,
  and the memory double returns the first match in insertion order. The
  two could disagree only if one `jti` were bound to two records, which
  no library caller can arrange — `bindAccessJTI` is called once per
  record, from the only two operations that issue an access token.
- **Not a regression:** `requireName` casts with `(string)`, so a
  non-string `name` reaching the core directly is coerced rather than
  rejected. `updateProfile` and `adminUpdateUser` did the same before
  this batch; `register` did not (it stored the raw value), so the batch
  made the four writers consistent rather than introducing the cast. The
  endpoint layer bounds the type with `CTGValidator::string()`.

### Final state

**830/830 pipelines, 3440 results, 0 failed, 0 errored, 0 aborted,
70/70 files**, via `cd staging && make test`. The mechanical checks were
re-run: the eager-evaluation grep returns nothing, and no pipeline
carries a duplicate stage or assert label.

Ready to hand back. api-server 2.1 (ruling 7) can proceed.

---

# Rebind to api-server 2.1 (2026-08-23)

Ruling 7's follow-on, applied. `ctg-php-api-server` 2.1.0 (tag `2.1.0`,
commit `0c6a082`) added `CTGServerError::unauthenticated($message,
$headers)` and the **string result form** it alone produces, read back
through `isStringResult()`. That is the one thing the 2.0 binding was
still working around, and it removes the whole
returned-`CTGResponse::initRaw()` arrangement recorded above under
`## Spec rebind to api-server 2.0`.

**Result:** `CTGUserbaseHTTP::failure()` throws for every failure shape,
its return type is `never`, and the package contains no `initRaw` call.
The emitted bytes did not change — verified twice, once through the
suite's seam-capturing server and once against a live staging deployment
(below).

### The vendored copy is not a tracked artifact, and there was no constraint to bump

**Context.** Step 1 of the brief asked for a re-copy of the library into
`lib/ctg-php-api-server` and a `composer.json` constraint bump to `^2.1`.

**Choice.** The copy was refreshed (`rsync -a --delete`, excluding
`.git`, `vendor`, `staging`, `lib`, `.claude`) and it changed nothing
git can see: `lib/` is in `.gitignore`, and `composer.json` carries **no
`ctg/php-api-server` require entry at all** — the library is reached
through the PSR-4 map (`"CTG\\APIServer\\": "lib/ctg-php-api-server/src/"`),
not through composer resolution. So the only place a constraint exists
is the spec's Dependencies table, and that is where `^2.0` → `^2.1`
happened, alongside the tag and commit pin.

**Why it matters.** There is no first commit in this batch, and that is
not an omission. The suite was run against the refreshed copy **before**
any code or spec change and came back **830/830, 3440 results, 0 failed,
0 errored** — which is the confirmation the brief asked for that 2.1.0
is additive over 2.0.0 for this consumer.

### `failure()` returns `never`, not `CTGResponse`

**Context.** Once both envelope shapes throw, the declared return type
is a free choice: `never`, or the old `CTGResponse` kept as a lie for
the 41 `return $http->failure($e);` call sites.

**Choice.** `never`. The 41 call sites are unchanged — `return` in front
of a `never` call is valid PHP and the expression never completes, so the
enclosing closure's `: CTGResponse` is never violated.

**Why.** `never` is the honest signature and PHP enforces it against the
body: a future edit that adds a non-throwing path is a compile error
rather than a silently returned `null`. Keeping `CTGResponse` would have
made the type a comment. The `return` keyword stays at the call sites
because removing it from 41 catch blocks would break the visual symmetry
with `return $http->success(...)` for no behavioral gain, and the spec
now names it as dead syntax so nobody reads it as a live path.

### `toHTTPError` is untouched, and the branch is on shape rather than status

**Context.** The brief's phrasing ("`toHTTPError` produces
`CTGServerError`") could be read as moving the mapping itself onto the
api-server type.

**Choice.** It was not moved. `toHTTPError` still returns
`{status, envelope}` with the envelope a `STRING` for the thirteen
authentication types and a `MAP` for everything else. `failure()` reads
that and throws.

**Why.** `toHTTPError` is the **design doc's** function, asserted
directly by conformance cases in both `expose` settings; changing its
return type would be a design-doc deviation to achieve nothing the
emission boundary cannot do. The branch inside `failure()` is
`!is_array($envelope)` and not `$status === 401`, because the shape is
what the decision is about — and the two cannot disagree anyway, since
the mapping's status for that family is 401 and `unauthenticated()`
hard-codes 401.

### The `Content-Type` filter was deleted rather than kept as belt-and-braces

**Context.** The 2.0 `failure()` stripped any caller-supplied
`Content-Type` out of `$headers` before handing the map to `initRaw`.

**Choice.** Deleted.

**Why.** It existed for one reason: `initRaw` defines no content type, so
`content-type` never entered the lifecycle's `_automaticHeaders` and a
caller's value would have won. On the thrown path `_sendFailure` emits
the type and records the name, so a colliding header is skipped by
api-server's own unified collision rule. Keeping the filter would have
duplicated a rule the library it delegates to already enforces, in the
one place a reader would then have to check twice.

### No existing pipeline asserted the mechanism, so none had to change

**Context.** Step 3 asked for the pipelines that asserted the
returned-`initRaw` mechanics to be rewritten against the thrown form.

**Finding.** There were none. `grep -rn initRaw tests/` returns nothing,
and no test calls `failure()` at all. Every endpoint case reads the
response back through `CTGUserbaseTestServer`'s `_sendStatus` /
`_sendHeader` / `_appendHeader` / `_sendBody` overrides — it asserts the
wire, not how the wire was produced. That is why all 830 pre-existing
pipelines passed the rebind unchanged, and it is the strongest available
statement that the bytes are the same.

**Added instead:** four pipelines in `tests/CTGEndpointMappingTest.php`
at the emission boundary — the 401 family throws a `CTGServerError` whose
`isStringResult()` is true and whose `toResult()` is the message under
either exposure setting; all thirteen authentication types and no others
carry that form, and every string-form error is a 401 while no map-form
one is; a map-shaped failure still throws the map with the
present-or-absent `details` rule intact; and the clearing `Set-Cookie`
rides the thrown error's header map.

### Live wire-byte confirmation

The staging container was wired with a full deployment environment (a
local `staging/docker-compose.override.yml`, since removed) and the
`/auth/refresh` chain driven for real: bootstrap an admin, log in, rotate
the refresh cookie, replay the parent. The three-request chain was run
**twice** — once with `src/Endpoints/CTGUserbaseHTTP.php` checked out at
the pre-rebind commit and once at the rebind commit — and the responses
diffed with only `Date` and `X-Powered-By` filtered out. **Identical**,
header order and `Content-Length` included:

```
HTTP/1.1 401 Unauthorized
Access-Control-Allow-Origin: https://app.example.com
Vary: Origin
Access-Control-Allow-Credentials: true
Set-Cookie: refresh_token=; Max-Age=0; Path=/auth/refresh; Secure; HttpOnly; SameSite=Strict
Content-Length: 57
Content-Type: application/json; charset=utf-8

{"success":false,"result":"Authorization token required"}
```

`/auth/refresh` with no cookie emits the same 57 bytes without the
`Set-Cookie` line, and `GET /me` with no bearer token — the lifecycle's
own step-6 401, which 2.1 rebuilt on the same factory — emits the same
body. One envelope, one definition, three producers, as the spec now
says. A map-shaped failure was checked in the same session and is
unchanged: `GET /admin/user?id=<absent>` answers 404
`{"success":false,"result":{"type":"USER_NOT_FOUND","message":"Resource not found"}}`.

**Note for whoever runs staging next:** the MySQL volume now holds a
bootstrapped admin (`admin@example.com`) from that exercise. The suite is
unaffected — it was re-run afterwards and is green — but a fresh
`make reset` is the way to clear it.

### Final state

**834/834 pipelines, 3464 results, 0 failed, 0 errored, 0 aborted,
70/70 files**, via `cd staging && make test` — the 830 that existed
before the rebind, all passing unchanged, plus the four added here.

## Endpoint folder layout (2026-08-23, user-directed)

`src/Endpoints/` reorganized into lowercase route folders mirroring `public/` (auth/, auth/mfa/, mfa/, password/, me/, me/email/, admin/, admin/group/); support classes stay at the root. Class names and the flat `CTG\Userbase\Endpoints` namespace are UNCHANGED (user's call: folders are organizational, names align with routes as lowercase). Mechanism: composer `classmap` entry for `src/Endpoints/` (PSR-4 would force namespace segments to match folder case). Consequence: adding an endpoint file requires `composer dump-autoload` (staging: `make composer CMD="dump-autoload"`). Suite re-run: 834/834. Convention applies to future endpoint layers (demo app).

## Documentation pass (2026-08-23)

Written against HEAD `9fd1f06` (suite 834/834), to
`/home/mastergray/aleph-null-media/prompts/ctg-documentation-style-guide.md`:
`README.md` rewritten to the house form, thirteen class docs plus
`Storage.md`, `Testing.md` and `Endpoints.md` under `docs/`, and four
guides under `docs/guides/`. Docs only — `src/`, `tests/`,
`composer.json` and `schema/` untouched.

**No src-vs-spec discrepancy was found.** Every signature, config key,
class name, folder path, error type and status code documented was
grep-verified against `src/` first and cross-read against `docs/spec.md`.
The spec is current with the endpoint folder reorganization (its
Endpoints section already describes the lowercase route folders and the
classmap), the error table, the wire-type collapse, `failure(): never`,
and the storage construction shape. The only stale artifact was the
**old README**, which still claimed api-server 2.0.0 and
"788/791 pipelines, 3 reds" — both superseded by the 2.1 rebind recorded
above — and it was rewritten rather than patched.

Two documented examples were executed rather than asserted:

- The README's first two examples (all-fakes wiring, register → verify →
  login, then verify + `hasPermission`) were extracted and run in the
  staging web container. They produce exactly the documented values:
  `['mfa_required','user','state']`, `mfa_required` false,
  `hasPermission(profile:read)` true, `hasPermission(users:delete)`
  false.
- `docs/guides/testing-your-app.md`'s `AppFixture` and its worked
  `SignUpTest` pipeline were extracted verbatim, run through
  `tests/run.php`, and are **10/10 green**. The extraction caught one
  real defect while drafting — the fixture's `type()` helper needed a
  `use CTG\Userbase\CTGUserbaseError;` the import list did not carry —
  which was fixed in the guide before it shipped.

Scratch files used for those two runs were deleted; nothing was added
under `tests/`.

**Style-guide note.** The guide's "Examples ... start with the simplest
possible usage" is bent in the README: this library's simplest usage is
still a twenty-binding wiring, because `CTGAuthOps` validates every
contract and service eagerly at construction and there is no partial
form. The first example is therefore long. It is shown against the
shipped doubles rather than MySQL so that it is copy-pasteable and needs
no database, and the deployment form is deferred to
`docs/guides/setup.md`.
