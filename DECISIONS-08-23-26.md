# Decisions — 2026-08-23

Judgment calls made carrying design-doc amendments into this repository.
Each entry is context, choice, why.

**Predecessor.** The previous decisions log, covering the api-server 2.0
rebind and the 2026-08-22 work, was archived to
`archive/DECISIONS-08-22-26.md` (local only — `archive/` is gitignored,
and the file is retained in this repository's history). Nothing in it is
reversed here; this file starts a new log rather than continuing that
one.

---

## Path=/auth (2026-08-23)

Carrying amendments 9–12 of `design-docs/userbase-design-doc.md` commit
`85ddb8f` — the refresh cookie's `Path`, the `SameSite=Strict`
cross-origin consequence, the content-type rejection's named shape, and
the authentication-failure naming — into the tests, the code, the spec
and the guides.

### The path change is one constant, because the byte-match rule was already followed

**Context.** The amendment moves the refresh cookie's `Path` from
`/auth/refresh` to `/auth`. The brief anticipated "one site if the
byte-match rule was followed."

**Choice.** One site: `CTGUserbaseCookie::PATH`. No other code states a
path, and `clearRefreshCookie` is `refreshCookie('', 0)`, so the setting
and clearing directives moved together and stayed byte-matched with no
second edit.

**Why.** The clearing directive is not a separate construction. Every
"the clearing directive matches the setting directive" assertion in the
suite — `CTGEndpointCookieTest`, `CTGEndpointAuthTest`'s logout case,
`CTGEndpointProfileTest`'s byte-identity case — passed unchanged after
the constant moved, which is the evidence that the rule held.

### The new conformance case lives in `CTGEndpointAuthTest`, not `CTGEndpointCookieTest`

**Context.** The doc's new case says: *take the `Set-Cookie` directive
from a successful `/auth/login`* and apply the browser's path-matching
rule to it. `CTGEndpointCookieTest` is where the cookie cases live, but
it is all-fakes over `CTGUserbaseCookie` and `CTGRequest` and performs no
login.

**Choice.** The path-coverage pipeline is in `CTGEndpointAuthTest`, in
the `COOKIE BEHAVIOR — LOGIN` block, taking its subject from the same
`$auLogin` helper the neighbouring login cases use.
`CTGEndpointCookieTest`'s `refreshCookie` pipeline keeps the direct
`Path` assertion the doc's own `refreshCookie(token, 60)` bullet now
carries ("whose path component is exactly `/auth`").

**Why.** The doc names the login response as the source, and a case that
asserts on a directive `CTGUserbaseCookie` produced in isolation would
not catch a producer that emitted some other directive. Both halves the
doc asks for are therefore bound: the constant's value, where the
constant is the subject, and the served response's value, where the
endpoint is.

### The path-matching rule is implemented in the test rather than asserted as a string

**Context.** The case's second half is "attached to `/auth/refresh` and
`/auth/logout`, and to no path outside `/auth`." A string comparison
against `'/auth'` does not state that.

**Choice.** A ten-line closure implementing RFC 6265 §5.1.4 path-match —
equal, or a prefix ending at a segment boundary — and assertions running
it over the two reader paths, over six paths outside `/auth` (`/me`,
`/me/password`, `/me/sessions`, `/me/email/confirm`, `/password/reset`,
`/admin/users`), and over `/authorize`.

**Why.** The doc's case is about what a browser does with the directive,
not about what the directive says. Asserting `Path === '/auth'` alone
would pass for a rule that was never checked. `/authorize` is included
because it is the one case a naive string-prefix implementation gets
wrong, and it is squarely inside the doc's "no path outside `/auth`."

### A revocation-through-the-seams case was added; the existing logout case did not cover it

**Context.** The brief asked to confirm the revocation branch is
exercised by an endpoint pipeline that supplies the cookie, and to add
one if not.

**Choice.** Added. The pre-existing `POST /auth/logout` case supplies the
cookie but asserts only status, body, and the clearing directive's shape.
The new pipeline logs in, logs out with the cookie, and then asserts the
storage seam recorded exactly one `revoke`, that nothing is left live for
the user, and that presenting the same cookie to `/auth/refresh`
afterwards answers 401.

**Why.** This is the branch the amendment exists for. Before the change a
conforming browser never reached it, so nothing in the suite proved it
worked end to end through the endpoint — only the operation-level test in
`CTGRefreshLogoutTest` did, which calls `logout()` directly and cannot
see the cookie seam.

### The spec carries amendment 10 even though the brief did not name it

**Context.** The brief's spec instructions covered the path, the pin, the
reasoning sites, and the two naming items. Amendment 10 — a cross-origin
client cannot refresh under `SameSite=Strict`, and a configurable
`SameSite` is a **rejection**, not a deferral — reaches the same section.

**Choice.** Added as a bullet in the spec's Cookie handling section, and
as a paragraph in `docs/guides/setup.md`'s CORS section.

**Why.** The spec's own header says it carries the pinned commit's
amendments "into every section of this spec they reach," so leaving 10
out would have made the header false. The setup guide is where the
consequence is operationally load-bearing: that section already explains
why `USERBASE_CORS_ORIGINS` cannot be `*`, and a reader could reasonably
conclude from it that naming a cross-origin client there buys them
renewal. It does not, and nothing at the client can change that.

### O3: the content-type rejection already named the operation-failure shape — no change

**Context.** Amendment 11 asks that the 400 content-type rejection name
its shape.

**Choice.** No spec change. `docs/spec.md` → *JSON-only bodies* already
reads "which is the doc's operation-failure shape, produced before any
parameter is read and before the handler runs," and
`CTGEndpointAuthTest`'s non-JSON-body case already asserts the
`{type, message}` map and asserts that no parameter key is present.

**Why.** The amendment codifies in the doc what this binding had already
decided; there was nothing to correct.

### O4: "authorization failure" appeared twice, both in the spec

**Context.** Amendment 12 makes *authentication failure* the one name for
the plain-string 401 shape.

**Choice.** Both sites renamed (`docs/spec.md` — the `failure()`
discussion and the `toHTTPError` code comment). No occurrence existed in
`src/`, `tests/`, `README.md`, or the guides; the tests already called it
"the authentication failure envelope."

**Why.** 403 owns the word "authorization" in the doc's vocabulary, and
the two spec sites were the only places this repository still used the
old name for the 401 shape.

### Live verification

**Context.** The suite asserts the header bytes; the brief asked for a
live curl if quick.

**Choice.** Run against the staging stack, and recorded here because it
required two environment changes that outlive it.

- `POST /auth/login.php` →
  `Set-Cookie: refresh_token=<64 hex>; Max-Age=1209600; Path=/auth; Secure; HttpOnly; SameSite=Strict`
- `POST /auth/logout.php` carrying that cookie → 200
  `{"success":true,"result":{"status":"logged_out"}}`, the clearing
  directive with the identical `Path=/auth`, and the `refresh_tokens` row
  moving from `revoked_at NULL` to a timestamp
- `POST /auth/refresh.php` with the same cookie afterwards → 401
  `{"success":false,"result":"Authorization token required"}`

**Why it needed setup, and what changed.** The staging stack had never
wired the deployment environment `bootstrap.php` requires, so the HTTP
entry points were failing at wiring time before any of this. The env was
supplied through a **container-local** Apache conf file (never written to
this repository) and **removed afterwards**, leaving the container as
found. Two changes to the staging database do persist: `user@example.com`
now has a known password hash, and `login_attempts` was emptied. Neither
is read by the test suite, which is all-fakes.
