# Endpoints

`CTG\Userbase\Endpoints`

The HTTP surface, bound to `ctg-php-api-server` 2.1. Three support
classes and twenty-eight producers. Nothing here writes output: every
result is a `CTGResponse` or a thrown `CTGServerError`, and the server's
lifecycle emits it.

The namespace is **flat** — every class below is
`CTG\Userbase\Endpoints\…` — but the producer files are filed in
lowercase route folders mirroring `public/`. The folders are
organizational; they are carried by a composer `classmap` entry rather
than PSR-4, because PSR-4 would force the namespace segments to match the
folder case. **Adding an endpoint file requires `composer dump-autoload`.**

---

# CTGUserbaseHTTP

The endpoint layer's one stateful citizen: the operations, the server
config every entry point builds from, and the error-to-HTTP mapping.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| AUTH_MESSAGE | `'Authorization token required'` | The plain-STRING 401 envelope |
| AUTH_TYPES | thirteen type names | The ten `TOKEN_*` types plus `REFRESH_TOKEN_UNKNOWN`, `REFRESH_TOKEN_EXPIRED`, `REFRESH_TOKEN_REUSED` — every one becomes the same opaque 401 |
| WIRE_TYPES | `['SESSION_NOT_OWNED' => 'SESSION_NOT_FOUND']` | The wire-type collapse |
| MAPPING | type => `[status, ?message]` | The error-to-HTTP mapping, verbatim from the design doc. A `NULL` message means the error's own `msg` is the client message; a type absent from the map is a programming error and maps to 500 `Internal error` |
| ACCEPTED_CONTENT_TYPES | `['application/json']` | The one media type a request body may carry, forced over whatever the deployment passed |

`MAPPING` groups as: **403** for the twelve authorization and credential
refusals, **404** with `Resource not found` for the six not-found types,
**409** for the eleven conflicts — four of which report the type name
itself as the client message — **422** for the five token-validity types
and the five whose message is the error's own `msg`, and **500** for
`SIGNING_KEY_INVALID`.

### The wire-type collapse

`SESSION_NOT_OWNED` is mapped to 404 precisely so a caller cannot tell a
session belonging to someone else from one that does not exist — and a
`type` of `SESSION_NOT_OWNED` in the envelope would tell them exactly
that, in the same response, for free. `WIRE_TYPES` is the **only** place
the collapse happens: operations still throw the precise type,
application code catching a core error still sees it, and server-side
logs still record it. The collapse is at the emission boundary and
nowhere earlier.

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _auth | ctgAuthOps | The account-holder operations |
| _admin | ctgAdminOps | The administrator operations |
| _jwt | ctgJWTService | Behind `verifier()` |
| _clock | clock | The endpoint layer's only time source — never `time()` |
| _exposeErrorDetails | BOOL | Whether a typed error's `details` map reaches the wire |

## Methods

### CONSTRUCTOR :: {auth_operations:ctgAuthOps, admin_operations:ctgAdminOps, jwt:ctgJWTService, clock:clock, expose_error_details:BOOL} -> ctgUserbaseHTTP

Validates eagerly; every violation is `INVALID_ARGUMENT` at construction.
`expose_error_details` defaults to `false` and must be a real boolean.

```php
$http = new CTGUserbaseHTTP([
    'auth_operations'      => $auth,
    'admin_operations'     => $admin,
    'jwt'                  => $jwt,
    'clock'                => $clock,
    'expose_error_details' => false,
]);
```

### ctgUserbaseHTTP.auth :: VOID -> ctgAuthOps

The bound account-holder operations. Every producer reaches its operation
through this.

```php
$http->auth()->getProfile(['actor' => $request->claims()]);
```

### ctgUserbaseHTTP.admin :: VOID -> ctgAdminOps

The bound administrator operations.

```php
$http->admin()->listRoles(['actor' => $request->claims()]);
```

### ctgUserbaseHTTP.now :: VOID -> INT

Current time from the bound `Clock`. It exists so a producer computing a
cookie's `Max-Age` from an absolute expiry never reaches for `time()`.

```php
$maxAge = $result['state']['refresh_expires_at'] - $http->now();
```

### ctgUserbaseHTTP.toHTTPError :: ctgUserbaseError, ?BOOL -> {status:INT, envelope:ARRAY|STRING}

Pure mapping, no side effects. The envelope is the plain **string** for
the thirteen authentication types and a **map** for everything else. The
map's `type` is `WIRE_TYPES[$e->type] ?? $e->type`; `details` is present
only when the error carries data **and** exposure resolves true — never
as a `NULL`. A `NULL` `$expose` falls back to the instance's setting.

```php
$http->toHTTPError(new CTGUserbaseError('SESSION_NOT_OWNED'));
// ['status' => 404, 'envelope' => ['type' => 'SESSION_NOT_FOUND', 'message' => 'Resource not found']]
```

### ctgUserbaseHTTP.verifier :: STRING -> (STRING -> ARRAY)

Builds the `onAuth` verifier for one required scope. It returns the claim
array on success and **throws** otherwise; api-server turns a throw and a
non-array return into the same 401.

```php
$verify = $http->verifier('mfa_pending');
```

### ctgUserbaseHTTP.buildServerConfig :: ARRAY, STRING -> ARRAY

The `CTGAPIServer` config map an entry-point file hands
`CTGAPIServer::init`. The deployment supplies the two values this library
does not own — `cors` and `max_body_size` — and this method supplies the
other three: `expose_error_details`, `acceptedContentTypes` forced to
`ACCEPTED_CONTENT_TYPES`, and `onAuth`. It is the one place the JSON-only
posture is written, so no entry point repeats it and none can widen it.
Every entry point gets a verifier, public ones included; it is invoked
only for a method carrying `['auth' => true]`. `$requiredScope` defaults
to `full` and `/auth/mfa/verify` is the one path that passes
`mfa_pending`.

```php
CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([CTGUserbaseMe::GET($http), CTGUserbaseMe::PATCH($http)])
    ->run();
```

### ctgUserbaseHTTP.success :: MIXED, INT, ARRAY&lt;STRING,STRING|[STRING]&gt; -> ctgResponse

A JSON success envelope — `{"success":true,"result":…}` — at the given
status, with optional headers. Passing a list as a header value emits
that header repeatedly, which is how a response carries more than one
`Set-Cookie`.

```php
return $http->success($profile, 201);
```

### ctgUserbaseHTTP.noContent :: ARRAY&lt;STRING,STRING|[STRING]&gt; -> ctgResponse

A 204 with no body. The delete-shaped endpoints return it.

```php
return $http->noContent();
```

### ctgUserbaseHTTP.failure :: ctgUserbaseError, ARRAY&lt;STRING,STRING|[STRING]&gt; -> NEVER

Turns a core error into what the client sees and **throws** it — every
failure shape, without exception. Its return type is `never`; the call
site stays `return $http->failure($e)`, which is dead syntax kept for
symmetry with `success()` and `noContent()`. The branch is on the
envelope's **shape**, not on the status: a map becomes a constructed
`CTGServerError` carrying this library's own type name, and the
plain-string envelope becomes `CTGServerError::unauthenticated()`,
api-server 2.1's only producer of the string result form. The lifecycle
gates the details against the server's `expose_error_details` and sends
the headers.

```php
try {
    $result = $http->auth()->login($input);
} catch (CTGUserbaseError $e) {
    return $http->failure($e);
}
```

### CTGUserbaseHTTP.clientIp :: VOID -> STRING|NULL

The caller's IP as an opaque string, from `REMOTE_ADDR`. Request-global
state, read at the endpoint layer only, and `NULL` when absent or empty.

```php
'ip' => CTGUserbaseHTTP::clientIp(),
```

### CTGUserbaseHTTP.init :: ARRAY -> ctgUserbaseHTTP

Static factory over the same configuration map as the constructor.

```php
$http = CTGUserbaseHTTP::init($config);
```

---

# CTGUserbaseCookie

The refresh cookie's two write operations, as plain header value strings.
All-static: never instantiated, so no constructor and no `init`. There is
no reader — `CTGRequest::cookies()` parses the incoming header, and its
rules **are** the design doc's read rules.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| NAME | `'refresh_token'` | The cookie's name, fixed by the design doc |
| PATH | `'/auth'` | The authentication path — the narrowest prefix covering both endpoints that read the cookie, `/auth/refresh` and `/auth/logout` |

### CTGUserbaseCookie.refreshCookie :: STRING, INT -> STRING

A complete `Set-Cookie` header value with `Max-Age`, `Path`, `Secure`,
`HttpOnly` and `SameSite=Strict`.

```php
CTGUserbaseCookie::refreshCookie($token, 1209600);
// refresh_token=<token>; Max-Age=1209600; Path=/auth; Secure; HttpOnly; SameSite=Strict
```

### CTGUserbaseCookie.clearRefreshCookie :: VOID -> STRING

The same construction with an empty value and `Max-Age=0` — a cookie is
only cleared by a directive matching the one that set it.

```php
CTGUserbaseCookie::clearRefreshCookie();
// refresh_token=; Max-Age=0; Path=/auth; Secure; HttpOnly; SameSite=Strict
```

---

# CTGUserbaseValidators

The `CTGValidator` instances the producers declare their parameters with.
All-static. It exists so that a rule the core enforces is stated once at
the edge, in one place, rather than per endpoint.

### Constants

`NAME_PATTERN` and `PERMISSION_MAX_LENGTH` alias
[CTGAdminOps](CTGAdminOps.md)'s; `STATUSES` aliases
[CTGAuthOps](CTGAuthOps.md)'s. The aliases are deliberate: the endpoint
layer states no rule of its own.

### Validators

| Method | Rule |
|--------|------|
| `email :: VOID -> ctgValidator` | Preps with trim + lowercase, then applies the address rule |
| `opaque :: VOID -> ctgValidator` | Any string, the empty string included — the core owns the error |
| `totpCode :: INT -> ctgValidator` | Whitespace stripped, then exactly that many decimal digits |
| `roleName :: VOID -> ctgValidator` | `NAME_PATTERN` |
| `roleNameList :: VOID -> ctgValidator` | A list whose every entry satisfies the role name rule |
| `groupName :: VOID -> ctgValidator` | The role name rule verbatim, as a separate method so the one sentence to change if the rules ever diverge has one call site |
| `groupId :: VOID -> ctgValidator` | `CTGValidator::int()`, which accepts the decimal-string form a query parameter always arrives in |
| `strictBool :: VOID -> ctgValidator` | `is_bool` only. **Not** `CTGValidator::bool()`, which preps `"true"`/`"false"` into booleans — `scoped: "true"` must be a 400 keyed `scoped`, uncoerced. Used for `scoped` and nothing else |
| `permissionString :: VOID -> ctgValidator` | Non-empty, at most `PERMISSION_MAX_LENGTH`, no whitespace |
| `permissionStringList :: VOID -> ctgValidator` | A list of the above |
| `status :: VOID -> ctgValidator` | Exact-match allowlist of `pending` \| `active` \| `locked` |
| `flag :: VOID -> ctgValidator` | Lenient boolean, for `email_verified`, whose strictness the design doc does not pin |
| `count :: VOID -> ctgValidator` | `CTGValidator::int()`; it does **not** clamp — clamping belongs to `adminListUsers` |

### Predicates

`isName`, `isPermission`, `isEmail` and
`isListOf :: MIXED, (MIXED -> BOOL) -> BOOL` are the rules themselves, on
any PHP value, for a consumer that needs the same check outside a
validator. The empty list satisfies every list rule — an empty `roles` is
a legitimate submission.

```php
CTGUserbaseValidators::isName('regional-editor');       // true
CTGUserbaseValidators::isPermission('reports:export');  // true
```

---

# The producers

One class per URL, all-static, each returning a `CTGEndpoint` that
declares its own parameters and binds **one** verb. A path with three
methods is three independent declarations rather than one endpoint whose
parameters have to be untangled by declaration order; `compose()` merges
them. **Twenty-eight classes, forty-one methods**, and every method has
the signature `ctgUserbaseHTTP -> ctgEndpoint`.

Class names are path-derived: `CTGUserbase` + the path segments in
PascalCase with acronyms uppercased, the query parameter contributing
nothing. The singular/plural pairs — `…Sessions` / `…Session`,
`…AdminGroups` / `…AdminGroup`, `…AdminRoles` / `…AdminRole`,
`…AdminUsers` / `…AdminUser`, `…AdminPermissions` / `…AdminPermission` —
differ by one character and bind different verbs at different paths,
which is why the table is written out in full.

| Path | Producer file | Class | Methods | Auth |
|------|---------------|-------|---------|------|
| `POST /auth/register` | `src/Endpoints/auth/CTGUserbaseAuthRegister.php` | `CTGUserbaseAuthRegister` | `POST` | public |
| `POST /auth/verify-email` | `src/Endpoints/auth/CTGUserbaseAuthVerifyEmail.php` | `CTGUserbaseAuthVerifyEmail` | `POST` | public |
| `POST /auth/login` | `src/Endpoints/auth/CTGUserbaseAuthLogin.php` | `CTGUserbaseAuthLogin` | `POST` | public |
| `POST /auth/refresh` | `src/Endpoints/auth/CTGUserbaseAuthRefresh.php` | `CTGUserbaseAuthRefresh` | `POST` | cookie |
| `POST /auth/logout` | `src/Endpoints/auth/CTGUserbaseAuthLogout.php` | `CTGUserbaseAuthLogout` | `POST` | cookie |
| `POST /auth/mfa/verify` | `src/Endpoints/auth/mfa/CTGUserbaseAuthMFAVerify.php` | `CTGUserbaseAuthMFAVerify` | `POST` | `mfa_pending` |
| `POST /password/forgot` | `src/Endpoints/password/CTGUserbasePasswordForgot.php` | `CTGUserbasePasswordForgot` | `POST` | public |
| `POST /password/reset` | `src/Endpoints/password/CTGUserbasePasswordReset.php` | `CTGUserbasePasswordReset` | `POST` | public |
| `POST /mfa/setup` | `src/Endpoints/mfa/CTGUserbaseMFASetup.php` | `CTGUserbaseMFASetup` | `POST` | `full` |
| `POST /mfa/confirm` | `src/Endpoints/mfa/CTGUserbaseMFAConfirm.php` | `CTGUserbaseMFAConfirm` | `POST` | `full` |
| `POST /mfa/disable` | `src/Endpoints/mfa/CTGUserbaseMFADisable.php` | `CTGUserbaseMFADisable` | `POST` | `full` |
| `GET, PATCH /me` | `src/Endpoints/me/CTGUserbaseMe.php` | `CTGUserbaseMe` | `GET`, `PATCH` | `full` |
| `POST /me/password` | `src/Endpoints/me/CTGUserbaseMePassword.php` | `CTGUserbaseMePassword` | `POST` | `full` |
| `POST /me/email` | `src/Endpoints/me/email/CTGUserbaseMeEmail.php` | `CTGUserbaseMeEmail` | `POST` | `full` |
| `POST /me/email/confirm` | `src/Endpoints/me/email/CTGUserbaseMeEmailConfirm.php` | `CTGUserbaseMeEmailConfirm` | `POST` | public |
| `POST /me/email/revert` | `src/Endpoints/me/email/CTGUserbaseMeEmailRevert.php` | `CTGUserbaseMeEmailRevert` | `POST` | public |
| `GET, DELETE /me/sessions` | `src/Endpoints/me/CTGUserbaseMeSessions.php` | `CTGUserbaseMeSessions` | `GET`, `DELETE` | `full` |
| `DELETE /me/session?id=` | `src/Endpoints/me/CTGUserbaseMeSession.php` | `CTGUserbaseMeSession` | `DELETE` | `full` |
| `POST /admin/bootstrap` | `src/Endpoints/admin/CTGUserbaseAdminBootstrap.php` | `CTGUserbaseAdminBootstrap` | `POST` | public |
| `GET, POST /admin/users` | `src/Endpoints/admin/CTGUserbaseAdminUsers.php` | `CTGUserbaseAdminUsers` | `GET`, `POST` | `full` |
| `GET, PATCH, DELETE /admin/user?id=` | `src/Endpoints/admin/CTGUserbaseAdminUser.php` | `CTGUserbaseAdminUser` | `GET`, `PATCH`, `DELETE` | `full` |
| `GET, POST /admin/roles` | `src/Endpoints/admin/CTGUserbaseAdminRoles.php` | `CTGUserbaseAdminRoles` | `GET`, `POST` | `full` |
| `PUT, DELETE /admin/role?name=` | `src/Endpoints/admin/CTGUserbaseAdminRole.php` | `CTGUserbaseAdminRole` | `PUT`, `DELETE` | `full` |
| `GET, POST /admin/groups` | `src/Endpoints/admin/CTGUserbaseAdminGroups.php` | `CTGUserbaseAdminGroups` | `GET`, `POST` | `full` |
| `GET, PATCH, DELETE /admin/group?id=` | `src/Endpoints/admin/group/CTGUserbaseAdminGroup.php` | `CTGUserbaseAdminGroup` | `GET`, `PATCH`, `DELETE` | `full` |
| `POST, DELETE /admin/group/member?id=&user_id=` | `src/Endpoints/admin/group/CTGUserbaseAdminGroupMember.php` | `CTGUserbaseAdminGroupMember` | `POST`, `DELETE` | `full` |
| `GET, POST /admin/permissions` | `src/Endpoints/admin/CTGUserbaseAdminPermissions.php` | `CTGUserbaseAdminPermissions` | `GET`, `POST` | `full` |
| `PUT, DELETE /admin/permission?name=` | `src/Endpoints/admin/CTGUserbaseAdminPermission.php` | `CTGUserbaseAdminPermission` | `PUT`, `DELETE` | `full` |

**Auth** reads: *public* is unauthenticated; *cookie* means the refresh
cookie is the credential and the method is declared public so that step 6
of the lifecycle never runs; a scope name means the method carries
`['auth' => true]` and the entry point built its server with that
required scope.

### The shape every producer follows

```php
// :: ctgUserbaseHTTP -> ctgEndpoint
public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
    return CTGEndpoint::init()
        ->requiredBodyParam('email', CTGUserbaseValidators::email())
        ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
        ->POST(function (CTGRequest $request) use ($http): CTGResponse {
            try {
                $result = $http->auth()->login([
                    'email'      => $request->params('email'),
                    'password'   => $request->params('password'),
                    'ip'         => CTGUserbaseHTTP::clientIp(),
                    'user_agent' => $request->headers('user-agent'),
                ]);
            } catch (CTGUserbaseError $e) {
                return $http->failure($e);
            }
            return $http->success($result);
        });
}
```

An **optional** body parameter is declared with `bodyParam` and forwarded
only when the request actually carried it — the producers read
`$request->params()` and copy the key across on `array_key_exists`, never
passing a synthesized default, so the core's own default stays the one
that applies and stays exercised.

### The entry-point file

```php
<?php
declare(strict_types=1);

// GET, PATCH, DELETE /admin/group?id=

require dirname(__DIR__, 3) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroup;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 3) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminGroup::GET($http),
        CTGUserbaseAdminGroup::PATCH($http),
        CTGUserbaseAdminGroup::DELETE($http),
    ])
    ->run();
```

`/me`, `/me/email` and `/admin/group` are directories with an
`index.php`, which needs `DirectoryIndex index.php` (Apache) or the
equivalent `index` directive (nginx). `/admin/group` is a directory
rather than a `group.php` because it has a child path
(`/admin/group/member`) and a file and a directory cannot share a name;
`/admin/user` stays a flat `user.php` because it has none. The `dirname`
depth follows: two levels for a file directly under `public/`, three for
a nested one.

Note that `public/admin/bootstrap.php` — the endpoint — is distinct from
`bootstrap.php`, the deployment wiring, which sits one directory above
the document root and is never servable.
