# Authorization

The model is four layers deep and each layer is a plain list.

```
permission          a capability string:  "reports:export"
  ↓ composed into
role                a named list of permissions, plus one flag: scoped or global
  ↓ conferred by
group               a named set of roles, and the users who belong to it
  ↓ resolved into
token grants        three claim lists carried by the access token
```

Resolution happens **once**, when a token is issued: the account's direct
roles and its groups' roles are flattened, their permissions collected,
and the result written into the token as three lists. Every authorization
decision afterwards reads those lists and touches no storage at all. The
cost is a bounded staleness — a role change takes effect at the next
refresh, within one `access_ttl` — and the benefit is that checking a
permission on a live request is free.

> A runnable demo application exercising these sequences end to end is
> planned; until it lands, the executable form is the conformance suite
> under `tests/`.

## The three claim lists

```json
{
  "permissions":        ["users:read", "users:update"],
  "scoped_permissions": ["reports:export"],
  "group_ids":          [7, 12]
}
```

* **`permissions`** — held **globally**, over every target.
* **`scoped_permissions`** — held only over targets sharing a group with
  the holder.
* **`group_ids`** — the holder's own memberships, deduplicated and
  sorted, which is what "sharing a group" is measured against.

The two permission lists are **disjoint, with global subsuming scoped**:
a capability conferred by any unscoped role lands in `permissions` and is
removed from `scoped_permissions`, so a caller never holds the same
string in both forms. All three are always present, empty lists included
— an absent one is `TOKEN_CLAIM_MISSING`, not an ungranted caller.

## The two reserved roles

`admin` and `user` are fixed in code, are **never rows** in role storage,
are both unscoped, and cannot be created, updated or deleted through any
route (`ROLE_RESERVED`).

**`user`** — six permissions, granted to every account `register`
creates:

```
profile:read  profile:update  password:change  email:change  mfa:manage  sessions:manage
```

Losing them all is not a downgrade to a read-only account: an account
that resolves to **no roles at all** cannot log in, because
`effectiveRoles` returning `[]` is `ACCOUNT_LOCKED`.

**`admin`** — sixteen permissions, four resource families with four verbs
each:

```
users:read        users:create        users:update        users:delete
roles:read        roles:create        roles:update        roles:delete
permissions:read  permissions:create  permissions:update  permissions:delete
groups:read       groups:create       groups:update       groups:delete
```

Together these twenty-two are the **reserved permissions**. They are
never rows in the registry, they always resolve, and they cannot be
renamed or deleted (`PERMISSION_RESERVED`).

`permissions:create` deserves naming plainly: holding it **globally**
satisfies `mayGrant` over any list whatsoever, because the holder could
register any string and compose it into a role anyway. It is effectively
root, and it should be granted as such.

## Bootstrapping the first administrator

There is no seeded admin account. `POST /admin/bootstrap` is reachable
only when `bootstrap_secret_hash` is configured, and only while **no**
user holds `admin` — a live check, not a latch, so an admin deleted by
mistake can be re-created the same way.

```http
POST /admin/bootstrap
Content-Type: application/json

{ "secret": "the-console-secret", "email": "root@example.com", "password": "correcthorsebatterystaple" }
```

```json
{
  "success": true,
  "result": { "id": "0a11…", "email": "root@example.com", "name": null,
              "roles": ["admin"], "group_ids": [], "totp_enabled": false, "email_verified": true }
}
```

201 Created. The account is `active` with its address already verified —
there is no mailbox to prove control of at this point. A wrong secret is
403 `Invalid credentials` and counts against the attempt delay under the
identifier `bootstrap`; a second call once an admin exists is 409
`Already initialized`.

Log in as that account to get an access token carrying the sixteen admin
permissions, and use it for everything below.

## The Subset Rule

**An actor may only grant authority it holds.** Every write that places a
permission into a role, a role into a group, or either onto a user goes
through `mayGrant`:

```php
$permissions->mayGrant($actor, ['reports:read', 'reports:export'], $scoped);
```

* Holding `permissions:create` globally passes outright.
* Otherwise every permission in the list must be held — **globally** when
  the target role is global, and **in either form** when the target role
  is scoped.

That asymmetry is the point of scope: a scoped holder of `users:update`
can compose `users:update` into another scoped role, spreading its own
bounded authority, but cannot compose it into a global one and cannot
place it anywhere unbounded.

`updateRole` evaluates `mayGrant` **twice** — over the role's current
pair and over the submitted pair — and both must pass. An actor may not
edit a role conferring more than it holds, not even to reduce it.

`mayDelegateRole` is the same rule applied to a role by name; it is the
one predicate in the family that reads storage, because it has to know
both what the role confers and whether the role is scoped.
`mayDelegateGroup` requires it of every role a group confers.

## Worked sequences

All of these carry `Authorization: Bearer <admin access token>`.

### Register a permission

Registering a capability grants it to nobody. It makes the string
composable into roles, and nothing else.

```http
POST /admin/permissions
Content-Type: application/json

{ "name": "reports:export" }
```

```json
{ "success": true, "result": { "id": "3c9e…", "name": "reports:export", "reserved": false } }
```

201. A name that is reserved or already registered is 409
`Permission already exists`. Names are non-empty, at most 128 characters,
and carry no whitespace.

Renaming rewrites the string in place in every role holding it —
`PUT /admin/permission?name=reports:export` with `{"new_name": …}` — so a
rename is an edit rather than a delete and a create. Deleting removes it
from every role that held it.

### Compose a role

```http
POST /admin/roles
Content-Type: application/json

{ "name": "regional-editor", "permissions": ["users:read", "users:update", "reports:export"], "scoped": true }
```

```json
{
  "success": true,
  "result": { "name": "regional-editor",
              "permissions": ["users:read", "users:update", "reports:export"],
              "scoped": true, "reserved": false }
}
```

201. Every permission must already be registered — an unregistered string
is 404 `Resource not found`, from `PERMISSION_NOT_FOUND`. Role names
match `/^[a-z0-9][a-z0-9_-]{0,63}\z/`.

`scoped` is **required and never coerced**: sending the string `"true"`
is a 400 keyed `scoped`, not a `true`. A role's authority is the pair
`(permissions, scoped)`, and `PUT /admin/role?name=` replaces both at
once.

Listing shows the reserved entries first, `admin` then `user`, each
carrying `"reserved": true`:

```http
GET /admin/roles
```

### Create a group and put someone in it

```http
POST /admin/groups
Content-Type: application/json

{ "name": "northeast", "roles": ["regional-editor"] }
```

```json
{ "success": true, "result": { "id": 7, "name": "northeast", "roles": ["regional-editor"] } }
```

201, with a storage-assigned id.

```http
POST /admin/group/member?id=7&user_id=0f3a…
```

```json
{ "success": true, "result": { "status": "member_added" } }
```

The identifiers ride in the query string; `id` is the **group**, because
the group is what the operation authorizes against. Membership hands the
user everything the group confers, so it requires `groups:update` over
that group **and** `mayDelegateGroup` over its whole role list — an actor
who cannot grant `regional-editor` cannot add someone to a group that
confers it. The user is looked up last; an unknown one is 404. Adding a
user who is already a member is a no-op with the same answer.

`DELETE /admin/group/member?id=7&user_id=0f3a…` removes them and answers
204.

Deleting a group strips its id from every member's `group_ids` **while
the group still exists**, so the cascade's count reports the members it
actually stripped.

### Grant a role directly

Roles can also sit on a user without a group:

```http
PATCH /admin/user?id=0f3a…
Content-Type: application/json

{ "roles": ["user", "regional-editor"] }
```

Only the roles being **added or removed** are checked — the symmetric
difference — so an actor may edit a user holding roles it could not
itself grant, as long as it does not touch them. On any failure nothing
is written; a partly applied role list is not reachable.

`name`, `status` and `roles` are the only updatable fields. `email`,
`group_ids` and every credential field are 422 `INVALID_ARGUMENT`.
Setting `status` to `locked` revokes every session that user holds.

## Scoped authority in practice

Give an actor the scoped role above and one membership, and its token
comes back as:

```json
{
  "permissions":        [],
  "scoped_permissions": ["users:read", "users:update", "reports:export"],
  "group_ids":          [7]
}
```

What that actor can now do:

| Operation | Outcome |
|-----------|---------|
| `GET /admin/users` | **Allowed**, filtered — only users sharing group 7, and the filtering happens in storage rather than after the fact |
| `GET /admin/user?id=` for a member of group 7 | Allowed |
| `GET /admin/user?id=` for a non-member | 404 `Resource not found` |
| `POST /admin/users` | **403** — targetless operations need the permission globally |
| `POST /admin/roles`, `POST /admin/groups` | **403**, for the same reason |
| `GET /admin/groups` | **Allowed**, listing only the groups it belongs to |

Creation is targetless because a user or a group that does not exist yet
is in no group — there is nothing for a scoped grant to be scoped
*to*. A scoped-only holder of `users:create` therefore cannot create
users at all, and that is the intended reading rather than an oversight.

## The Missing-Target Rule

Every target-ful admin operation runs a two-stage check:

1. **Stage 1** — `hasPermissionInAnyForm`, thrown **before any storage is
   read**. An actor with neither form learns nothing about whether the
   target exists.
2. **Stage 2** — `hasPermissionOver` against the target's groups.

The rule governs what happens when the record is **absent**:

* An actor holding the permission **globally** gets the not-found type —
  `USER_NOT_FOUND`, `GROUP_NOT_FOUND`, `ROLE_NOT_FOUND`.
* An actor holding it **only in scoped form** gets `PERMISSION_DENIED`.

The reasoning is that a scoped-only actor could not have seen the record
even if it existed, so *absent* and *foreign* must be the same
observation. If absence answered 404 and a foreign record answered 403,
iterating identifiers would map out the entire user base by which error
came back — the scoped actor could not read any of them, but it could
count them.

On the wire both refusals from the same operation carry the same status
and the same message, so the distinction is invisible to the caller who
is being refused. The equivalent collapse for sessions is
`SESSION_NOT_OWNED` reported as `SESSION_NOT_FOUND`; see
[the wire-type collapse](../Endpoints.md#the-wire-type-collapse).

## Cascades

Authority is removed as carefully as it is granted, and every cascade
runs **before** the row it belongs to goes:

* **Deleting a role** strips it from every user and every group holding
  it — two storage calls, one per side, each made exactly once whatever
  the number of holders — and then deletes the record. Deleting first and
  failing the cascade would leave holders carrying a name that resolves
  to nothing, and re-creating that name would silently re-confer the
  *new* permissions on them.
* **Deleting a permission** removes it from every role that held it.
* **Deleting a group** strips its id from every member.
* **Deleting a user** revokes every session, invalidates the four
  one-time token purposes, deletes the recovery codes and clears the TOTP
  fields, and only then deletes the record — so a failure partway through
  leaves the account present but stripped rather than absent with live
  credentials.

None of these reach into a live token: a revoked role stays in an
outstanding access token until it expires or the session refreshes. Where
that window is unacceptable, lock the account instead — `status:
"locked"` revokes every session immediately.

## Related

* [CTGAdminOps](../CTGAdminOps.md) — every operation above
* [CTGPermissionService](../CTGPermissionService.md) — the predicates
* [Authentication workflows](auth-workflows.md) — how a token is obtained
