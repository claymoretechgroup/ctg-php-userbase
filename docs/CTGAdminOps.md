# CTGAdminOps

`CTG\Userbase\Services\CTGAdminOps`

Every operation an administrator performs: the one-time bootstrap, user
administration, and CRUD over roles, the permission registry and groups.
It consumes the **same** shared configuration map as
[CTGAuthOps](CTGAuthOps.md) plus the bound `CTGAuthOps` itself, and
validates it with the same `validateSharedConfig`, so the two classes
cannot be wired inconsistently. Every operation takes an `actor` — the
claim array of a verified access token — and authorizes against it before
reading anything. See [the authorization guide](guides/authorization.md)
for the model and worked sequences.

### Shared shapes

| Shape | Keys |
|-------|------|
| `profile` | `{id:STRING, email:STRING, name:?STRING, roles:[STRING], group_ids:[INT], totp_enabled:BOOL, email_verified:BOOL}` |
| `roleEntry` | `{name:STRING, permissions:[STRING], scoped:BOOL, reserved:BOOL}` |
| `permissionEntry` | `{id:STRING, name:STRING, reserved:BOOL}` |
| `groupEntry` | `{id:INT, name:STRING, roles:[STRING]}` |

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| ADMIN_LIST_DEFAULT_LIMIT | `50` | `adminListUsers` page size when none is given |
| ADMIN_LIST_MAX_LIMIT | `200` | The ceiling a submitted limit is clamped to |
| NAME_PATTERN | `/^[a-z0-9][a-z0-9_-]{0,63}\z/` | The one rule shared by role and group names. The end anchor is `\z`, not `$`, so a trailing newline is refused |
| PERMISSION_MAX_LENGTH | `128` | Permission strings: non-empty, at most this, no whitespace |
| BOOTSTRAP_IDENTIFIER | `'bootstrap'` | The attempt-delay key the bootstrap uses; there is no account to key against |
| DELETE_CASCADE_PURPOSES | the four one-time purposes | Invalidated before a user record is deleted |
| ADMIN_UPDATE_FORBIDDEN | eleven keys | `email`, `group_ids`, `password`, `password_hash`, `new_password`, `totp_enabled`, `totp_secret_enc`, `totp_last_step`, `pending_email`, `email_verified_at`, `email_verified` |

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _policy | ARRAY | The resolved scalars `CTGAuthOps::validateSharedConfig` returned |
| _clock / _random / _hasher / _mailer | contracts | Time, randomness, password hashing, mail |
| _users / _roles / _groups / _permissionStorage | storages | Identity and authority |
| _refreshTokens / _oneTimeTokens / _recoveryCodes / _loginAttempts / _usedJTIs | storages | Cascaded on user deletion |
| _permissions | ctgPermissionService | Every authorization predicate |
| _auth | ctgAuthOps | Borrowed for `checkAttempt` on the bootstrap path |

## Methods

### CONSTRUCTOR :: ARRAY -> ctgAdminOps

Consumes the shared configuration map plus `auth_operations`, a bound
`CTGAuthOps`. Validation is eager: the map goes through
`CTGAuthOps::validateSharedConfig`, and an absent or wrongly typed
`auth_operations` is `INVALID_ARGUMENT`.

```php
$admin = new CTGAdminOps(array_merge($config, ['auth_operations' => $auth]));
```

### ctgAdminOps.bootstrapAdmin :: {secret:STRING, email:STRING, password:STRING, ip:?STRING} -> profile

Creates the first `admin` account. It is unauthenticated — the console
setup secret is the credential — and is unreachable unless
`bootstrap_secret_hash` is configured, in which case an absent
configuration is `INVALID_ARGUMENT`. The secret is compared with
`hash_equals` against its SHA-256; a mismatch records a failed attempt
under `BOOTSTRAP_IDENTIFIER` and is `INVALID_CREDENTIALS`. The
already-bootstrapped check is a **live** check, not a latch: it refuses
with `ADMIN_EXISTS` for exactly as long as some user holds `admin`. The
account is created `active` with its address already verified.

```php
$admin->bootstrapAdmin([
    'secret'   => 'bootstrap-console-secret',
    'email'    => 'root@example.com',
    'password' => 'correcthorsebatterystaple',
    'ip'       => '203.0.113.9',
]);
```

### ctgAdminOps.adminListUsers :: {actor:ARRAY, limit?:INT, offset?:INT} -> [profile]

A filtered listing. Global `users:read` lists everything; scoped-only
`users:read` lists what overlaps the actor's own memberships, and the
filtering happens **in storage** rather than after the fact. Neither form
is `PERMISSION_DENIED`. `limit` is clamped between 1 and
`ADMIN_LIST_MAX_LIMIT`, `offset` at 0; a non-integer either is
`INVALID_ARGUMENT`.

```php
$admin->adminListUsers(['actor' => $claims, 'limit' => 25, 'offset' => 0]);
```

### ctgAdminOps.adminGetUser :: {actor:ARRAY, user_id:STRING} -> profile

One user by id, behind the two-stage check: `users:read` in either form
first, then authority over the target's groups. The Missing-Target Rule
applies — a global holder gets `USER_NOT_FOUND` for an absent record, a
scoped-only holder gets `PERMISSION_DENIED`, so absent and foreign are
the same observation for a caller who could not have seen it either way.

```php
$admin->adminGetUser(['actor' => $claims, 'user_id' => 'u7']);
```

### ctgAdminOps.adminCreateUser :: {actor:ARRAY, email:STRING, password:STRING, name?:?STRING, roles?:[STRING], status?:STRING, email_verified?:BOOL} -> profile

Creates an account directly. **Targetless**: a user who does not exist
yet is in no group, so it requires global `users:create` and a
scoped-only holder cannot reach it. Every submitted role must resolve and
must pass `mayDelegateRole` for this actor. `roles` defaults to
`['user']`, `status` to `active`, `email_verified` to `true`. A present
`group_ids` key is `INVALID_ARGUMENT`; a taken address is
`EMAIL_ALREADY_IN_USE`.

```php
$admin->adminCreateUser([
    'actor'    => $claims,
    'email'    => 'grace@example.com',
    'password' => 'correcthorsebatterystaple',
    'roles'    => ['user', 'regional-editor'],
]);
```

### ctgAdminOps.adminUpdateUser :: {actor:ARRAY, user_id:STRING, name?:?STRING, status?:STRING, roles?:[STRING]} -> profile

Updates name, status and roles — nothing else. Any key in
`ADMIN_UPDATE_FORBIDDEN` is `INVALID_ARGUMENT`. Role changes are checked
over the **symmetric difference**: only the roles being added or removed
need `mayDelegateRole`, so an actor may edit a user holding roles it
could not itself grant as long as it does not touch them. On any failure
nothing is written — the update is all-or-nothing, so a partly applied
role list is not reachable. Moving a user to `locked` revokes every
session for that user.

```php
$admin->adminUpdateUser([
    'actor'   => $claims,
    'user_id' => 'u7',
    'status'  => 'locked',
]);
```

### ctgAdminOps.adminDeleteUser :: {actor:ARRAY, user_id:STRING} -> {status:STRING}

Revokes every session, invalidates the four one-time purposes, deletes
the recovery codes, clears the TOTP fields, and then deletes the record.
The cascade runs **before** the delete, so a failure partway through
leaves the account present but stripped rather than absent with live
credentials.

```php
$admin->adminDeleteUser(['actor' => $claims, 'user_id' => 'u7']);
// ['status' => 'deleted']
```

### ctgAdminOps.listRoles :: {actor:ARRAY} -> [roleEntry]

The two reserved entries first — `admin` then `user`, each with its fixed
permission list, `scoped` false and `reserved` true — then every stored
role by name ascending. Requires global `roles:read`.

```php
$admin->listRoles(['actor' => $claims]);
```

### ctgAdminOps.createRole :: {actor:ARRAY, name:STRING, permissions:[STRING], scoped:BOOL} -> roleEntry

Composes registered permissions into a new role. `name` must match
`NAME_PATTERN` and must not be `admin` or `user` (`ROLE_RESERVED`);
`scoped` is required and is never coerced or defaulted; every permission
must already be registered (`PERMISSION_NOT_FOUND`). The Subset Rule
applies: `mayGrant($actor, $permissions, $scoped)` must hold. A duplicate
name is `ROLE_ALREADY_EXISTS`.

```php
$admin->createRole([
    'actor'       => $claims,
    'name'        => 'regional-editor',
    'permissions' => ['users:read', 'users:update'],
    'scoped'      => true,
]);
// ['name' => 'regional-editor', 'permissions' => [...], 'scoped' => true, 'reserved' => false]
```

### ctgAdminOps.updateRole :: {actor:ARRAY, name:STRING, permissions:[STRING], scoped:BOOL} -> roleEntry

Replaces both the permission list and the scope flag — a role's authority
is the pair. `mayGrant` is evaluated **twice**, once over the role's
current pair and once over the submitted pair, and both must pass; an
actor may not edit a role conferring more than it holds, even to reduce
it.

```php
$admin->updateRole([
    'actor'       => $claims,
    'name'        => 'regional-editor',
    'permissions' => ['users:read'],
    'scoped'      => true,
]);
```

### ctgAdminOps.deleteRole :: {actor:ARRAY, name:STRING} -> {status:STRING}

Strips the role from every user and every group holding it, then deletes
the record. The cascade is two storage calls, one per side, each made
exactly once whatever the number of holders, and both run **before** the
row goes: deleting first and failing the cascade would leave holders
carrying a name that resolves to nothing, and re-creating that name would
silently re-confer the new permissions on them.

```php
$admin->deleteRole(['actor' => $claims, 'name' => 'regional-editor']);
// ['status' => 'deleted']
```

### ctgAdminOps.listPermissions :: {actor:ARRAY} -> [permissionEntry]

The twenty-two reserved entries first — `admin`'s sixteen then `user`'s
six, each with its own name as its `id` and `reserved` true — then every
registered permission by name ascending. Requires global
`permissions:read`.

```php
$admin->listPermissions(['actor' => $claims]);
```

### ctgAdminOps.createPermission :: {actor:ARRAY, name:STRING} -> permissionEntry

Registers a capability string. Registering it grants it to nobody — it
makes the string composable into roles, and nothing else. A reserved name
or one already registered is `PERMISSION_ALREADY_EXISTS`.

```php
$admin->createPermission(['actor' => $claims, 'name' => 'reports:export']);
// ['id' => '9f2c...', 'name' => 'reports:export', 'reserved' => false]
```

### ctgAdminOps.updatePermission :: {actor:ARRAY, name:STRING, new_name:STRING} -> permissionEntry

Renames a registered permission and rewrites the string in place in every
role holding it, which is what makes a rename an edit rather than a
delete and a create. **Both** names are validated as step 1, before the
reserved check and before any registry lookup, so a malformed `name` is
`INVALID_ARGUMENT` and never `PERMISSION_NOT_FOUND`. A reserved source is
`PERMISSION_RESERVED`; a target that is reserved or taken is
`PERMISSION_ALREADY_EXISTS`.

```php
$admin->updatePermission([
    'actor'    => $claims,
    'name'     => 'reports:export',
    'new_name' => 'reports:download',
]);
```

### ctgAdminOps.deletePermission :: {actor:ARRAY, name:STRING} -> {status:STRING}

Deletes the registry row and removes the string from every role holding
it. A reserved name is `PERMISSION_RESERVED`.

```php
$admin->deletePermission(['actor' => $claims, 'name' => 'reports:download']);
// ['status' => 'deleted']
```

### ctgAdminOps.listGroups :: {actor:ARRAY} -> [groupEntry]

The second filtered listing: global `groups:read` lists every group,
scoped-only `groups:read` lists the ones the actor belongs to, neither is
`PERMISSION_DENIED`.

```php
$admin->listGroups(['actor' => $claims]);
```

### ctgAdminOps.getGroup :: {actor:ARRAY, group_id:INT} -> groupEntry

One group by id, behind the two-stage check with the group's **own id**
as the authorization target, and the Missing-Target Rule on absence.

```php
$admin->getGroup(['actor' => $claims, 'group_id' => 7]);
// ['id' => 7, 'name' => 'northeast', 'roles' => ['regional-editor']]
```

### ctgAdminOps.createGroup :: {actor:ARRAY, name:STRING, roles?:[STRING]} -> groupEntry

Creates a group conferring zero or more roles. Targetless, exactly as
`adminCreateUser` is, so it requires global `groups:create`. Every
submitted role must resolve and must pass `mayDelegateRole`. A duplicate
name is `GROUP_ALREADY_EXISTS`. The id is storage-assigned.

```php
$admin->createGroup([
    'actor' => $claims,
    'name'  => 'northeast',
    'roles' => ['regional-editor'],
]);
```

### ctgAdminOps.updateGroup :: {actor:ARRAY, group_id:INT, name?:STRING, roles?:[STRING]} -> groupEntry

Updates the name, the conferred roles, or both. The delegation gate
covers the **union** of the group's current roles and the submitted list,
and runs before either field is written — so an actor cannot remove a
role it could not have granted. A name already held by another group is
`GROUP_ALREADY_EXISTS`.

```php
$admin->updateGroup([
    'actor'    => $claims,
    'group_id' => 7,
    'roles'    => ['regional-editor', 'auditor'],
]);
```

### ctgAdminOps.deleteGroup :: {actor:ARRAY, group_id:INT} -> {status:STRING}

Requires authority over the group and `mayDelegateGroup` over everything
it confers, then strips the id from every member's `group_ids` and
deletes the group. The membership cascade runs while the group still
exists, so its count reports the members it actually stripped.

```php
$admin->deleteGroup(['actor' => $claims, 'group_id' => 7]);
// ['status' => 'deleted']
```

### ctgAdminOps.addGroupMember :: {actor:ARRAY, group_id:INT, user_id:STRING} -> {status:STRING}

Places a user in a group. The authorization target is the **group**, not
the user: `groups:update` in either form, then authority over that group,
then `mayDelegateGroup` — because membership hands the user everything
the group confers. The user is looked up last and an unknown one is
`USER_NOT_FOUND`. Idempotent: a user already in the group is a no-op with
the same answer.

```php
$admin->addGroupMember(['actor' => $claims, 'group_id' => 7, 'user_id' => 'u7']);
// ['status' => 'member_added']
```

### ctgAdminOps.removeGroupMember :: {actor:ARRAY, group_id:INT, user_id:STRING} -> {status:STRING}

The same five steps in the same order, removing instead of adding, and
idempotent the same way.

```php
$admin->removeGroupMember(['actor' => $claims, 'group_id' => 7, 'user_id' => 'u7']);
// ['status' => 'member_removed']
```

### CTGAdminOps.init :: ARRAY -> ctgAdminOps

Static factory over the same configuration map as the constructor.

```php
$admin = CTGAdminOps::init(array_merge($config, ['auth_operations' => $auth]));
```

## Notes

Three private gates recur through the operations above and are worth
naming, because the error a caller sees depends on which one refused:

* **The targetless gate** is a plain `hasPermission`, which no scoped
  grant can satisfy. It guards the create operations and every list of
  roles or permissions.
* **Stage 1** is `hasPermissionInAnyForm`, thrown before any storage is
  read, so an actor with neither form learns nothing about whether the
  target exists.
* **Stage 2 plus the Missing-Target Rule** is `hasPermissionOver` against
  the target's groups, with an absent record reported as the not-found
  type only to an actor holding the permission globally.
