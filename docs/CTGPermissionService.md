# CTGPermissionService

`CTG\Userbase\Services\CTGPermissionService`

Resolves roles and group memberships into the grants a token carries, and
answers every authorization question the two operation classes ask. The
resolution side reads storage; the predicate side reads a claim array and
nothing else, which is what makes an authorization check on a live
request free of I/O. See [the authorization guide](guides/authorization.md)
for the model these methods implement.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| ADMIN_PERMISSIONS | sixteen strings | The reserved `admin` role's fixed list: `users:*`, `roles:*`, `permissions:*`, `groups:*`, four verbs each, in that order. `groups:*` is last because it was appended, and the order is pinned by conformance |
| USER_PERMISSIONS | six strings | The reserved `user` role's fixed list: `profile:read`, `profile:update`, `password:change`, `email:change`, `mfa:manage`, `sessions:manage` |
| RESERVED_ROLES | `['admin', 'user']` | Never rows in `RoleStorage` |
| RESERVED_ROLE_SCOPED | `false` | Both reserved roles are unscoped and no route can change that |
| WIDENING_PERMISSION | `'permissions:create'` | Holding it globally satisfies `mayGrant` over any list |

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _roles | roleStorage | Application-defined roles |
| _groups | groupStorage | Groups and the roles they confer |
| _permissions | permissionStorage | The application-defined permission registry |

## Methods

### CONSTRUCTOR :: {roles:roleStorage, groups:groupStorage, permissions:permissionStorage} -> ctgPermissionService

Takes the three storages and validates nothing beyond their presence; any
absent one is `INVALID_ARGUMENT` at construction.

```php
$permissions = new CTGPermissionService([
    'roles' => $roles, 'groups' => $groups, 'permissions' => $permissionStorage,
]);
```

### ctgPermissionService.effectiveRoles :: [STRING], [INT] -> [STRING]

The account's direct roles first, then each group's roles in group order,
deduplicated by first occurrence and never filtered. An id naming no
group contributes nothing and is not an error.

```php
$permissions->effectiveRoles(['user'], [7]);
// ['user', 'regional-editor']  — 7 confers regional-editor
```

### ctgPermissionService.resolvePermissions :: [STRING] -> [STRING]

Every permission the named roles confer, reserved roles resolved from
their fixed lists and stored roles from their records, deduplicated.

```php
$permissions->resolvePermissions(['user']);
// ['profile:read','profile:update','password:change','email:change','mfa:manage','sessions:manage']
```

### ctgPermissionService.resolveGrants :: [STRING], [INT] -> GRANTS

The three list claims a token carries:
`{permissions:[STRING], scoped_permissions:[STRING], group_ids:[INT]}`.
A permission conferred by an unscoped role lands in `permissions`; one
conferred only by scoped roles lands in `scoped_permissions`, so the two
lists are disjoint with global subsuming scoped. `group_ids` is
deduplicated and sorted ascending. This is what
[`CTGJWTService::issue`](CTGJWTService.md) is handed.

```php
$grants = $permissions->resolveGrants($user['roles'], $user['group_ids']);
$jwt->issue((string) $user['id'], $grants, 'full', 900);
```

### ctgPermissionService.hasPermission :: ARRAY, STRING -> BOOL

Reads `claims.permissions` and nothing else — a permission present only
in `claims.scoped_permissions` never satisfies it. This is the check
behind every targetless operation, which is why a scoped-only holder can
never create a user, a role or a group.

```php
$permissions->hasPermission($claims, 'users:create');
```

### ctgPermissionService.hasPermissionInAnyForm :: ARRAY, STRING -> BOOL

Stage 1 of every target-ful check: either list satisfies it. It decides
whether the actor may look at all, before any storage is read.

```php
$permissions->hasPermissionInAnyForm($claims, 'users:update');
```

### ctgPermissionService.hasPermissionOver :: ARRAY, STRING, [INT] -> BOOL

Stage 2: global authority passes outright; scoped authority passes only
when `claims.group_ids` intersects the target's groups. A non-array or
absent `group_ids` claim fails closed.

```php
$permissions->hasPermissionOver($claims, 'users:update', $target['group_ids']);
```

### ctgPermissionService.mayGrant :: ARRAY, [STRING], ?BOOL -> BOOL

May this actor place this authority, in this form, into a role, a group
or a user? Holding `permissions:create` in the `permissions` list widens
it over any list. Otherwise every permission in `$permissions` must be
held — in either form when `$scoped` is true, globally when it is false.
This is the Subset Rule.

```php
$permissions->mayGrant($claims, ['reports:read', 'reports:export'], true);
```

### ctgPermissionService.mayDelegateRole :: ARRAY, STRING -> BOOL

The one predicate in the family that reads storage: it must know both
what the role confers and whether the role is scoped. A reserved role
resolves from its fixed list at `RESERVED_ROLE_SCOPED`; an unknown role
name resolves to `mayGrant($actor, [], false)`, which the widening
permission alone can satisfy.

```php
$permissions->mayDelegateRole($claims, 'regional-editor');
```

### ctgPermissionService.mayDelegateGroup :: ARRAY, ARRAY -> BOOL

True when `mayDelegateRole` holds for every name in `$group['roles']`.
Membership changes and group deletion both run through it, because
placing a user in a group hands them everything the group confers.

```php
$permissions->mayDelegateGroup($claims, $group);
```

### ctgPermissionService.isRegistered :: STRING -> BOOL

The registry's existence test: the twenty-two reserved names first and
without a storage read, the `PermissionStorage` registry second.

```php
$permissions->isRegistered('profile:read');   // true, reserved
$permissions->isRegistered('reports:export'); // true once registered
```

### ctgPermissionService.reservedPermissions :: STRING -> [STRING]|NULL

The fixed permission list for `admin` or for `user`, in the stated order;
`NULL` for any other name. The returned list is a copy — PHP arrays are
value types, so mutating it cannot reach the library.

```php
count($permissions->reservedPermissions('admin'));  // 16
$permissions->reservedPermissions('editor');        // null
```

### CTGPermissionService.init :: ARRAY -> ctgPermissionService

Static factory over the same configuration map as the constructor.

```php
$permissions = CTGPermissionService::init([
    'roles' => $roles, 'groups' => $groups, 'permissions' => $permissionStorage,
]);
```
