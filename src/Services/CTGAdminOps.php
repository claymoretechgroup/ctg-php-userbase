<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// The design doc's Administration Flows table: the bootstrap, the user surface, and the role, permission and group families — every one of them permission-gated as its first step
// NOTE: The two-stage check lives here and only here. `_requireAnyForm` touches no storage, so an actor holding neither form is refused having caused no read.
class CTGAdminOps {

    /* Constants */

    public const ADMIN_LIST_DEFAULT_LIMIT = 50;
    public const ADMIN_LIST_MAX_LIMIT     = 200;

    // The role and group name rule — one rule, shared, per Validation Rules -> Group Names
    // NOTE: The end anchor is \z, not $. PCRE's `$` also matches immediately BEFORE a final newline, so the
    //       `$` form accepts "editor\n" and "admin\n" — a name carrying a control character, and one that is
    //       NOT caught by _rejectReservedRole's strict comparison. \z is the true end of subject
    public const NAME_PATTERN = '/^[a-z0-9][a-z0-9_-]{0,63}\z/';

    // The permission string rule: non-empty, at most 128 characters, no whitespace
    public const PERMISSION_MAX_LENGTH = 128;

    // The identifier bootstrapAdmin keys its attempts under. It is that literal string: there is no account to key against.
    public const BOOTSTRAP_IDENTIFIER = 'bootstrap';

    // The four one-time purposes adminDeleteUser invalidates before the record goes
    public const DELETE_CASCADE_PURPOSES = [
        'email_verify', 'password_reset', 'email_change', 'email_change_revert',
    ];

    // Keys `adminUpdateUser` refuses outright — only name, status and roles are updatable
    public const ADMIN_UPDATE_FORBIDDEN = [
        'email', 'group_ids', 'password', 'password_hash', 'new_password',
        'totp_enabled', 'totp_secret_enc', 'totp_last_step',
        'pending_email', 'email_verified_at', 'email_verified',
    ];

    /* Instance Properties */
    private array $_policy;
    private Interfaces\Clock $_clock;
    private Interfaces\RandomSource $_random;
    private Interfaces\PasswordHasher $_hasher;
    private Interfaces\Mailer $_mailer;
    private Interfaces\UserStorage $_users;
    private Interfaces\RoleStorage $_roles;
    private Interfaces\GroupStorage $_groups;
    private Interfaces\PermissionStorage $_permissionStorage;
    private Interfaces\RefreshTokenStorage $_refreshTokens;
    private Interfaces\OneTimeTokenStorage $_oneTimeTokens;
    private Interfaces\RecoveryCodeStorage $_recoveryCodes;
    private Interfaces\LoginAttemptStorage $_loginAttempts;
    private Interfaces\UsedJTIStorage $_usedJTIs;
    private CTGPermissionService $_permissions;
    private CTGAuthOps $_auth;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes the same shared configuration map as CTGAuthOps, plus the bound CTGAuthOps instance
    public function __construct(array $config) {
        $this->_policy = CTGAuthOps::validateSharedConfig($config);

        $auth = $config['auth_operations'] ?? null;
        if (!$auth instanceof CTGAuthOps) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'auth_operations is not bound');
        }

        $this->_clock             = $config['clock'];
        $this->_random            = $config['random'];
        $this->_hasher            = $config['hasher'];
        $this->_mailer            = $config['mailer'];
        $this->_users             = $config['users'];
        $this->_roles             = $config['roles'];
        $this->_groups            = $config['groups'];
        $this->_permissionStorage = $config['permissions'];
        $this->_refreshTokens     = $config['refresh_tokens'];
        $this->_oneTimeTokens     = $config['one_time_tokens'];
        $this->_recoveryCodes     = $config['recovery_codes'];
        $this->_loginAttempts     = $config['login_attempts'];
        $this->_usedJTIs          = $config['used_jtis'];
        $this->_permissions       = $config['permission_service'];
        $this->_auth              = $auth;
    }

    /**
     *
     * Instance Methods — the bootstrap
     *
     */

    // :: {secret:STRING, email:STRING, password:STRING, ip:?STRING} -> profile
    // NOTE: The already-bootstrapped check is a LIVE check, not a latch — it refuses for exactly as long as some user holds `admin`
    public function bootstrapAdmin(array $input): array {
        $expected = $this->_policy['bootstrap_secret_hash'];
        if ($expected === null) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'bootstrap_secret_hash is not configured');
        }

        $this->_auth->checkAttempt(self::BOOTSTRAP_IDENTIFIER);

        $now = $this->_clock->now();
        if (!hash_equals($expected, hash('sha256', (string) ($input['secret'] ?? '')))) {
            $this->_loginAttempts->record(self::BOOTSTRAP_IDENTIFIER, $input['ip'] ?? null, false, $now);
            throw new CTGUserbaseError('INVALID_CREDENTIALS');
        }

        if ($this->_users->existsWithRole('admin') === true) {
            throw new CTGUserbaseError('ADMIN_EXISTS');
        }

        $email = $this->_requireEmail($input['email'] ?? '');
        $this->_requirePassword((string) ($input['password'] ?? ''));

        if ($this->_users->findByEmail($email) !== null) {
            throw new CTGUserbaseError('EMAIL_ALREADY_IN_USE');
        }

        $record = $this->_newUserRecord($email, (string) $input['password'], [
            'roles'             => ['admin'],
            'status'            => 'active',
            'email_verified_at' => $now,
        ]);
        $record['id'] = $this->_users->insert($record);

        $this->_loginAttempts->record(self::BOOTSTRAP_IDENTIFIER, $input['ip'] ?? null, true, $now);

        return $this->_profile($record);
    }

    /**
     *
     * Instance Methods — users
     *
     */

    // :: {actor:ARRAY, limit?:INT, offset?:INT} -> [profile]
    // A filtered listing: global authority lists everything, scoped-only authority lists what overlaps its membership, and the filtering happens IN STORAGE
    public function adminListUsers(array $input): array {
        $actor  = $this->_actor($input);
        $limit  = $this->_limit($input);
        $offset = $this->_offset($input);

        if ($this->_permissions->hasPermission($actor, 'users:read')) {
            $rows = $this->_users->list($limit, $offset);
        } elseif (in_array('users:read', $actor['scoped_permissions'] ?? [], true)) {
            $rows = $this->_users->listByGroups($actor['group_ids'] ?? [], $limit, $offset);
        } else {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }

        return array_values(array_map(fn(array $one): array => $this->_profile($one), $rows));
    }

    // :: {actor:ARRAY, user_id:STRING} -> profile
    public function adminGetUser(array $input): array {
        $actor = $this->_actor($input);
        $this->_requireAnyForm($actor, 'users:read');

        $user = $this->_users->findById((string) ($input['user_id'] ?? ''));
        $this->_requireOver($actor, 'users:read', $user, $user['group_ids'] ?? [], 'USER_NOT_FOUND');

        return $this->_profile($user);
    }

    // :: {actor:ARRAY, email:STRING, password:STRING, name?:?STRING, roles?:[STRING], status?:STRING, email_verified?:BOOL} -> profile
    // NOTE: Targetless — a user who does not exist yet is in no group, so a scoped-only holder of users:create cannot create users
    public function adminCreateUser(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'users:create');
        $this->_rejectGroupIds($input);

        $email = $this->_requireEmail($input['email'] ?? '');
        $this->_requirePassword((string) ($input['password'] ?? ''));
        // NOT `$name`: the role-delegation loop below binds that name, and the display name must survive it.
        $displayName = CTGAuthOps::requireName($input['name'] ?? null);

        $roles = array_key_exists('roles', $input) ? (array) $input['roles'] : ['user'];
        $roles = $this->_resolvedRoleNames($roles);
        foreach ($roles as $name) {
            if (!$this->_permissions->mayDelegateRole($actor, $name)) {
                throw new CTGUserbaseError('PERMISSION_DENIED');
            }
        }

        $status = $input['status'] ?? 'active';
        if (!in_array($status, CTGAuthOps::STATUSES, true)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'status must be one of ' . implode(', ', CTGAuthOps::STATUSES));
        }

        $verified = $input['email_verified'] ?? true;
        if (!is_bool($verified)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'email_verified must be a boolean');
        }

        if ($this->_users->findByEmail($email) !== null) {
            throw new CTGUserbaseError('EMAIL_ALREADY_IN_USE');
        }

        $record = $this->_newUserRecord($email, (string) $input['password'], [
            'name'              => $displayName,
            'roles'             => $roles,
            'status'            => $status,
            'email_verified_at' => $verified ? $this->_clock->now() : null,
        ]);
        $record['id'] = $this->_users->insert($record);

        return $this->_profile($record);
    }

    // :: {actor:ARRAY, user_id:STRING, name?:?STRING, status?:STRING, roles?:[STRING]} -> profile
    // NOTE: On any failure NOTHING is written — the update is all-or-nothing, so a partly-applied role list is not reachable
    public function adminUpdateUser(array $input): array {
        $actor = $this->_actor($input);
        $this->_requireAnyForm($actor, 'users:update');

        $user = $this->_users->findById((string) ($input['user_id'] ?? ''));
        $this->_requireOver($actor, 'users:update', $user, $user['group_ids'] ?? [], 'USER_NOT_FOUND');

        foreach (self::ADMIN_UPDATE_FORBIDDEN as $key) {
            if (array_key_exists($key, $input)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'the field "' . $key . '" is not updatable through adminUpdateUser');
            }
        }

        $fields = [];
        if (array_key_exists('name', $input)) {
            $fields['name'] = CTGAuthOps::requireName($input['name']);
        }

        $locking = false;
        if (array_key_exists('status', $input)) {
            if (!in_array($input['status'], CTGAuthOps::STATUSES, true)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'status must be one of ' . implode(', ', CTGAuthOps::STATUSES));
            }
            $fields['status'] = $input['status'];
            $locking = $input['status'] === 'locked' && $user['status'] !== 'locked';
        }

        if (array_key_exists('roles', $input)) {
            $desired = $this->_resolvedRoleNames((array) $input['roles']);
            $current = array_values($user['roles']);
            $moving  = array_merge(
                array_diff($desired, $current),
                array_diff($current, $desired)
            );
            foreach ($moving as $name) {
                if (!$this->_permissions->mayDelegateRole($actor, (string) $name)) {
                    throw new CTGUserbaseError('PERMISSION_DENIED');
                }
            }
            $fields['roles'] = $desired;
        }

        $now = $this->_clock->now();
        if ($fields !== []) {
            $fields['updated_at'] = $now;
            $this->_users->update((string) $user['id'], $fields);
        }
        if ($locking) {
            $this->_refreshTokens->revokeAllForUser((string) $user['id'], $now);
        }

        unset($fields['updated_at']);
        return $this->_profile(array_merge($user, $fields));
    }

    // :: {actor:ARRAY, user_id:STRING} -> {status:STRING}
    // NOTE: The cascade runs BEFORE the delete, so a failure partway through leaves the account present but stripped rather than absent with live credentials
    public function adminDeleteUser(array $input): array {
        $actor = $this->_actor($input);
        $this->_requireAnyForm($actor, 'users:delete');

        $user = $this->_users->findById((string) ($input['user_id'] ?? ''));
        $this->_requireOver($actor, 'users:delete', $user, $user['group_ids'] ?? [], 'USER_NOT_FOUND');

        $now = $this->_clock->now();
        $id  = (string) $user['id'];

        $this->_refreshTokens->revokeAllForUser($id, $now);
        foreach (self::DELETE_CASCADE_PURPOSES as $purpose) {
            $this->_oneTimeTokens->invalidateAllForUser($id, $purpose, $now);
        }
        $this->_recoveryCodes->deleteAllForUser($id);
        $this->_users->update($id, [
            'totp_secret_enc' => null,
            'totp_enabled'    => false,
            'totp_last_step'  => null,
            'updated_at'      => $now,
        ]);

        $this->_users->delete($id);

        return ['status' => 'deleted'];
    }

    /**
     *
     * Instance Methods — roles
     *
     */

    // :: {actor:ARRAY} -> [roleEntry]
    // The two reserved entries first, admin then user, then every stored role by name ascending
    public function listRoles(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'roles:read');

        $entries = [];
        foreach (CTGPermissionService::RESERVED_ROLES as $name) {
            $entries[] = [
                'name'        => $name,
                'permissions' => $this->_permissions->reservedPermissions($name) ?? [],
                'scoped'      => CTGPermissionService::RESERVED_ROLE_SCOPED,
                'reserved'    => true,
            ];
        }
        foreach ($this->_roles->list() as $role) {
            $entries[] = $this->_roleEntry($role);
        }
        return $entries;
    }

    // :: {actor:ARRAY, name:STRING, permissions:[STRING], scoped:BOOL} -> roleEntry
    public function createRole(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'roles:create');

        $name = $this->_requireName($input['name'] ?? null);
        $this->_rejectReservedRole($name);
        $scoped = $this->_requireScoped($input);

        $permissions = $this->_requireRegisteredPermissions($input['permissions'] ?? []);

        if (!$this->_permissions->mayGrant($actor, $permissions, $scoped)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }
        if ($this->_roles->findByName($name) !== null) {
            throw new CTGUserbaseError('ROLE_ALREADY_EXISTS');
        }

        $now = $this->_clock->now();
        $this->_roles->insert([
            'name'        => $name,
            'permissions' => $permissions,
            'scoped'      => $scoped,
            'created_at'  => $now,
            'updated_at'  => $now,
        ]);

        return [
            'name' => $name, 'permissions' => $permissions,
            'scoped' => $scoped, 'reserved' => false,
        ];
    }

    // :: {actor:ARRAY, name:STRING, permissions:[STRING], scoped:BOOL} -> roleEntry
    // NOTE: mayGrant is evaluated TWICE, once per form — over the role's current pair and over the submitted pair. Both must pass.
    public function updateRole(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'roles:update');

        $name = $this->_requireName($input['name'] ?? null);
        $this->_rejectReservedRole($name);
        $scoped = $this->_requireScoped($input);

        $permissions = $this->_requireRegisteredPermissions($input['permissions'] ?? []);

        $role = $this->_roles->findByName($name);
        if ($role === null) {
            throw new CTGUserbaseError('ROLE_NOT_FOUND', null, ['name' => $name]);
        }

        $currentOK   = $this->_permissions->mayGrant($actor, $role['permissions'], $role['scoped'] === true);
        $submittedOK = $this->_permissions->mayGrant($actor, $permissions, $scoped);
        if (!$currentOK || !$submittedOK) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }

        $this->_roles->update($name, $permissions, $scoped);

        return [
            'name' => $name, 'permissions' => $permissions,
            'scoped' => $scoped, 'reserved' => false,
        ];
    }

    // :: {actor:ARRAY, name:STRING} -> {status:STRING}
    // NOTE: The cascade is TWO storage calls, one per side, each made exactly once whatever the number of holders and conferring groups
    // NOTE: Both cascades run BEFORE the registry row goes, for the reason adminDeleteUser states: a failure partway through must leave
    //       the role PRESENT and its holders consistent, never absent with the name still stored. Deleting the row first and failing the
    //       cascade leaves holders carrying a name that resolves to nothing — and re-creating that name silently re-confers the NEW
    //       permissions on them, which is exactly what the doc's "Re-creating a deleted role to restore its holders: not possible" forbids
    public function deleteRole(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'roles:delete');

        $name = $this->_requireName($input['name'] ?? null);
        $this->_rejectReservedRole($name);

        $role = $this->_roles->findByName($name);
        if ($role === null) {
            throw new CTGUserbaseError('ROLE_NOT_FOUND', null, ['name' => $name]);
        }
        if (!$this->_permissions->mayGrant($actor, $role['permissions'], $role['scoped'] === true)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }

        $this->_users->removeRoleFromAll($name);
        $this->_groups->removeRoleFromAll($name);
        $this->_roles->delete($name);

        return ['status' => 'deleted'];
    }

    /**
     *
     * Instance Methods — the permission registry
     *
     */

    // :: {actor:ARRAY} -> [permissionEntry]
    // The twenty-two reserved entries first — admin's sixteen then user's six — then every registered permission by name ascending
    public function listPermissions(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'permissions:read');

        $entries = [];
        foreach (array_merge(CTGPermissionService::ADMIN_PERMISSIONS, CTGPermissionService::USER_PERMISSIONS) as $name) {
            $entries[] = ['id' => $name, 'name' => $name, 'reserved' => true];
        }
        foreach ($this->_registeredPermissions() as $record) {
            $entries[] = [
                'id' => (string) $record['id'], 'name' => (string) $record['name'], 'reserved' => false,
            ];
        }
        return $entries;
    }

    // :: {actor:ARRAY, name:STRING} -> permissionEntry
    // NOTE: Registering a capability grants it to nobody — it makes the string composable into roles, and nothing else
    public function createPermission(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'permissions:create');

        $name = $this->_requirePermissionString($input['name'] ?? null);
        if ($this->_isReservedPermission($name) || $this->_permissionStorage->findByName($name) !== null) {
            throw new CTGUserbaseError('PERMISSION_ALREADY_EXISTS');
        }

        $now = $this->_clock->now();
        $id  = bin2hex($this->_random->bytes(16));
        $this->_permissionStorage->insert([
            'id' => $id, 'name' => $name, 'created_at' => $now, 'updated_at' => $now,
        ]);

        return ['id' => $id, 'name' => $name, 'reserved' => false];
    }

    // :: {actor:ARRAY, name:STRING, new_name:STRING} -> permissionEntry
    // NOTE: BOTH names are validated as step 1 — before the reserved check and before any registry lookup. A malformed `name` is INVALID_ARGUMENT, never PERMISSION_NOT_FOUND.
    public function updatePermission(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'permissions:update');

        $name    = $this->_requirePermissionString($input['name'] ?? null);
        $newName = $this->_requirePermissionString($input['new_name'] ?? null);

        if ($this->_isReservedPermission($name)) {
            throw new CTGUserbaseError('PERMISSION_RESERVED');
        }

        $record = $this->_permissionStorage->findByName($name);
        if ($record === null) {
            throw new CTGUserbaseError('PERMISSION_NOT_FOUND', null, ['name' => $name]);
        }
        if ($this->_isReservedPermission($newName) || $this->_permissionStorage->findByName($newName) !== null) {
            throw new CTGUserbaseError('PERMISSION_ALREADY_EXISTS');
        }

        $this->_permissionStorage->rename((string) $record['id'], $newName);
        $this->_permissionStorage->renameInRoles($name, $newName);

        return ['id' => (string) $record['id'], 'name' => $newName, 'reserved' => false];
    }

    // :: {actor:ARRAY, name:STRING} -> {status:STRING}
    public function deletePermission(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'permissions:delete');

        $name = $this->_requirePermissionString($input['name'] ?? null);
        if ($this->_isReservedPermission($name)) {
            throw new CTGUserbaseError('PERMISSION_RESERVED');
        }

        $record = $this->_permissionStorage->findByName($name);
        if ($record === null) {
            throw new CTGUserbaseError('PERMISSION_NOT_FOUND', null, ['name' => $name]);
        }

        $this->_permissionStorage->delete((string) $record['id']);
        $this->_permissionStorage->removeFromRoles($name);

        return ['status' => 'deleted'];
    }

    /**
     *
     * Instance Methods — groups
     *
     */

    // :: {actor:ARRAY} -> [groupEntry]
    // The second filtered listing: global authority lists every group, scoped-only authority lists the ones the actor belongs to
    public function listGroups(array $input): array {
        $actor = $this->_actor($input);

        if ($this->_permissions->hasPermission($actor, 'groups:read')) {
            $rows = $this->_groups->list();
        } elseif (in_array('groups:read', $actor['scoped_permissions'] ?? [], true)) {
            $rows = $this->_groups->listByIds($actor['group_ids'] ?? []);
        } else {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }

        return array_values(array_map(fn(array $one): array => $this->_groupEntry($one), $rows));
    }

    // :: {actor:ARRAY, group_id:INT} -> groupEntry
    public function getGroup(array $input): array {
        $actor = $this->_actor($input);
        $this->_requireAnyForm($actor, 'groups:read');

        $group = $this->_groups->findById((int) ($input['group_id'] ?? 0));
        $this->_requireOver($actor, 'groups:read', $group, [(int) ($group['id'] ?? 0)], 'GROUP_NOT_FOUND');

        return $this->_groupEntry($group);
    }

    // :: {actor:ARRAY, name:STRING, roles?:[STRING]} -> groupEntry
    // NOTE: Targetless, exactly as adminCreateUser is — a group that does not exist is in no group, so a scoped-only holder of groups:create cannot create groups
    public function createGroup(array $input): array {
        $actor = $this->_actor($input);
        $this->_require($actor, 'groups:create');

        $name  = $this->_requireName($input['name'] ?? null);
        $roles = $this->_resolvedRoleNames(array_key_exists('roles', $input) ? (array) $input['roles'] : []);
        foreach ($roles as $roleName) {
            if (!$this->_permissions->mayDelegateRole($actor, $roleName)) {
                throw new CTGUserbaseError('PERMISSION_DENIED');
            }
        }
        if ($this->_groups->findByName($name) !== null) {
            throw new CTGUserbaseError('GROUP_ALREADY_EXISTS');
        }

        $now = $this->_clock->now();
        $id  = $this->_groups->insert([
            'name' => $name, 'roles' => $roles, 'created_at' => $now, 'updated_at' => $now,
        ]);

        return ['id' => $id, 'name' => $name, 'roles' => $roles];
    }

    // :: {actor:ARRAY, group_id:INT, name?:STRING, roles?:[STRING]} -> groupEntry
    // NOTE: The Subset-Rule gate covers the UNION of the group's current roles and the submitted list, and runs before either field is written
    public function updateGroup(array $input): array {
        $actor   = $this->_actor($input);
        $groupId = (int) ($input['group_id'] ?? 0);
        $this->_requireAnyForm($actor, 'groups:update');

        $group = $this->_groups->findById($groupId);
        $this->_requireOver($actor, 'groups:update', $group, [$groupId], 'GROUP_NOT_FOUND');

        $fields = [];
        if (array_key_exists('name', $input)) {
            $name  = $this->_requireName($input['name']);
            $other = $this->_groups->findByName($name);
            if ($other !== null && (int) $other['id'] !== (int) $group['id']) {
                throw new CTGUserbaseError('GROUP_ALREADY_EXISTS');
            }
            $fields['name'] = $name;
        }

        if (array_key_exists('roles', $input)) {
            $roles = $this->_resolvedRoleNames((array) $input['roles']);
            $union = array_values(array_unique(array_merge(array_values($group['roles']), $roles), SORT_STRING));
            foreach ($union as $roleName) {
                if (!$this->_permissions->mayDelegateRole($actor, (string) $roleName)) {
                    throw new CTGUserbaseError('PERMISSION_DENIED');
                }
            }
            $fields['roles'] = $roles;
        }

        if ($fields !== []) {
            $this->_groups->update((int) $group['id'], array_merge($fields, [
                'updated_at' => $this->_clock->now(),
            ]));
        }

        return $this->_groupEntry(array_merge($group, $fields));
    }

    // :: {actor:ARRAY, group_id:INT} -> {status:STRING}
    // NOTE: The membership cascade runs while the group still exists, so its count reports the members it actually stripped
    public function deleteGroup(array $input): array {
        $actor   = $this->_actor($input);
        $groupId = (int) ($input['group_id'] ?? 0);
        $this->_requireAnyForm($actor, 'groups:delete');

        $group = $this->_groups->findById($groupId);
        $this->_requireOver($actor, 'groups:delete', $group, [$groupId], 'GROUP_NOT_FOUND');

        if (!$this->_permissions->mayDelegateGroup($actor, $group)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }

        $this->_users->removeGroupFromAll((int) $group['id']);
        $this->_groups->delete((int) $group['id']);

        return ['status' => 'deleted'];
    }

    // :: {actor:ARRAY, group_id:INT, user_id:STRING} -> {status:STRING}
    public function addGroupMember(array $input): array {
        return $this->_moveMembership($input, true);
    }

    // :: {actor:ARRAY, group_id:INT, user_id:STRING} -> {status:STRING}
    public function removeGroupMember(array $input): array {
        return $this->_moveMembership($input, false);
    }

    /**
     *
     * Private Methods — the two-stage check
     *
     */

    // :: ARRAY, STRING -> VOID
    // Stage 1. Throws PERMISSION_DENIED before any storage is read.
    private function _requireAnyForm(array $actor, string $permission): void {
        if (!$this->_permissions->hasPermissionInAnyForm($actor, $permission)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }
    }

    // :: ARRAY, STRING, ?ARRAY, [INT], STRING -> VOID
    // Stage 2 plus the Missing-Target Rule: a global holder still gets the not-found, a scoped-only holder gets the refusal, and absent and foreign are the same observation
    private function _requireOver(
        array   $actor,
        string  $permission,
        ?array  $record,
        array   $targetGroupIds,
        string  $notFoundType
    ): void {
        if ($record === null) {
            throw new CTGUserbaseError(
                $this->_permissions->hasPermission($actor, $permission)
                    ? $notFoundType
                    : 'PERMISSION_DENIED'
            );
        }
        if (!$this->_permissions->hasPermissionOver($actor, $permission, $targetGroupIds)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }
    }

    // :: ARRAY, STRING -> VOID
    // The targetless form: a plain hasPermission, which no scoped grant can satisfy
    private function _require(array $actor, string $permission): void {
        if (!$this->_permissions->hasPermission($actor, $permission)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }
    }

    /**
     *
     * Private Methods
     *
     */

    // :: ARRAY, BOOL -> {status:STRING}
    // The membership carve-out, in its five normative steps. The authorization target is the GROUP; the user is looked up last and is not a target.
    private function _moveMembership(array $input, bool $adding): array {
        $actor   = $this->_actor($input);
        $groupId = (int) ($input['group_id'] ?? 0);
        $status  = $adding ? 'member_added' : 'member_removed';

        $this->_requireAnyForm($actor, 'groups:update');

        $group = $this->_groups->findById($groupId);
        $this->_requireOver($actor, 'groups:update', $group, [$groupId], 'GROUP_NOT_FOUND');

        if (!$this->_permissions->mayDelegateGroup($actor, $group)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }

        $user = $this->_users->findById((string) ($input['user_id'] ?? ''));
        if ($user === null) {
            throw new CTGUserbaseError('USER_NOT_FOUND');
        }

        $ids = array_values($user['group_ids']);
        $has = in_array($groupId, $ids, true);
        if ($adding === $has) {
            return ['status' => $status];
        }

        $ids = $adding
            ? array_merge($ids, [$groupId])
            : array_values(array_filter($ids, static fn(int $one): bool => $one !== $groupId));

        $this->_users->update((string) $user['id'], [
            'group_ids'  => $ids,
            'updated_at' => $this->_clock->now(),
        ]);

        return ['status' => $status];
    }

    // :: ARRAY -> ARRAY
    private function _actor(array $input): array {
        $actor = $input['actor'] ?? null;
        if (!is_array($actor)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'actor is required');
        }
        return $actor;
    }

    // :: ARRAY -> INT
    private function _limit(array $input): int {
        $limit = $input['limit'] ?? self::ADMIN_LIST_DEFAULT_LIMIT;
        if (!is_int($limit)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'limit must be an integer');
        }
        return max(1, min($limit, self::ADMIN_LIST_MAX_LIMIT));
    }

    // :: ARRAY -> INT
    private function _offset(array $input): int {
        $offset = $input['offset'] ?? 0;
        if (!is_int($offset)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'offset must be an integer');
        }
        return max(0, $offset);
    }

    // :: [STRING] -> [STRING]
    // Every submitted role name, validated, required to resolve, and deduplicated by first occurrence
    private function _resolvedRoleNames(array $names): array {
        $out = [];
        foreach ($names as $name) {
            $one = $this->_requireName($name);
            if ($this->_permissions->reservedPermissions($one) === null
                && $this->_roles->findByName($one) === null) {
                throw new CTGUserbaseError('ROLE_NOT_FOUND', null, ['name' => $one]);
            }
            $out[] = $one;
        }
        return array_values(array_unique($out, SORT_STRING));
    }

    // :: [STRING] -> [STRING]
    // Every submitted permission string, validated, required to be registered, and deduplicated by first occurrence
    private function _requireRegisteredPermissions(mixed $permissions): array {
        if (!is_array($permissions)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'permissions must be a list of strings');
        }
        $out = [];
        foreach ($permissions as $permission) {
            $one = $this->_requirePermissionString($permission);
            if (!$this->_permissions->isRegistered($one)) {
                throw new CTGUserbaseError('PERMISSION_NOT_FOUND', null, ['name' => $one]);
            }
            $out[] = $one;
        }
        return array_values(array_unique($out, SORT_STRING));
    }

    // :: VOID -> [ARRAY]
    // The registered half of the catalogue. A registry read that fails leaves the reserved entries resolving on their own, which is what the doc's case asserts.
    private function _registeredPermissions(): array {
        try {
            return $this->_permissionStorage->list();
        } catch (CTGUserbaseError $error) {
            throw $error;
        } catch (\Throwable) {
            return [];
        }
    }

    // :: MIXED -> STRING
    // The shared role and group name rule
    private function _requireName(mixed $name): string {
        if (!is_string($name) || preg_match(self::NAME_PATTERN, $name) !== 1) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'name must match ' . self::NAME_PATTERN);
        }
        return $name;
    }

    // :: MIXED -> STRING
    private function _requirePermissionString(mixed $permission): string {
        if (!is_string($permission)
            || $permission === ''
            || strlen($permission) > self::PERMISSION_MAX_LENGTH
            || preg_match('/\s/', $permission) === 1) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'a permission string is non-empty, at most ' . self::PERMISSION_MAX_LENGTH . ' characters, and carries no whitespace');
        }
        return $permission;
    }

    // :: STRING -> BOOL
    private function _isReservedPermission(string $name): bool {
        return in_array($name, CTGPermissionService::ADMIN_PERMISSIONS, true)
            || in_array($name, CTGPermissionService::USER_PERMISSIONS, true);
    }

    // :: STRING -> VOID
    private function _rejectReservedRole(string $name): void {
        if (in_array($name, CTGPermissionService::RESERVED_ROLES, true)) {
            throw new CTGUserbaseError('ROLE_RESERVED');
        }
    }

    // :: ARRAY -> BOOL
    // `scoped` is required and is never coerced: an absent value, a null, a string and an integer all fail
    private function _requireScoped(array $input): bool {
        if (!array_key_exists('scoped', $input) || !is_bool($input['scoped'])) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'scoped is required and must be a boolean');
        }
        return $input['scoped'];
    }

    // :: ARRAY -> VOID
    private function _rejectGroupIds(array $input): void {
        if (array_key_exists('group_ids', $input)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'group_ids is not writable from this operation');
        }
    }

    // :: STRING, STRING, ARRAY -> ARRAY
    // A user record in the Data Shapes key order, with every key present
    private function _newUserRecord(string $email, string $password, array $overrides): array {
        $now = $this->_clock->now();
        return array_merge([
            'id'                => '',
            'email'             => $email,
            'password_hash'     => $this->_hasher->hash($password),
            'name'              => null,
            'roles'             => ['user'],
            'group_ids'         => [],
            'status'            => 'active',
            'email_verified_at' => null,
            'totp_secret_enc'   => null,
            'totp_enabled'      => false,
            'totp_last_step'    => null,
            'pending_email'     => null,
            'created_at'        => $now,
            'updated_at'        => $now,
        ], $overrides);
    }

    // :: ARRAY -> roleEntry
    private function _roleEntry(array $role): array {
        return [
            'name'        => (string) $role['name'],
            'permissions' => array_values($role['permissions']),
            'scoped'      => $role['scoped'] === true,
            'reserved'    => false,
        ];
    }

    // :: ARRAY -> groupEntry
    private function _groupEntry(array $group): array {
        return [
            'id'    => (int) $group['id'],
            'name'  => (string) $group['name'],
            'roles' => array_values($group['roles']),
        ];
    }

    // :: ARRAY -> profile
    private function _profile(array $user): array {
        return [
            'id'             => (string) $user['id'],
            'email'          => (string) $user['email'],
            'name'           => $user['name'],
            'roles'          => array_values($user['roles']),
            'group_ids'      => array_values($user['group_ids']),
            'totp_enabled'   => $user['totp_enabled'] === true,
            'email_verified' => $user['email_verified_at'] !== null,
        ];
    }

    // :: MIXED -> STRING
    private function _requireEmail(mixed $email): string {
        $normalized = strtolower(trim((string) $email));
        if (strlen($normalized) > 254 || substr_count($normalized, '@') !== 1) {
            throw new CTGUserbaseError('EMAIL_INVALID');
        }
        [$local, $domain] = explode('@', $normalized, 2);
        if ($local === '' || strlen($local) > 64
            || $domain === '' || strlen($domain) > 255
            || !str_contains($domain, '.')
            || preg_match('/\s/', $normalized) === 1) {
            throw new CTGUserbaseError('EMAIL_INVALID');
        }
        return $normalized;
    }

    // :: STRING -> VOID
    // The same policy CTGAuthOps applies, over the same configuration map
    private function _requirePassword(string $password): void {
        $length = mb_strlen($password, 'UTF-8');
        if ($length < $this->_policy['password_min_length']) {
            throw new CTGUserbaseError('PASSWORD_TOO_SHORT');
        }
        if ($length > $this->_policy['password_max_length']) {
            throw new CTGUserbaseError('PASSWORD_TOO_LONG');
        }

        $failed = [];
        foreach (CTGAuthOps::COMPOSITION_RULES as $rule) {
            if (!$this->_policy['password_require_' . $rule]) {
                continue;
            }
            if (preg_match(CTGAuthOps::compositionPattern($rule), $password) !== 1) {
                $failed[] = $rule;
            }
        }
        if ($failed !== []) {
            throw new CTGUserbaseError('PASSWORD_POLICY_VIOLATION', null, ['failed' => $failed]);
        }
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgAdminOps
    public static function init(array $config): static {
        return new static($config);
    }

}
