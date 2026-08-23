<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// Role and group resolution, the permission registry's existence test, and the pure claim predicates every authorization decision is made with
// NOTE: The two reserved roles and the twenty-two reserved permissions are fixed in code and are never rows in storage
class CTGPermissionService {

    /* Constants */

    // Sixteen entries: four resource families, four verbs each, in this order
    // NOTE: `groups:*` is LAST because it was appended — the order is pinned by conformance cases and must not be resorted
    public const ADMIN_PERMISSIONS = [
        'users:read','users:create','users:update','users:delete',
        'roles:read','roles:create','roles:update','roles:delete',
        'permissions:read','permissions:create','permissions:update','permissions:delete',
        'groups:read','groups:create','groups:update','groups:delete',
    ];
    public const USER_PERMISSIONS = [
        'profile:read','profile:update','password:change',
        'email:change','mfa:manage','sessions:manage',
    ];
    public const RESERVED_ROLES = ['admin', 'user'];

    // Both reserved roles are unscoped, fixed in code, and cannot be made scoped by any route
    public const RESERVED_ROLE_SCOPED = false;

    // The permission whose possession widens mayGrant over any list
    public const WIDENING_PERMISSION = 'permissions:create';

    /* Instance Properties */
    private Interfaces\RoleStorage $_roles;
    private Interfaces\GroupStorage $_groups;
    private Interfaces\PermissionStorage $_permissions;

    // CONSTRUCTOR :: {roles:roleStorage, groups:groupStorage, permissions:permissionStorage} -> $this
    // NOTE: Nothing is validated beyond the presence of all three bindings; any absent one is INVALID_ARGUMENT at construction
    public function __construct(array $config) {
        $roles = $config['roles'] ?? null;
        if (!$roles instanceof Interfaces\RoleStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'roles is not bound');
        }
        $groups = $config['groups'] ?? null;
        if (!$groups instanceof Interfaces\GroupStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'groups is not bound');
        }
        $permissions = $config['permissions'] ?? null;
        if (!$permissions instanceof Interfaces\PermissionStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'permissions is not bound');
        }

        $this->_roles       = $roles;
        $this->_groups      = $groups;
        $this->_permissions = $permissions;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: [STRING], [INT] -> [STRING]
    // Direct roles first, then each group's roles in group order; deduplicated by first occurrence
    // NOTE: An id naming no group contributes nothing and is not an error
    public function effectiveRoles(array $roleNames, array $groupIds): array {
        $all = array_values($roleNames);
        foreach ($groupIds as $groupId) {
            $group = $this->_groups->findById((int) $groupId);
            if ($group === null) {
                continue;
            }
            foreach ($group['roles'] as $name) {
                $all[] = $name;
            }
        }
        return array_values(array_unique($all, SORT_STRING));
    }

    // :: [STRING] -> [STRING]
    // Every named role's permissions in input order, deduplicated by first occurrence
    // NOTE: A name that resolves to nothing contributes nothing, raises nothing and writes nothing
    public function resolvePermissions(array $roleNames): array {
        $all = [];
        foreach ($roleNames as $name) {
            $reserved = $this->reservedPermissions((string) $name);
            if ($reserved !== null) {
                foreach ($reserved as $permission) {
                    $all[] = $permission;
                }
                continue;
            }
            $role = $this->_roles->findByName((string) $name);
            if ($role === null) {
                continue;
            }
            foreach ($role['permissions'] as $permission) {
                $all[] = $permission;
            }
        }
        return array_values(array_unique($all, SORT_STRING));
    }

    // :: [STRING], [INT] -> GRANTS
    // The three lists a token carries: the two permission lists disjoint with global subsuming scoped, and the membership canonicalized
    public function resolveGrants(array $roleNames, array $groupIds): array {
        $ids = array_values(array_unique($groupIds, SORT_REGULAR));
        sort($ids);

        $effective = $this->effectiveRoles($roleNames, $ids);

        $unscoped = [];
        $scoped   = [];
        foreach ($effective as $name) {
            if (in_array($name, self::RESERVED_ROLES, true)) {
                $unscoped[] = $name;
                continue;
            }
            $role = $this->_roles->findByName((string) $name);
            if ($role === null) {
                continue;
            }
            if ($role['scoped'] === true) {
                $scoped[] = $name;
                continue;
            }
            $unscoped[] = $name;
        }

        $permissions = $this->resolvePermissions($unscoped);
        $scopedPermissions = array_values(array_diff($this->resolvePermissions($scoped), $permissions));

        return [
            'permissions'        => $permissions,
            'scoped_permissions' => $scopedPermissions,
            'group_ids'          => $ids,
        ];
    }

    // :: ARRAY, STRING -> BOOL
    // Reads claims.permissions and NOTHING else — a permission present only in claims.scoped_permissions never satisfies it
    public function hasPermission(array $claims, string $permission): bool {
        return $this->_listHas($claims, 'permissions', $permission);
    }

    // :: ARRAY, STRING -> BOOL
    // Stage 1 of every target-ful check: either list satisfies it
    public function hasPermissionInAnyForm(array $claims, string $permission): bool {
        return $this->_listHas($claims, 'permissions', $permission)
            || $this->_listHas($claims, 'scoped_permissions', $permission);
    }

    // :: ARRAY, STRING, [INT] -> BOOL
    // Stage 2: global authority, or scoped authority plus a non-empty intersection with claims.group_ids
    public function hasPermissionOver(array $claims, string $permission, array $targetGroupIds): bool {
        if ($this->hasPermission($claims, $permission)) {
            return true;
        }
        if (!$this->_listHas($claims, 'scoped_permissions', $permission)) {
            return false;
        }
        $memberships = $claims['group_ids'] ?? null;
        if (!is_array($memberships)) {
            return false;
        }
        return array_intersect($targetGroupIds, $memberships) !== [];
    }

    // :: ARRAY, [STRING], ?BOOL -> BOOL
    // May this actor place this authority, in this form, into a role, a group, or a user?
    // NOTE: The permissions:create widening is tested with hasPermission in BOTH forms — a scoped-only holder gets no widening
    public function mayGrant(array $actor, array $permissions, bool $scoped = false): bool {
        if ($this->hasPermission($actor, self::WIDENING_PERMISSION)) {
            return true;
        }
        foreach ($permissions as $permission) {
            $held = $scoped
                ? $this->hasPermissionInAnyForm($actor, (string) $permission)
                : $this->hasPermission($actor, (string) $permission);
            if (!$held) {
                return false;
            }
        }
        return true;
    }

    // :: ARRAY, STRING -> BOOL
    // The one predicate in the family that reads storage: it must know both what the role confers and whether it is scoped
    public function mayDelegateRole(array $actor, string $roleName): bool {
        if (in_array($roleName, self::RESERVED_ROLES, true)) {
            return $this->mayGrant($actor, $this->resolvePermissions([$roleName]), self::RESERVED_ROLE_SCOPED);
        }
        $role = $this->_roles->findByName($roleName);
        if ($role === null) {
            return $this->mayGrant($actor, [], false);
        }
        return $this->mayGrant($actor, $this->resolvePermissions([$roleName]), $role['scoped'] === true);
    }

    // :: ARRAY, ARRAY -> BOOL
    // True when mayDelegateRole holds for every name in $group['roles']
    public function mayDelegateGroup(array $actor, array $group): bool {
        foreach ($group['roles'] ?? [] as $roleName) {
            if (!$this->mayDelegateRole($actor, (string) $roleName)) {
                return false;
            }
        }
        return true;
    }

    // :: STRING -> BOOL
    // The registry's existence test — the reserved set first and without a storage read, storage second
    public function isRegistered(string $permission): bool {
        if (in_array($permission, self::ADMIN_PERMISSIONS, true)
            || in_array($permission, self::USER_PERMISSIONS, true)) {
            return true;
        }
        return $this->_permissions->findByName($permission) !== null;
    }

    // :: STRING -> [STRING]|NULL
    // The fixed permission list for `admin` or for `user`, in the stated order; null for any other name
    // NOTE: The returned list is a copy — PHP arrays are value types, so mutating it cannot reach the library
    public function reservedPermissions(string $roleName): ?array {
        return match ($roleName) {
            'admin' => self::ADMIN_PERMISSIONS,
            'user'  => self::USER_PERMISSIONS,
            default => null,
        };
    }

    /**
     *
     * Private Methods
     *
     */

    // :: ARRAY, STRING, STRING -> BOOL
    // Strict membership in one claim list; an absent, null, or non-list claim yields false rather than a warning
    private function _listHas(array $claims, string $key, string $permission): bool {
        $list = $claims[$key] ?? null;
        return is_array($list) && in_array($permission, $list, true);
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgPermissionService
    public static function init(array $config): static {
        return new static($config);
    }

}
