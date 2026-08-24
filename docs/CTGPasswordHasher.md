# CTGPasswordHasher

`CTG\Userbase\Util\CTGPasswordHasher`

The production binding of the [`PasswordHasher`](Storage.md#passwordhasher)
contract, over PHP's `password_hash` / `password_verify`. It resolves the
algorithm, its options and the dummy hash **once** at construction and
reuses them for every call, which is what makes `dummyHash()` stable and
indistinguishable from a real hash.

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _algo | STRING\|INT | The algorithm constant; `PASSWORD_ARGON2ID` where available, `PASSWORD_BCRYPT` otherwise |
| _options | ARRAY | Cost parameters passed through to `password_hash` |
| _dummy | STRING | The memoized dummy, hashed once from 32 octets of the bound random source |

## Methods

### CONSTRUCTOR :: {random:randomSource, algo?:STRING|INT, options?:ARRAY} -> ctgPasswordHasher

`random` is required — an absent or wrongly typed binding is
`INVALID_ARGUMENT` naming it — and is drawn from exactly once, to build a
dummy hash of a value no user can hold. It takes **no clock**: unlike the
nine storages, this class stamps nothing.

```php
$hasher = new CTGPasswordHasher(['random' => $random]);
```

### ctgPasswordHasher.hash :: STRING -> STRING

The self-describing hash string. The plaintext is never trimmed,
normalized or case-folded.

```php
$hasher->hash('correcthorsebatterystaple');
// '$argon2id$v=19$m=65536,t=4,p=1$...'
```

### ctgPasswordHasher.verify :: STRING, STRING -> BOOL

Compares a plaintext against a hash without leaking content through
timing.

```php
$hasher->verify($submitted, $user['password_hash']);
```

### ctgPasswordHasher.dummyHash :: VOID -> STRING

A fixed, valid, well-formed hash carrying the same algorithm and cost
fields as any real one, stable for this hasher's lifetime. `login`
verifies against it when no account was found, so a wrong address and a
wrong password cost the same work.

```php
$hasher->verify($submitted, $hasher->dummyHash());   // always false
```

### CTGPasswordHasher.init :: ARRAY -> ctgPasswordHasher

Static factory over the same configuration map as the constructor.

```php
$hasher = CTGPasswordHasher::init(['random' => $random]);
```
