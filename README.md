# ctg-php-userbase

JWT access tokens, rotating refresh tokens, TOTP MFA, and
permission-based authorization — the PHP implementation of the userbase
design doc.

The specification is `docs/spec.md` and it is the source of truth for
behavior. The design doc it implements lives in the shared `design-docs/`
directory.

**Status: implemented.** `src/` holds the fourteen `Interfaces`, the five
`Services`, the five `Util` bindings, the nine `Storage` classes, the
endpoint layer, and the conformance doubles under `Testing`; `public/`
holds the 28 entry points and `bootstrap.php` the deployment wiring.

The conformance suite is **788/791 pipelines green**. The three reds are
deliberate: they are open design questions recorded in the final
Arbitration section of `DECISIONS-08-22-26.md`, not test defects, and no
assertion has been weakened to hide them. Every implementation judgment
call is logged in that same file.

## Layout

```
composer.json        pinned deps, PSR-4 map (spec → Pinned Dependencies)
docs/spec.md         the specification
schema/mysql.sql     the ten-table DDL, verbatim from spec → MySQL Schema
src/                 library source (Interfaces, Services, Util,
                     Storage, Endpoints, Testing)
tests/               conformance pipelines; run.php is the ctg-php-test
                     basic runner
public/              28 entry-point files (implementation)
bootstrap.php        deployment wiring template (implementation)
lib/                 vendored CTG siblings — gitignored
staging/             container fixture — gitignored
```

`lib/` holds working-tree copies of `ctg-php-db` (2.0.0),
`ctg-php-api-server` (2.0.0) and `ctg-php-test` (2.2.0), mapped by PSR-4
rather than installed from Packagist. It is gitignored, so a fresh clone
must repopulate it before `composer install` will resolve `ctg/php-test`.

## Staging

`staging/` is a copy of `ctg-php-staging` with three local changes:

- **`web` mounts the repository root** at `/var/www/html` (the template
  mounts its own `src/`), so `make test` runs this project's suite.
- **The `db` service is `mysql:8.0`**, not the template's `mariadb:11` —
  the spec's Testing Posture names a MySQL 8.0 container as the staging
  fixture. `schema/mysql.sql` is bind-mounted into
  `/docker-entrypoint-initdb.d/01-schema.sql`, so the ten tables exist
  on first DB start and there is one copy of the DDL.
- **`docker/apache/Dockerfile` installs `libzip-dev` + `ext-zip`** (and
  `libsodium-dev` + `ext-sodium`). The shared base image has neither,
  and this is the first CTG PHP library with runtime composer
  dependencies, so without the zip extension `composer install` cannot
  unpack `firebase/php-jwt` or `spomky-labs/otphp`. The override is
  local by design and is not pushed upstream.

Ports (registered in `staging/.env.example`): **web 8096**,
**phpMyAdmin 8097**, **MySQL 3318**.

### Bring it up

```bash
cd staging
cp .env.example .env        # already present in a working clone
make build
make up
make composer CMD="install"
make test
```

`make test` runs `php tests/run.php` in the web container over all 69
test files. It takes roughly five minutes and currently reports
`Pipelines: 788/791 passed (3 failed)`, exiting non-zero on those three
— see Status above.

Other targets: `make shell-web`, `make shell-db`, `make logs`,
`make reset` (wipes the DB volume, re-runs the schema), `make down`.

## Dependencies

The CTG zero-dependency rule is suspended for exactly two packages,
because the design doc mandates delegating both protocols:
`firebase/php-jwt` (**^7.0**, RFC 7519) and `spomky-labs/otphp` (^11.3,
RFC 6238/4226). The JWT pin was `^6.10` in the spec as first written;
CVE-2025-45769 covers all of `<7.0.0`, so the range was withdrawn and the
spec's Engine Bindings section is written against the installed 7.x
source. Nothing else — in particular
`paragonie/constant_time_encoding` arrives transitively via otphp and is
deliberately not used; base32 is `Util\CTGBase32Codec`.

## Deploying

`bootstrap.php` is a **template**, not a finished deployment. Two things
in it must be replaced before it serves real traffic:

- **The `Mailer`.** The default delivers nothing — it writes a line to
  the SAPI error log with the payload's token values redacted, which is
  enough to see that a dispatch happened and useless for completing a
  password reset. Bind a real one.
- **Nothing else is optional.** Every `USERBASE_*` value below is
  required and the file throws at wiring time if one is missing.

| Variable | Meaning |
|----------|---------|
| `DB_HOST` / `DB_NAME` / `DB_USER` / `DB_PASSWORD` | the MySQL 8.0 connection; `DB_HOST` defaults to `db` |
| `USERBASE_ISSUER` / `USERBASE_AUDIENCE` | the `iss` and `aud` claims the verifier pins |
| `USERBASE_ACTIVE_KEY_ID` / `USERBASE_SIGNING_KEY` | the HS256 keyring; the secret is at least 32 octets |
| `USERBASE_SECRETBOX_KEY` | 32 raw octets, base64-encoded — the TOTP secret cipher's key |
| `USERBASE_TOTP_LABEL` | the issuer label in the `otpauth://` provisioning URI |
| `USERBASE_CORS_ORIGINS` | comma-separated exact origins. **`*` is refused**: this API sends the refresh cookie, and a wildcard origin cannot be combined with credentials |
| `USERBASE_MAX_BODY_SIZE` | request body ceiling in octets; defaults to 1048576 |
| `USERBASE_BOOTSTRAP_SECRET_HASH` | optional, 64 lowercase hex — the SHA-256 of the console setup secret. Absent, `POST /admin/bootstrap` is unreachable |
| `USERBASE_EXPOSE_ERROR_DETAILS` | `true` puts a typed error's `details` map on the wire. Leave it unset in production |

The document root is `public/`; `bootstrap.php` sits one directory above
it and is never servable.
