# ctg-php-userbase

JWT access tokens, rotating refresh tokens, TOTP MFA, and
permission-based authorization — the PHP implementation of the userbase
design doc.

The specification is `docs/spec.md` and it is the source of truth for
behavior. This repository is currently **scaffolded, not implemented**:
`src/` holds the directory skeleton from the spec's File structure
section and nothing else. Build order is the spec's Implementation
Order section.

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

`make test` runs `php tests/run.php` in the web container. With no test
files present it reports `Files: 0/0 passed` and exits 0.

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
