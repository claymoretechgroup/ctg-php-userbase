# CTGSystemClock

`CTG\Userbase\Util\CTGSystemClock`

The production binding of the [`Clock`](Storage.md#clock) contract. It is
the **only** place in the library that reads the platform clock — every
comparison anywhere else derives from a bound `Clock`, which is what
makes a conformance run able to see and replace every time read.

## Methods

### CONSTRUCTOR :: ARRAY -> ctgSystemClock

Consumes nothing. The optional config argument exists so the class is
constructed like every other `Util` citizen.

```php
$clock = new CTGSystemClock();
```

### ctgSystemClock.now :: VOID -> INT

The current time in whole seconds since the epoch — `time()`.

```php
$clock->now();   // 1755907200
```

### CTGSystemClock.init :: ARRAY -> ctgSystemClock

Static factory. Takes the same optional config argument.

```php
$clock = CTGSystemClock::init();
```

## Notes

Substitute [`CTGFixedClock`](Testing.md#ctgfixedclock) in tests: it
implements the same contract, returns a value the case sets, and does not
advance unless the case advances it.
