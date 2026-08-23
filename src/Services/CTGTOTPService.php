<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;
use CTG\Userbase\Util\CTGBase32Codec;
use OTPHP\TOTP;

// The TOTP wrapper: the engine derives codes, this service owns the window scan, the replay rule and the provisioning URI
// NOTE: otphp's own leeway is never used — it returns a boolean and would hide which step matched, which the replay ledger depends on
class CTGTOTPService {

    /* Constants */
    public const DIGITS     = [6, 7, 8];
    public const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

    // The octet width of a generated secret — RFC 4226's HMAC-SHA1 block-derived recommendation
    public const SECRET_BYTES = 20;

    /* Instance Properties */
    private int $_digits;
    private int $_period;
    private string $_algorithm;
    private int $_window;
    private string $_issuerLabel;
    private Interfaces\Clock $_clock;
    private Interfaces\RandomSource $_random;
    private CTGBase32Codec $_base32;

    // CONSTRUCTOR :: {totp_digits:INT, totp_period:INT, totp_algorithm:STRING, totp_window:INT, totp_issuer_label:STRING, clock:clock, random:randomSource, base32:ctgBase32Codec} -> $this
    // NOTE: Validates eagerly; every violation is INVALID_ARGUMENT at construction
    // NOTE: `base32` is a CTGBase32Codec instance, injected like every other Util citizen — never constructed in here
    public function __construct(array $config) {
        $digits = $config['totp_digits'] ?? 6;
        if (!is_int($digits) || !in_array($digits, self::DIGITS, true)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'totp_digits must be 6, 7 or 8');
        }
        $period = $config['totp_period'] ?? 30;
        if (!is_int($period) || $period <= 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'totp_period must be a positive integer');
        }
        $algorithm = $config['totp_algorithm'] ?? 'SHA1';
        if (!is_string($algorithm) || !in_array($algorithm, self::ALGORITHMS, true)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'totp_algorithm must be one of ' . implode(', ', self::ALGORITHMS));
        }
        $window = $config['totp_window'] ?? 1;
        if (!is_int($window) || $window < 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'totp_window must be a non-negative integer');
        }
        $issuerLabel = $config['totp_issuer_label'] ?? null;
        if (!is_string($issuerLabel) || $issuerLabel === '') {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'totp_issuer_label must be a non-empty string');
        }
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'clock is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'random is not bound');
        }
        $base32 = $config['base32'] ?? null;
        if (!$base32 instanceof CTGBase32Codec) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'base32 is not bound');
        }

        $this->_digits      = $digits;
        $this->_period      = $period;
        $this->_algorithm   = $algorithm;
        $this->_window      = $window;
        $this->_issuerLabel = $issuerLabel;
        $this->_clock       = $clock;
        $this->_random      = $random;
        $this->_base32      = $base32;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: VOID -> STRING
    // Twenty raw octets rendered per RFC 4648 §6, uppercase and unpadded
    public function generateSecret(): string {
        return $this->_base32->encode($this->_random->bytes(self::SECRET_BYTES));
    }

    // :: STRING, STRING -> STRING
    // The doc's exact otpauth URI — built here rather than by the engine, which omits parameters equal to its own defaults
    public function provisioningURI(string $secret, string $accountLabel): string {
        $issuer = rawurlencode($this->_issuerLabel);
        return 'otpauth://totp/' . $issuer . ':' . rawurlencode($accountLabel)
            . '?secret=' . $secret
            . '&issuer=' . $issuer
            . '&algorithm=' . $this->_algorithm
            . '&digits=' . $this->_digits
            . '&period=' . $this->_period;
    }

    // :: STRING, STRING, ?INT -> {valid:BOOL, time_step:INT}
    // NOTE: Failure throws — TOTP_CODE_INVALID for a bad format or no match, TOTP_CODE_REPLAYED for a step at or below the ledger
    public function verify(string $secret, string $code, ?int $lastAcceptedStep = null): array {
        $submitted = preg_replace('/\s+/', '', $code) ?? '';
        if (preg_match('/^[0-9]{' . $this->_digits . '}$/', $submitted) !== 1) {
            throw new CTGUserbaseError('TOTP_CODE_INVALID');
        }

        $engine = $this->_engine($secret);
        $current = intdiv($this->_clock->now(), $this->_period);
        $matched = null;
        for ($step = $current - $this->_window; $step <= $current + $this->_window; $step++) {
            if (hash_equals($engine->at($step * $this->_period), $submitted)) {
                $matched = $step;
                break;
            }
        }
        if ($matched === null) {
            throw new CTGUserbaseError('TOTP_CODE_INVALID');
        }
        if ($lastAcceptedStep !== null && $matched <= $lastAcceptedStep) {
            throw new CTGUserbaseError('TOTP_CODE_REPLAYED');
        }

        return ['valid' => true, 'time_step' => $matched];
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING -> totp
    // A fresh engine per call, constrained to the configured digits, period and algorithm every time
    // NOTE: at() takes an explicit timestamp, so the engine's internal clock is never consulted
    private function _engine(string $secret): TOTP {
        $engine = TOTP::createFromSecret($secret);
        $engine->setDigits($this->_digits);
        $engine->setPeriod($this->_period);
        $engine->setDigest(strtolower($this->_algorithm));
        return $engine;
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgTOTPService
    public static function init(array $config): static {
        return new static($config);
    }

}
