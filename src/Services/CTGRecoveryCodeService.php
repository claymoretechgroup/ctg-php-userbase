<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// Mints, normalizes and redeems the single-use MFA recovery codes
// NOTE: generate() does not persist — storing the hashes is the calling flow's job, through RecoveryCodeStorage.replaceAllForUser
class CTGRecoveryCodeService {

    /* Instance Properties */
    private int $_count;
    private int $_bytes;
    private Interfaces\RecoveryCodeStorage $_recoveryCodes;
    private Interfaces\Clock $_clock;
    private Interfaces\RandomSource $_random;

    // CONSTRUCTOR :: {recovery_code_count:INT, recovery_code_bytes:INT, recovery_codes:recoveryCodeStorage, clock:clock, random:randomSource} -> $this
    // NOTE: Validates eagerly; every violation is INVALID_ARGUMENT at construction
    public function __construct(array $config) {
        $count = $config['recovery_code_count'] ?? 10;
        if (!is_int($count) || $count <= 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'recovery_code_count must be a positive integer');
        }
        $bytes = $config['recovery_code_bytes'] ?? 8;
        if (!is_int($bytes) || $bytes < 4) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'recovery_code_bytes must be an integer of at least 4');
        }
        $storage = $config['recovery_codes'] ?? null;
        if (!$storage instanceof Interfaces\RecoveryCodeStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'recovery_codes is not bound');
        }
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'clock is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'random is not bound');
        }

        $this->_count         = $count;
        $this->_bytes         = $bytes;
        $this->_recoveryCodes = $storage;
        $this->_clock         = $clock;
        $this->_random        = $random;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: VOID -> {codes:[STRING], hashes:[STRING]}
    // The plaintext codes in generation order, alongside their stored hashes in the same order
    public function generate(): array {
        $codes  = [];
        $hashes = [];
        for ($index = 0; $index < $this->_count; $index++) {
            $hex  = bin2hex($this->_random->bytes($this->_bytes));
            $half = intdiv(strlen($hex), 2);
            $code = substr($hex, 0, $half) . '-' . substr($hex, $half);
            $codes[]  = $code;
            $hashes[] = $this->_digest($code);
        }
        return ['codes' => $codes, 'hashes' => $hashes];
    }

    // :: STRING -> STRING
    // Removes every character that is not an ASCII letter or digit, then lowercases the result
    public function normalize(string $code): string {
        return strtolower(preg_replace('/[^A-Za-z0-9]/', '', $code) ?? '');
    }

    // :: STRING, STRING -> ARRAY
    // One lookup answers both questions: never issued is RECOVERY_CODE_INVALID, already spent is RECOVERY_CODE_ALREADY_USED
    public function redeem(string $userId, string $submittedCode): array {
        $record = $this->_recoveryCodes->findByHash($userId, $this->_digest($submittedCode));
        if ($record === null) {
            throw new CTGUserbaseError('RECOVERY_CODE_INVALID');
        }
        if ($record['used_at'] !== null) {
            throw new CTGUserbaseError('RECOVERY_CODE_ALREADY_USED');
        }
        $this->_recoveryCodes->markUsed($record['id'], $this->_clock->now());
        return $record;
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING -> STRING
    // The stored form of a code: sha256 of its normalized text, 64 lowercase hex
    private function _digest(string $code): string {
        return hash('sha256', $this->normalize($code));
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgRecoveryCodeService
    public static function init(array $config): static {
        return new static($config);
    }

}
