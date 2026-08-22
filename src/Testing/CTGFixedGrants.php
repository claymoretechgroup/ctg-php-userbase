<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

// Builds the claim and GRANTS arrays the scoped-authority cases are written against, so a case naming an actor never hand-assembles three keys and omits one
// NOTE: Not a contract implementation and holds no storage — it is a fixture builder, instantiable and bound like every other Testing citizen
class CTGFixedGrants {

    /* Constants */
    public const DEFAULT_ISSUER   = 'ctg-userbase';
    public const DEFAULT_AUDIENCE = 'ctg-userbase-api';
    public const DEFAULT_SCOPE    = 'full';
    public const DEFAULT_SUBJECT  = 'u1';

    // Envelope values a fixture actor carries so the claim map has all ten keys; every one is overridable per call
    public const DEFAULT_IAT = 0;
    public const DEFAULT_EXP = 0;
    public const DEFAULT_JTI = '00000000000000000000000000000000';

    /* Instance Properties */
    private string $_issuer;
    private string $_audience;
    private string $_scope;

    // CONSTRUCTOR :: {issuer?:STRING, audience?:STRING, scope?:STRING} -> $this
    // Fixes the claim-envelope defaults every claims() call inherits
    public function __construct(array $config = []) {
        $this->_issuer   = (string) ($config['issuer']   ?? self::DEFAULT_ISSUER);
        $this->_audience = (string) ($config['audience'] ?? self::DEFAULT_AUDIENCE);
        $this->_scope    = (string) ($config['scope']    ?? self::DEFAULT_SCOPE);
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: {permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT], sub?:STRING, scope?:STRING, iat?:INT, exp?:INT, jti?:STRING} -> ARRAY
    // Returns a full claim array — all ten claim keys — under the fixed envelope
    // NOTE: Every absent list defaults to [], never to an absent key — a case that means "absent" must unset the key deliberately
    // NOTE: iat, exp and jti are envelope filler for an actor fixture; a case asserting on them supplies them
    public function claims(array $parts = []): array {
        return [
            'iss'                => $this->_issuer,
            'aud'                => $this->_audience,
            'sub'                => (string) ($parts['sub'] ?? self::DEFAULT_SUBJECT),
            'permissions'        => array_values($parts['permissions'] ?? []),
            'scoped_permissions' => array_values($parts['scoped_permissions'] ?? []),
            'group_ids'          => array_values($parts['group_ids'] ?? []),
            'scope'              => (string) ($parts['scope'] ?? $this->_scope),
            'iat'                => (int) ($parts['iat'] ?? self::DEFAULT_IAT),
            'exp'                => (int) ($parts['exp'] ?? self::DEFAULT_EXP),
            'jti'                => (string) ($parts['jti'] ?? self::DEFAULT_JTI),
        ];
    }

    // :: {permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT]} -> GRANTS
    // Returns the three-key GRANTS array, for handing straight to issue()
    public function grants(array $parts = []): array {
        return [
            'permissions'        => array_values($parts['permissions'] ?? []),
            'scoped_permissions' => array_values($parts['scoped_permissions'] ?? []),
            'group_ids'          => array_values($parts['group_ids'] ?? []),
        ];
    }

    // :: VOID -> STRING
    public function issuer(): string {
        return $this->_issuer;
    }

    // :: VOID -> STRING
    public function audience(): string {
        return $this->_audience;
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {issuer?:STRING, audience?:STRING, scope?:STRING} -> ctgFixedGrants
    public static function init(array $config = []): static {
        return new static($config);
    }

}
