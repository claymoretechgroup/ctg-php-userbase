<?php
declare(strict_types=1);

namespace CTG\Userbase\Util;

use CTG\Userbase\CTGUserbaseError;

// RFC 4648 §6 base32, uppercase and unpadded — the one encoding whose output is part of this library's observable surface
// NOTE: Instantiable and injected like every other Util citizen; never reached for statically from inside a service
class CTGBase32Codec {

    /* Constants */

    // RFC 4648 §6 alphabet, uppercase, no padding
    public const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes nothing; the config argument exists so the class is constructed like every other Util citizen
    public function __construct(array $config = []) {
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> STRING
    // Raw octets to uppercase unpadded base32
    public function encode(string $bytes): string {
        if ($bytes === '') {
            return '';
        }
        $bits = '';
        $length = strlen($bytes);
        for ($index = 0; $index < $length; $index++) {
            $bits .= str_pad(decbin(ord($bytes[$index])), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::ALPHABET[(int) bindec(str_pad($chunk, 5, '0', STR_PAD_RIGHT))];
        }
        return $out;
    }

    // :: STRING -> STRING
    // Uppercase unpadded base32 to raw octets
    // NOTE: Throws INVALID_ARGUMENT on a character outside ALPHABET
    public function decode(string $text): string {
        if ($text === '') {
            return '';
        }
        $bits = '';
        $length = strlen($text);
        for ($index = 0; $index < $length; $index++) {
            $position = strpos(self::ALPHABET, $text[$index]);
            if ($position === false) {
                throw new CTGUserbaseError(
                    'INVALID_ARGUMENT',
                    'base32: character outside the RFC 4648 alphabet'
                );
            }
            $bits .= str_pad(decbin($position), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $chunk) {
            if (strlen($chunk) === 8) {
                $out .= chr((int) bindec($chunk));
            }
        }
        return $out;
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgBase32Codec
    public static function init(array $config = []): static {
        return new static($config);
    }

}
