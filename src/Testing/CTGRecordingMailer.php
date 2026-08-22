<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\Mailer;

// Conformance double for the Mailer port — send() appends {event, recipient, data} to a list the case inspects, and never throws unless the case makes it
class CTGRecordingMailer implements Mailer {

    /* Instance Properties */
    private array $_sent = [];
    private bool $_throwOnSend = false;
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: ARRAY -> $this
    // Takes no configuration; the argument exists so every Testing citizen constructs alike
    public function __construct(array $config = []) {
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING, STRING, ARRAY<STRING,MIXED> -> VOID
    // Records the dispatch, in call order
    // NOTE: Throws only when the case armed it, so the "a mailer failure never fails the flow" cases are expressible
    public function send(string $event, string $recipient, array $data): void {
        $this->_record('send');
        if ($this->_throwOnSend) {
            throw new \RuntimeException(static::class . ': forced failure on send()');
        }
        $this->_sent[] = ['event' => $event, 'recipient' => $recipient, 'data' => $data];
    }

    // :: VOID -> [{event:STRING, recipient:STRING, data:ARRAY}]
    // Returns every dispatch recorded since construction, in call order
    public function sent(): array {
        return $this->_sent;
    }

    // :: BOOL -> $this
    // Arms or disarms send() to throw
    // NOTE: A throwing send records nothing — the dispatch did not happen — but the call is still counted
    public function throwOnSend(bool $on): static {
        $this->_throwOnSend = $on;
        return $this;
    }

    // :: STRING -> INT
    // Returns how many times the named method has been invoked since construction; an unrecorded name is 0
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
    }

    // :: STRING -> $this
    // Arms the named method to throw on its next and every subsequent invocation
    public function throwOn(string $method): static {
        $this->_throwOn[$method] = true;
        return $this;
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING -> VOID
    // Counts the invocation, then throws when the method is armed
    private function _record(string $method): void {
        $this->_calls[$method] = ($this->_calls[$method] ?? 0) + 1;
        if (isset($this->_throwOn[$method])) {
            throw new \RuntimeException(static::class . ": forced failure on {$method}()");
        }
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgRecordingMailer
    public static function init(array $config = []): static {
        return new static($config);
    }

}
