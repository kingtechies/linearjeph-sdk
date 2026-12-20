<?php
declare(strict_types=1);

namespace LinearJeph\Lof\Laravel;

use LinearJeph\Lof\Kobo;
use LinearJeph\Lof\LofException;

/** Shared behaviour of the `kobo` validation rule. */
trait KoboRuleBehavior
{
    public function __construct(private readonly ?int $min = 0, private readonly ?int $max = null)
    {
    }

    /** Laravel 10+ ValidationRule entry point. */
    public function validate(string $attribute, mixed $value, \Closure $fail): void
    {
        $msg = $this->problem($value);
        if ($msg !== null) {
            $fail(str_replace(':attribute', $attribute, $msg));
        }
    }

    /** Legacy Rule contract. */
    public function passes($attribute, $value): bool
    {
        return $this->problem($value) === null;
    }

    public function message(): string
    {
        return 'The :attribute must be a whole number of kobo (an integer, never a decimal).';
    }

    private function problem(mixed $value): ?string
    {
        try {
            $n = Kobo::check($value, ($this->min ?? 0) < 0);
        } catch (LofException) {
            return $this->message();
        }
        if ($this->min !== null && $n < $this->min) {
            return 'The :attribute must be at least ' . $this->min . ' kobo.';
        }
        if ($this->max !== null && $n > $this->max) {
            return 'The :attribute must be at most ' . $this->max . ' kobo.';
        }
        return null;
    }
}

if (interface_exists(\Illuminate\Contracts\Validation\ValidationRule::class)) {
    /** `'amount' => ['required', new KoboRule(min: 100, max: 500_000_000)]`: refuses floats and decimal strings. */
    final class KoboRule implements \Illuminate\Contracts\Validation\ValidationRule
    {
        use KoboRuleBehavior;
    }
} else {
    /** `'amount' => ['required', new KoboRule(min: 100, max: 500_000_000)]`: refuses floats and decimal strings. */
    final class KoboRule
    {
        use KoboRuleBehavior;
    }
}
