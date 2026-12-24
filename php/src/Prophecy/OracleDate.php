<?php
declare(strict_types=1);

namespace Linearjeph\Prophecy;

/** A calendar date for tool fields that take a day ("2027-01-31"). A plain DateTimeInterface is sent as date and time. */
final class OracleDate implements \JsonSerializable
{
    public function __construct(private readonly \DateTimeInterface $date)
    {
    }

    public function jsonSerialize(): string
    {
        return $this->date->format('Y-m-d');
    }
}
