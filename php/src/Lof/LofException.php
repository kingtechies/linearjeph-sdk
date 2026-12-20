<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Invalid identifier, money amount, key or parameter. Money overflow throws \OverflowException instead. */
class LofException extends \InvalidArgumentException
{
}
