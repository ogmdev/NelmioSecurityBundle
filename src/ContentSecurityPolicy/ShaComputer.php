<?php

declare(strict_types=1);

/*
 * This file is part of the Nelmio SecurityBundle.
 *
 * (c) Nelmio <hello@nelm.io>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Nelmio\SecurityBundle\ContentSecurityPolicy;

final class ShaComputer implements ShaComputerInterface
{
    private string $type;

    public function __construct(string $type)
    {
        if (!\in_array($type, ['sha256', 'sha384', 'sha512'], true)) {
            throw new \InvalidArgumentException(\sprintf('Type "%s" is not supported', $type));
        }

        $this->type = $type;
    }

    public function computeForScript(string $html): string
    {
        return $this->compute(InlineElementExtractor::extractSingleElementContent($html, 'script'));
    }

    public function computeForStyle(string $html): string
    {
        return $this->compute(InlineElementExtractor::extractSingleElementContent($html, 'style'));
    }

    private function compute(string $data): string
    {
        // the hash extension is always available since PHP 7.4, with these three algorithms
        return \sprintf('%s-%s', $this->type, base64_encode(hash($this->type, $data, true)));
    }
}
