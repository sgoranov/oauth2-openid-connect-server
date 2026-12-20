<?php
namespace OpenIDConnectServer\Test;

use OpenIDConnectServer\ClaimExtractor;
use OpenIDConnectServer\Entities\ClaimSetEntity;
use PHPUnit\Framework\TestCase;

class ClaimExtractorTest extends TestCase
{
    public function testDefaultClaimSetsExist(): void
    {
        $extractor = new ClaimExtractor();
        self::assertTrue($extractor->hasClaimSet('profile'));
        self::assertTrue($extractor->hasClaimSet('email'));
        self::assertTrue($extractor->hasClaimSet('address'));
        self::assertTrue($extractor->hasClaimSet('phone'));
    }

    public function testCanAddCustomClaimSet(): void
    {
        $claims = new ClaimSetEntity('custom', ['custom_claim']);
        $extractor = new ClaimExtractor([$claims]);
        self::assertTrue($extractor->hasClaimSet('custom'));

        $result = $extractor->extract(['custom'], ['custom_claim' => 'test']);
        self::assertSame('test', $result['custom_claim']);
    }

    public function testOverridingDefaultScopeThrowsStandardInvalidArgumentException(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ClaimExtractor([new ClaimSetEntity('profile', ['custom_claim'])]);
    }

    public function testCanGetClaimSet(): void
    {
        $extractor = new ClaimExtractor();
        $claimset = $extractor->getClaimSet('profile');
        self::assertSame('profile', $claimset->getScope());
        $claimset = $extractor->getClaimSet('unknown');
        self::assertNull($claimset);
    }

    public function testExtract(): void
    {
        $extractor = new ClaimExtractor();
        // no result
        $result = $extractor->extract(['custom'], ['custom_claim' => 'test']);
        self::assertEmpty($result);

        // result
        $result = $extractor->extract(['profile'], ['name' => 'Steve']);
        self::assertSame('Steve', $result['name']);

        // no result
        $result = $extractor->extract(['profile'], ['invalid' => 'Steve']);
        self::assertEmpty($result);
    }
}
