<?php

namespace DazzaDev\SifenSigner\Tests;

use DazzaDev\SifenSigner\Certificate;
use DazzaDev\SifenSigner\Exceptions\CertificateException;
use DazzaDev\SifenSigner\Exceptions\SignatureException;
use DazzaDev\SifenSigner\Signer;
use DazzaDev\SifenSigner\Verifier;
use DOMDocument;
use DOMXPath;
use PHPUnit\Framework\TestCase;

class SignerTest extends TestCase
{
    private const PASSWORD = 'secreto';

    /**
     * @var string[]
     */
    private array $files = [];

    protected function tearDown(): void
    {
        array_map('unlink', array_filter($this->files, 'is_file'));
    }

    /**
     * Create a self-signed certificate for the given subject serialNumber and return its .p12 path
     */
    private function pkcs12(string $serialNumber = 'RUC80069563-1'): string
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => 'EMPRESA DE PRUEBA S.A.', 'serialNumber' => $serialNumber, 'countryName' => 'PY'], $key, ['digest_alg' => 'sha256']);
        $certificate = openssl_csr_sign($csr, null, $key, 365, ['digest_alg' => 'sha256']);

        openssl_pkcs12_export($certificate, $content, $key, self::PASSWORD);

        $path = $this->tempFile('.p12');
        file_put_contents($path, $content);

        return $path;
    }

    /**
     * Reserve a temporary file removed after the test
     */
    private function tempFile(string $extension): string
    {
        $base = tempnam(sys_get_temp_dir(), 'sifen-signer-');
        $this->files[] = $base;
        $this->files[] = $base.$extension;

        return $base.$extension;
    }

    /**
     * Read a fixture
     */
    private function fixture(string $name): string
    {
        return (string) file_get_contents(__DIR__.'/Fixtures/'.$name);
    }

    /**
     * XPath with the SIFEN and xmldsig prefixes
     */
    private function xpath(DOMDocument $document): DOMXPath
    {
        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('s', Signer::SIFEN_NS);
        $xpath->registerNamespace('ds', Signer::DSIG_NS);

        return $xpath;
    }

    public function test_signs_the_de_after_the_de_node(): void
    {
        $signer = Signer::fromPkcs12($this->pkcs12(), self::PASSWORD);
        $signed = $signer->sign($this->fixture('rde.xml'));
        $xpath = $this->xpath($signed);

        $this->assertSame('Signature', $signed->documentElement->lastChild->localName);
        $this->assertSame('DE', $signed->documentElement->lastChild->previousSibling->localName);
        $this->assertSame('#01800695631001001000000122026120211234567893', $xpath->evaluate('string(//ds:Reference/@URI)'));
        $this->assertSame($signer->getDigestValue(), $xpath->evaluate('string(//ds:DigestValue)'));
        $this->assertSame(Signer::C14N, $xpath->evaluate('string(//ds:CanonicalizationMethod/@Algorithm)'));
        $this->assertSame(0, $xpath->query('//ds:X509IssuerSerial | //ds:KeyValue')->length);

        Verifier::verify($signed->saveXML());
    }

    public function test_digest_is_the_exclusive_c14n_of_the_de(): void
    {
        $signer = Signer::fromPkcs12($this->pkcs12(), self::PASSWORD);
        $signer->sign($this->fixture('rde.xml'));

        $unsigned = new DOMDocument;
        $unsigned->loadXML($this->fixture('rde.xml'));
        $de = $this->xpath($unsigned)->query('//s:DE')->item(0);
        $canonical = $de->C14N(true, false);

        $this->assertStringStartsWith('<DE xmlns="http://ekuatia.set.gov.py/sifen/xsd" Id="', $canonical);
        $this->assertStringNotContainsString('xmlns:xsi', $canonical);
        $this->assertSame(base64_encode(hash('sha256', $canonical, true)), $signer->getDigestValue());
    }

    public function test_signs_an_event(): void
    {
        $signed = Signer::fromPkcs12($this->pkcs12(), self::PASSWORD)->sign($this->fixture('event.xml'));
        $xpath = $this->xpath($signed);

        $this->assertSame('#15', $xpath->evaluate('string(//ds:Reference/@URI)'));
        $this->assertSame('Signature', $xpath->query('//s:rGesEve')->item(0)->lastChild->localName);

        Verifier::verify($signed->saveXML());
    }

    public function test_tampered_document_fails_verification(): void
    {
        $signed = Signer::fromPkcs12($this->pkcs12(), self::PASSWORD)->sign($this->fixture('rde.xml'))->saveXML();

        $this->expectException(SignatureException::class);
        $this->expectExceptionMessage('DigestValue');

        Verifier::verify(str_replace('<dTotGralOpe>150000</dTotGralOpe>', '<dTotGralOpe>1500</dTotGralOpe>', $signed));
    }

    public function test_tampered_signed_info_fails_verification(): void
    {
        $signed = Signer::fromPkcs12($this->pkcs12(), self::PASSWORD)->sign($this->fixture('rde.xml'));
        $signed->getElementsByTagNameNS(Signer::DSIG_NS, 'Reference')->item(0)->setAttribute('URI', '#01800695631001001000000122026120211234567893 ');

        $this->expectException(SignatureException::class);

        Verifier::verify($signed);
    }

    public function test_certificate_of_another_ruc_is_rejected(): void
    {
        $this->expectException(CertificateException::class);

        Signer::fromPkcs12($this->pkcs12('RUC80000001-3'), self::PASSWORD)->sign($this->fixture('rde.xml'));
    }

    public function test_already_signed_xml_is_rejected(): void
    {
        $signer = Signer::fromPkcs12($this->pkcs12(), self::PASSWORD);
        $signed = $signer->sign($this->fixture('rde.xml'));

        $this->expectException(SignatureException::class);

        $signer->sign($signed);
    }

    public function test_wrong_password_is_rejected(): void
    {
        $this->expectException(CertificateException::class);

        Certificate::fromPkcs12($this->pkcs12(), 'otra');
    }

    public function test_legacy_rc2_pkcs12_is_read_with_the_openssl_command(): void
    {
        $key = $this->tempFile('.key');
        $certificate = $this->tempFile('.crt');
        $legacy = $this->tempFile('.p12');

        exec(sprintf(
            'openssl req -x509 -newkey rsa:2048 -nodes -keyout %s -out %s -days 30 -subj %s 2>&1 && openssl pkcs12 -export -legacy -inkey %s -in %s -out %s -passout pass:%s 2>&1',
            escapeshellarg($key), escapeshellarg($certificate), escapeshellarg('/CN=PRUEBA/serialNumber=RUC80069563-1/C=PY'),
            escapeshellarg($key), escapeshellarg($certificate), escapeshellarg($legacy), self::PASSWORD
        ), $output, $code);

        if ($code !== 0) {
            $this->markTestSkipped('El comando openssl no puede crear un PKCS#12 legacy.');
        }

        $signed = Signer::fromPkcs12($legacy, self::PASSWORD)->sign($this->fixture('rde.xml'));

        Verifier::verify($signed);
        $this->addToAssertionCount(1);
    }

    public function test_certificate_ruc_is_read_from_the_serial_number(): void
    {
        $this->assertSame('80069563', Certificate::fromPkcs12($this->pkcs12(), self::PASSWORD)->getRuc());
        $this->assertNull(Certificate::fromPkcs12($this->pkcs12('CI1234567'), self::PASSWORD)->getRuc());
    }

    public function test_natural_person_certificate_ruc_is_read_from_the_alternative_name(): void
    {
        $config = $this->tempFile('.cnf');
        file_put_contents($config, implode("\n", [
            '[req]', 'distinguished_name = dn', '[dn]',
            '[natural_person]', 'subjectAltName = dirName:representative',
            '[representative]', 'title = REPRESENTANTE LEGAL', 'serialNumber = RUC80069563-1', 'O = EMPRESA DE PRUEBA S.A.',
        ]));
        $options = ['digest_alg' => 'sha256', 'config' => $config, 'x509_extensions' => 'natural_person'];

        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => 'JUAN PEREZ', 'serialNumber' => 'CI1234567', 'countryName' => 'PY'], $key, $options);
        openssl_pkcs12_export(openssl_csr_sign($csr, null, $key, 365, $options), $content, $key, self::PASSWORD);

        $path = $this->tempFile('.p12');
        file_put_contents($path, $content);

        $this->assertSame('80069563', Certificate::fromPkcs12($path, self::PASSWORD)->getRuc());
    }
}
