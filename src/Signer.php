<?php

namespace DazzaDev\SifenSigner;

use DazzaDev\SifenSigner\Exceptions\CertificateException;
use DazzaDev\SifenSigner\Exceptions\SignatureException;
use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Signs SIFEN documents (rDE) and events (rEve) with an enveloped XML Digital Signature, RSA-SHA256.
 */
class Signer
{
    public const SIFEN_NS = 'http://ekuatia.set.gov.py/sifen/xsd';

    public const DSIG_NS = 'http://www.w3.org/2000/09/xmldsig#';

    public const C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';

    public const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';

    public const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

    public const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

    public const SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';

    private ?string $digestValue = null;

    /**
     * Signer constructor
     */
    public function __construct(private Certificate $certificate) {}

    /**
     * Create a signer from a PKCS#12 (.p12 / .pfx) file
     */
    public static function fromPkcs12(string $path, string $password): self
    {
        return new self(Certificate::fromPkcs12($path, $password));
    }

    /**
     * Sign the DE of an rDE, or every rEve of an event group
     */
    public function sign(DOMDocument|string $xml): DOMDocument
    {
        $document = self::load($xml);

        if (! $this->certificate->isValidAt(time())) {
            throw new CertificateException('El certificado está vencido o todavía no es válido.');
        }

        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('s', self::SIFEN_NS);
        $xpath->registerNamespace('ds', self::DSIG_NS);

        if ($xpath->query('//ds:Signature')->length > 0) {
            throw new SignatureException('El XML ya está firmado.');
        }

        $nodes = $xpath->query('/s:rDE/s:DE | //s:rGesEve/s:rEve');

        if ($nodes->length === 0) {
            throw new SignatureException('El XML no contiene un DE ni un evento para firmar.');
        }

        foreach ($nodes as $node) {
            /** @var DOMElement $node */
            if ($node->localName === 'DE') {
                $this->checkIssuerRuc($xpath, $node);
            }

            $this->signNode($document, $node);
        }

        return $document;
    }

    /**
     * DigestValue of the last signed node, used by the QR code
     */
    public function getDigestValue(): ?string
    {
        return $this->digestValue;
    }

    /**
     * Load an XML string without altering its content
     */
    public static function load(DOMDocument|string $xml): DOMDocument
    {
        if ($xml instanceof DOMDocument) {
            return $xml;
        }

        $document = new DOMDocument('1.0', 'UTF-8');

        if (! @$document->loadXML($xml, LIBXML_NONET)) {
            throw new SignatureException('El XML no está bien formado.');
        }

        return $document;
    }

    /**
     * Reject a certificate whose RUC is not the RUC of the issuer of the DE
     */
    private function checkIssuerRuc(DOMXPath $xpath, DOMElement $de): void
    {
        $issuerRuc = trim((string) $xpath->evaluate('string(s:gDatGralOpe/s:gEmis/s:dRucEm)', $de));
        $certificateRuc = $this->certificate->getRuc();

        if ($certificateRuc !== null && $issuerRuc !== '' && $certificateRuc !== $issuerRuc) {
            throw new CertificateException("El certificado es del RUC {$certificateRuc} y el emisor del DE es {$issuerRuc}.");
        }
    }

    /**
     * Insert the Signature right after the signed node
     */
    private function signNode(DOMDocument $document, DOMElement $node): void
    {
        $id = $node->getAttribute('Id');

        if ($id === '') {
            throw new SignatureException("El nodo {$node->localName} no tiene atributo Id.");
        }

        $this->digestValue = base64_encode(hash('sha256', $node->C14N(true, false), true));

        $fragment = $document->createDocumentFragment();
        $fragment->appendXML(
            '<Signature xmlns="'.self::DSIG_NS.'">'
            .'<SignedInfo>'
            .'<CanonicalizationMethod Algorithm="'.self::C14N.'"/>'
            .'<SignatureMethod Algorithm="'.self::RSA_SHA256.'"/>'
            .'<Reference URI="#'.htmlspecialchars($id, ENT_XML1 | ENT_QUOTES).'">'
            .'<Transforms>'
            .'<Transform Algorithm="'.self::ENVELOPED.'"/>'
            .'<Transform Algorithm="'.self::EXC_C14N.'"/>'
            .'</Transforms>'
            .'<DigestMethod Algorithm="'.self::SHA256.'"/>'
            .'<DigestValue>'.$this->digestValue.'</DigestValue>'
            .'</Reference>'
            .'</SignedInfo>'
            .'<SignatureValue/>'
            .'<KeyInfo><X509Data><X509Certificate>'.$this->certificate->getBody().'</X509Certificate></X509Data></KeyInfo>'
            .'</Signature>'
        );

        /** @var DOMElement $signature */
        $signature = $node->parentNode->insertBefore($fragment, $node->nextSibling);
        $signedInfo = $signature->getElementsByTagNameNS(self::DSIG_NS, 'SignedInfo')->item(0);

        if (! openssl_sign($signedInfo->C14N(false, false), $signatureValue, $this->certificate->getPrivateKey(), OPENSSL_ALGO_SHA256)) {
            throw new SignatureException('No se pudo firmar con la clave privada del certificado.');
        }

        $signature->getElementsByTagNameNS(self::DSIG_NS, 'SignatureValue')->item(0)->nodeValue = base64_encode($signatureValue);
    }
}
