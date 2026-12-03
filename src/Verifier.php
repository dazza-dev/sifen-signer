<?php

namespace DazzaDev\SifenSigner;

use DazzaDev\SifenSigner\Exceptions\SignatureException;
use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Verifies the enveloped signatures of a signed rDE or event group.
 */
class Verifier
{
    /**
     * Algorithms every SIFEN signature must declare
     */
    private const ALGORITHMS = [
        'ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm' => Signer::C14N,
        'ds:SignedInfo/ds:SignatureMethod/@Algorithm' => Signer::RSA_SHA256,
        'ds:SignedInfo/ds:Reference/ds:Transforms/ds:Transform[1]/@Algorithm' => Signer::ENVELOPED,
        'ds:SignedInfo/ds:Reference/ds:Transforms/ds:Transform[2]/@Algorithm' => Signer::EXC_C14N,
        'ds:SignedInfo/ds:Reference/ds:DigestMethod/@Algorithm' => Signer::SHA256,
    ];

    /**
     * Verify every signature of the XML, throwing on the first invalid one
     */
    public static function verify(DOMDocument|string $xml): void
    {
        $document = Signer::load($xml);
        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('ds', Signer::DSIG_NS);

        $signatures = $xpath->query('//ds:Signature');

        if ($signatures->length === 0) {
            throw new SignatureException('El XML no está firmado.');
        }

        foreach ($signatures as $signature) {
            /** @var DOMElement $signature */
            self::verifySignature($xpath, $signature);
        }
    }

    /**
     * Verify the algorithms, digest and signature value of one Signature
     */
    private static function verifySignature(DOMXPath $xpath, DOMElement $signature): void
    {
        foreach (self::ALGORITHMS as $path => $algorithm) {
            if ($xpath->evaluate("string({$path})", $signature) !== $algorithm) {
                throw new SignatureException("Algoritmo no esperado en {$path}.");
            }
        }

        $id = ltrim((string) $xpath->evaluate('string(ds:SignedInfo/ds:Reference/@URI)', $signature), '#');
        $nodes = $xpath->query('//*[@Id="'.str_replace('"', '', $id).'"]');

        if ($nodes->length !== 1) {
            throw new SignatureException("No se encuentra un único nodo con Id {$id}.");
        }

        /** @var DOMElement $node */
        $node = $nodes->item(0);

        if ($xpath->query('.//ds:Signature', $node)->length > 0) {
            throw new SignatureException("El nodo {$id} contiene una firma: no es la estructura de SIFEN.");
        }

        $digest = base64_encode(hash('sha256', $node->C14N(true, false), true));

        if ($digest !== trim((string) $xpath->evaluate('string(ds:SignedInfo/ds:Reference/ds:DigestValue)', $signature))) {
            throw new SignatureException("El DigestValue no corresponde al contenido del nodo {$id}.");
        }

        $body = trim((string) $xpath->evaluate('string(ds:KeyInfo/ds:X509Data/ds:X509Certificate)', $signature));
        $certificate = "-----BEGIN CERTIFICATE-----\n".chunk_split(preg_replace('/\s+/', '', $body) ?? '', 64, "\n")."-----END CERTIFICATE-----\n";
        $publicKey = openssl_pkey_get_public($certificate);

        if ($publicKey === false) {
            throw new SignatureException('El X509Certificate de la firma no es válido.');
        }

        $signedInfo = $xpath->query('ds:SignedInfo', $signature)->item(0);
        $value = base64_decode(trim((string) $xpath->evaluate('string(ds:SignatureValue)', $signature)), true);

        if ($value === false || openssl_verify($signedInfo->C14N(false, false), $value, $publicKey, OPENSSL_ALGO_SHA256) !== 1) {
            throw new SignatureException("El SignatureValue del nodo {$id} no es válido.");
        }
    }
}
