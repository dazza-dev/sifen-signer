<?php

namespace DazzaDev\SifenSigner;

use DazzaDev\SifenSigner\Exceptions\CertificateException;
use OpenSSLAsymmetricKey;

/**
 * X.509 certificate and private key of the issuer, loaded from a PKCS#12 file or PEM.
 */
class Certificate
{
    /**
     * Certificate constructor
     *
     * @param  string  $pem  Certificate in PEM format
     * @param  array<string, mixed>  $info  Result of openssl_x509_parse
     */
    private function __construct(
        private string $pem,
        private OpenSSLAsymmetricKey $privateKey,
        private array $info
    ) {}

    /**
     * Load a PKCS#12 (.p12 / .pfx) file, including legacy RC2-40 files through the openssl command
     */
    public static function fromPkcs12(string $path, string $password): self
    {
        $content = is_readable($path) ? file_get_contents($path) : false;

        if ($content === false) {
            throw new CertificateException("No se puede leer el certificado {$path}.");
        }

        if (openssl_pkcs12_read($content, $certificates, $password)) {
            return self::fromPem($certificates['cert'], $certificates['pkey']);
        }

        $pem = self::readLegacyPkcs12($path, $password);

        return self::fromPem($pem, $pem);
    }

    /**
     * Load a certificate and its private key in PEM format
     */
    public static function fromPem(string $certificate, string $privateKey, ?string $passphrase = null): self
    {
        $key = openssl_pkey_get_private($privateKey, $passphrase);

        if ($key === false) {
            throw new CertificateException('No se puede leer la clave privada del certificado.');
        }

        $x509 = openssl_x509_read($certificate);
        $info = $x509 === false ? false : openssl_x509_parse($x509);

        if ($x509 === false || $info === false || ! openssl_x509_export($x509, $pem)) {
            throw new CertificateException('No se puede leer el certificado X.509.');
        }

        if (! openssl_x509_check_private_key($x509, $key)) {
            throw new CertificateException('La clave privada no corresponde al certificado.');
        }

        return new self($pem, $key, $info);
    }

    /**
     * Convert a legacy PKCS#12 file to PEM with the openssl command, passing the password through stdin
     */
    private static function readLegacyPkcs12(string $path, string $password): string
    {
        $command = ['openssl', 'pkcs12', '-in', $path, '-legacy', '-nodes', '-clcerts', '-passin', 'stdin'];
        $process = @proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);

        if (! is_resource($process)) {
            throw new CertificateException('No se puede abrir el certificado: contraseña incorrecta o formato no soportado.');
        }

        fwrite($pipes[0], $password."\n");
        fclose($pipes[0]);
        $pem = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        if (proc_close($process) !== 0 || ! str_contains($pem, 'PRIVATE KEY')) {
            throw new CertificateException('No se puede abrir el certificado: contraseña incorrecta o formato no soportado.');
        }

        return $pem;
    }

    /**
     * Get the private key
     */
    public function getPrivateKey(): OpenSSLAsymmetricKey
    {
        return $this->privateKey;
    }

    /**
     * Get the certificate in base64 DER, as X509Certificate expects
     */
    public function getBody(): string
    {
        return preg_replace('/-----[A-Z ]+-----|\s+/', '', $this->pem) ?? '';
    }

    /**
     * Get the RUC without check digit from the subject serialNumber (legal entity) or the
     * subjectAltName serialNumber (natural person), e.g. "RUC80069563-1"
     */
    public function getRuc(): ?string
    {
        $serialNumber = (string) ($this->info['subject']['serialNumber'] ?? '');
        $alternativeName = (string) ($this->info['extensions']['subjectAltName'] ?? '');

        if (preg_match('/RUC\s*([0-9]+)/i', $serialNumber, $matches)
            || preg_match('/serialNumber\s*=\s*RUC\s*([0-9]+)/i', $alternativeName, $matches)) {
            return $matches[1];
        }

        return null;
    }

    /**
     * Check if the certificate is valid at the given time
     */
    public function isValidAt(int $timestamp): bool
    {
        return $timestamp >= (int) $this->info['validFrom_time_t'] && $timestamp <= (int) $this->info['validTo_time_t'];
    }

    /**
     * Get the expiration date as a Unix timestamp
     */
    public function getValidTo(): int
    {
        return (int) $this->info['validTo_time_t'];
    }
}
