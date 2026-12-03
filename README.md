# SIFEN Signer 🇵🇾

Paquete para firmar documentos electrónicos y eventos del SIFEN (Paraguay) con XML Digital Signature (enveloped, RSA-SHA256), según el Manual Técnico v150.

> En desarrollo.

## Instalación

```bash
composer require dazza-dev/sifen-signer
```

## Uso

```php
use DazzaDev\SifenSigner\Signer;
use DazzaDev\SifenSigner\Verifier;

$signer = Signer::fromPkcs12(__DIR__.'/certificado.p12', 'clave');

$signed = $signer->sign($xml);        // DOMDocument o string con el <rDE> o el <gGroupGesEve>
$digest = $signer->getDigestValue();  // para el código QR

Verifier::verify($signed);            // lanza SignatureException si alguna firma no es válida

file_put_contents('firmado.xml', $signed->saveXML());
```

- `rDE`: firma el nodo `DE` (`Reference URI="#CDC"`) e inserta `<Signature>` justo después de `DE`.
- Eventos: firma cada `rEve` (`Reference URI="#Id"`) e inserta `<Signature>` dentro de `rGesEve`.
- Algoritmos del MT §7.6: `SignedInfo` con C14N `REC-xml-c14n-20010315` y `rsa-sha256`; referencia con `enveloped-signature` + `xml-exc-c14n#` y `sha256`. `KeyInfo` solo lleva `X509Certificate`.
- No modifiques el XML después de firmarlo (ni lo reformatees): cambia el `DigestValue`.

### Certificado

- `.p12` modernos se leen con `openssl_pkcs12_read`. Los `.p12` con cifrado RC2-40 (comunes en los PSC) se abren con `openssl pkcs12 -legacy`, pasando la contraseña por stdin y sin escribir la clave en disco.
- También acepta PEM: `new Signer(Certificate::fromPem($certificado, $clave, $frase))`.
- Antes de firmar rechaza un certificado vencido y uno cuyo `serialNumber` (`RUC80069563-1`) no coincide con `dRucEm`.

## Pruebas

```bash
composer test
composer analyse
```

Los tests generan un certificado autofirmado en cada ejecución.

## Envío de documento firmado

Una vez firmado el documento, puedes enviarlo al SIFEN usando el paquete [SIFEN Sender](https://github.com/dazza-dev/sifen-sender).

## Contribuciones

Contribuciones son bienvenidas. Si encuentras algún error o tienes ideas para mejoras, por favor abre un issue o envía un pull request. Asegúrate de seguir las guías de contribución.

## Autor

SIFEN Signer fue creado por [DAZZA](https://github.com/dazza-dev).

## Licencia

Este proyecto está licenciado bajo la [Licencia MIT](https://opensource.org/licenses/MIT).
