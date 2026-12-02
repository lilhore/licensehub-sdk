# LicenseHub SDKs

This standalone project contains the Java and Python clients for validating
LicenseHub `.lic` files. Both packages implement the same versioned envelope
and claim checks; neither package contains or needs the private signing key.

## Java

Build and test:

```powershell
cd licensehub-sdk\java
mvn test
```

Use an HTTPS LicenseHub API endpoint to resolve the current public key:

```java
LicenseValidator validator =
        LicenseValidator.fromServer(URI.create("https://licenses.example.com"));
LicenseClaims claims = validator.validateFile(
        Path.of("customer.lic"),
        "your-product-id",
        "2.4.0"
);
```

For offline installations or key rotation, configure a trusted key ring instead:

```java
LicenseValidator validator = new LicenseValidator(Map.of(
        "licensehub-main-2026", "BASE64_X509_PUBLIC_KEY"
));
```

## Python

Build and test:

```powershell
cd licensehub-sdk\python
python -m pip install -e .
python -m unittest discover -s tests
```

Use the HTTPS API endpoint:

```python
from licensehub_sdk import LicenseValidator

validator = LicenseValidator.from_server("https://licenses.example.com")
claims = validator.validate_file(
    "customer.lic",
    expected_product_id="your-product-id",
    expected_product_version="2.4.0",
)
```

Use `LicenseValidator.from_public_keys({...})` for an offline trusted key ring.
The Java and Python package details are in their respective subdirectories.

## What validation means

The SDK checks the envelope version, resolves the envelope's `kid`, verifies
the Ed25519 signature over the exact decoded payload bytes, checks the payload
version and key ID, and validates product ID and time/version claims. It only
returns claims after all configured checks pass. It does not enforce
`maxDevices` by itself or check whether a license was suspended or revoked:
those require an activation/online-validation service, which the current API
does not provide. Downloaded offline files remain usable until their signed
claims expire.

The server currently publishes only its current signing key. Keep old trusted
public keys in the SDK key ring when older licenses must continue to validate
after a key rotation. Do not fetch keys over plain HTTP outside local testing.
Both test suites verify the same signed test vector, so the Java and Python
parsers are checked against one shared envelope format. The test vector's
private key is not included.

The package projects are ready for local builds. Publishing to Maven Central
and PyPI still requires the publisher's verified namespace, package license,
and registry credentials; no credentials are stored in this repository.
