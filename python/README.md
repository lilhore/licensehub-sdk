# LicenseHub Python SDK

The Python SDK verifies LicenseHub `.lic` files offline using the signed
Ed25519 envelope. It never needs a private signing key.

```python
from licensehub_sdk import LicenseValidator

validator = LicenseValidator.from_server("https://licenses.example.com")
claims = validator.validate_file(
    "customer.lic",
    expected_product_id="your-product-id",
    expected_product_version="2.4.0",
)
print(claims.features)
```

Install the package from this directory with `pip install .`. Once published,
install it from the configured Python package index with `pip install
licensehub-sdk`.

For offline deployments, provide a trusted key ring instead of a server URL.
Each value is the standard Base64-encoded X.509 Ed25519 public key returned by
`GET /api/v1/signing-keys/current`:

```python
validator = LicenseValidator.from_public_keys({
    "licensehub-main-2026": "BASE64_X509_PUBLIC_KEY",
})
```

Use HTTPS for the key endpoint in production. Keep older public keys in the
key ring for as long as licenses signed by those keys must remain valid. The
SDK checks the signature, product ID, validity dates, and optional allowed
product version; it does not contact the server to check suspension or
revocation. The current LicenseHub API does not provide online validation, and
offline licenses cannot be revoked after download.
