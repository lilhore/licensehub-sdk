package com.licensehub.sdk;

import java.security.PublicKey;

@FunctionalInterface
public interface SigningKeyResolver {

    PublicKey resolve(String keyId) throws LicenseValidationException;
}
