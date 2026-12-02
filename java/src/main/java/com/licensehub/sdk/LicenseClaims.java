package com.licensehub.sdk;

import java.time.Instant;
import java.util.List;

public record LicenseClaims(
        int payloadVersion,
        String keyId,
        String licenseId,
        String organizationId,
        String customerId,
        String productId,
        String licenseType,
        Instant issuedAt,
        Instant validFrom,
        Instant expiresAt,
        int maxDevices,
        List<String> features,
        List<String> allowedVersions
) {
    public LicenseClaims {
        features = List.copyOf(features);
        allowedVersions = List.copyOf(allowedVersions);
    }
}
