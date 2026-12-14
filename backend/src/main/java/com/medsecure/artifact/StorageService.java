package com.medsecure.artifact;

import java.io.IOException;
import java.io.InputStream;

/**
 * Artifact byte storage (ADR-017). Objects are addressed by SHA-256, so identical bytes are stored once.
 * The filesystem implementation is used now; an S3-compatible one is added when MedSecure is deployed.
 */
public interface StorageService {

    record StoredObject(String sha256, long sizeBytes, String storageKey) {}

    /** Streams the content, computes SHA-256, and stores it under its hash. Existing objects are kept. */
    StoredObject store(InputStream content) throws IOException;

    InputStream open(String storageKey) throws IOException;
}
