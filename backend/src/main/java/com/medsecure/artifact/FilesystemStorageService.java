package com.medsecure.artifact;

import com.medsecure.common.Hashing;
import com.medsecure.common.MedSecureProperties;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

/**
 * Stores objects at {@code sha256/<first two>/<next two>/<hash>} under the artifact root.
 * The backend mounts the root read-write; the processing worker mounts it read-only.
 */
@Service
public class FilesystemStorageService implements StorageService {

    private static final Pattern KEY = Pattern.compile("^sha256/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}$");

    private final Path root;

    public FilesystemStorageService(MedSecureProperties properties) throws IOException {
        this.root = properties.artifactRoot().toAbsolutePath().normalize();
        Files.createDirectories(root.resolve("tmp"));
    }

    @Override
    public StoredObject store(InputStream content) throws IOException {
        Path temp = Files.createTempFile(root.resolve("tmp"), "upload-", ".part");
        try {
            MessageDigest digest = Hashing.sha256();
            long size;
            try (InputStream in = new DigestInputStream(content, digest);
                 OutputStream out = Files.newOutputStream(temp)) {
                size = in.transferTo(out);
            }
            String sha256 = HexFormat.of().formatHex(digest.digest());
            String key = keyFor(sha256);
            Path target = resolve(key);
            Files.createDirectories(target.getParent());
            if (!Files.exists(target)) {
                try {
                    Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(temp, target);
                } catch (FileAlreadyExistsException e) {
                    // Another upload of the same bytes won the race; the stored object is identical.
                }
            }
            return new StoredObject(sha256, size, key);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    @Override
    public InputStream open(String storageKey) throws IOException {
        return Files.newInputStream(resolve(storageKey));
    }

    static String keyFor(String sha256) {
        return "sha256/" + sha256.substring(0, 2) + "/" + sha256.substring(2, 4) + "/" + sha256;
    }

    private Path resolve(String storageKey) {
        if (!KEY.matcher(storageKey).matches()) {
            throw new IllegalArgumentException("invalid storage key");
        }
        Path path = root.resolve(storageKey).normalize();
        if (!path.startsWith(root)) {
            throw new IllegalArgumentException("storage key escapes the artifact root");
        }
        return path;
    }
}
