package com.medsecure.artifact;

import com.medsecure.audit.AuditService;
import com.medsecure.common.ApiException;
import com.medsecure.common.Classification;
import com.medsecure.identity.MedSecureUser;
import com.medsecure.job.JobService;
import java.io.IOException;
import java.io.InputStream;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

@Service
public class ArtifactService {

    /** Artifact types accepted in M0. SBOM and scanner exports arrive with their parsers (M2, M2b). */
    static final Set<String> M0_TYPES = Set.of("ATTACHMENT");

    public record ArtifactView(UUID id, String artifactType, String sha256, String originalFileName, String mediaType,
                               long sizeBytes, String classification, String lineageStatus,
                               OffsetDateTime collectedAt, OffsetDateTime ingestedAt, List<UUID> jobIds) {}

    public record UploadResult(ArtifactView artifact, UUID jobId, boolean created) {}

    record StoredArtifact(UUID id, String storageKey, String originalFileName, Classification classification) {}

    private final JdbcClient jdbc;
    private final StorageService storage;
    private final JobService jobs;
    private final AuditService audit;
    private final TransactionTemplate tx;

    public ArtifactService(JdbcClient jdbc, StorageService storage, JobService jobs, AuditService audit,
                           TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.storage = storage;
        this.jobs = jobs;
        this.audit = audit;
        this.tx = tx;
    }

    public UploadResult upload(MedSecureUser user, MultipartFile file, String artifactType,
                               Classification classification, String idempotencyKey) throws IOException {
        if (!M0_TYPES.contains(artifactType)) {
            throw new ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "UNSUPPORTED_ARTIFACT_TYPE",
                                   "Artifact type " + artifactType + " is not available yet");
        }
        if (!user.canRead(classification)) {
            throw new ApiException(HttpStatus.FORBIDDEN, "CLEARANCE_TOO_LOW",
                                   "Cannot upload above your clearance");
        }
        if (idempotencyKey == null || idempotencyKey.length() < 8 || idempotencyKey.length() > 200) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_IDEMPOTENCY_KEY",
                                   "Idempotency-Key must be 8 to 200 characters");
        }

        Optional<UploadResult> existing = findByIdempotencyKey(user, idempotencyKey);
        if (existing.isPresent()) {
            return existing.get();
        }

        StorageService.StoredObject stored;
        try (InputStream in = file.getInputStream()) {
            stored = storage.store(in);
        }

        try {
            return tx.execute(status -> {
                UUID artifactId = jdbc.sql("""
                        INSERT INTO artifact (organization_id, artifact_type, sha256, storage_key, original_file_name,
                                              media_type, size_bytes, classification, collected_at, collection_method,
                                              idempotency_key, created_by_type, created_by_user_id)
                        VALUES (:org, CAST(:type AS artifact_type), :sha, :key, :name, :media, :size,
                                CAST(:classification AS classification), now(), 'USER_UPLOAD', :idem, 'USER', :user)
                        RETURNING id
                        """)
                    .param("org", user.organizationId()).param("type", artifactType)
                    .param("sha", stored.sha256()).param("key", stored.storageKey())
                    .param("name", safeName(file.getOriginalFilename()))
                    .param("media", file.getContentType() == null ? "application/octet-stream" : file.getContentType())
                    .param("size", stored.sizeBytes()).param("classification", classification.name())
                    .param("idem", idempotencyKey).param("user", user.id())
                    .query(UUID.class).single();

                audit.byUser(user, "ARTIFACT_UPLOADED", "artifact", artifactId,
                             Map.of("sha256", Map.of("new", stored.sha256()),
                                    "classification", Map.of("new", classification.name())), null);

                // M0: every upload is verified by the worker end to end (NOOP job, LLD 3.8).
                UUID jobId = jobs.enqueue(user, "NOOP", 1, artifactId,
                    Map.of("artifactId", artifactId.toString(), "storageKey", stored.storageKey(),
                           "sha256", stored.sha256()),
                    "artifact:" + artifactId);
                return new UploadResult(view(user, artifactId).orElseThrow(), jobId, true);
            });
        } catch (org.springframework.dao.DuplicateKeyException race) {
            // A concurrent request with the same idempotency key committed first.
            return findByIdempotencyKey(user, idempotencyKey).orElseThrow(() -> race);
        }
    }

    public ArtifactView get(MedSecureUser user, UUID artifactId) {
        StoredArtifact a = load(user, artifactId);
        if (a.classification() == Classification.RESTRICTED) {
            audit.restrictedRead(user, "artifact", artifactId);
        }
        return view(user, artifactId).orElseThrow(() -> ApiException.notFound("Artifact"));
    }

    /** Returns the stored artifact for download after scope and clearance checks; audits RESTRICTED reads. */
    StoredArtifact openForDownload(MedSecureUser user, UUID artifactId) {
        StoredArtifact a = load(user, artifactId);
        if (a.classification() == Classification.RESTRICTED) {
            audit.restrictedRead(user, "artifact", artifactId);
        }
        return a;
    }

    InputStream content(StoredArtifact artifact) throws IOException {
        return storage.open(artifact.storageKey());
    }

    /** Organization scope and clearance: records the caller may not see are reported as not found. */
    private StoredArtifact load(MedSecureUser user, UUID artifactId) {
        StoredArtifact a = jdbc.sql("""
                SELECT id, storage_key, original_file_name, classification::text
                  FROM artifact WHERE id = :id AND organization_id = :org AND purged_at IS NULL
                """)
            .param("id", artifactId).param("org", user.organizationId())
            .query((rs, i) -> new StoredArtifact(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                                                 Classification.valueOf(rs.getString(4))))
            .optional().orElseThrow(() -> ApiException.notFound("Artifact"));
        if (!user.canRead(a.classification())) {
            throw ApiException.notFound("Artifact");
        }
        return a;
    }

    private Optional<UploadResult> findByIdempotencyKey(MedSecureUser user, String key) {
        return jdbc.sql("SELECT id FROM artifact WHERE organization_id = :org AND idempotency_key = :key")
            .param("org", user.organizationId()).param("key", key)
            .query(UUID.class).optional()
            .flatMap(id -> view(user, id))
            .map(v -> new UploadResult(v, v.jobIds().isEmpty() ? null : v.jobIds().getFirst(), false));
    }

    private Optional<ArtifactView> view(MedSecureUser user, UUID artifactId) {
        List<UUID> jobIds = jdbc.sql("""
                SELECT id FROM processing_job WHERE organization_id = :org AND artifact_id = :id ORDER BY created_at
                """)
            .param("org", user.organizationId()).param("id", artifactId).query(UUID.class).list();
        return jdbc.sql("""
                SELECT id, artifact_type::text, sha256, original_file_name, media_type, size_bytes,
                       classification::text, lineage_status::text, collected_at, ingested_at
                  FROM artifact WHERE id = :id AND organization_id = :org
                """)
            .param("id", artifactId).param("org", user.organizationId())
            .query((rs, i) -> new ArtifactView(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5), rs.getLong(6), rs.getString(7), rs.getString(8),
                rs.getObject(9, OffsetDateTime.class), rs.getObject(10, OffsetDateTime.class), jobIds))
            .optional();
    }

    static String safeName(String name) {
        if (name == null || name.isBlank()) {
            return "upload.bin";
        }
        String base = name.replace('\\', '/');
        base = base.substring(base.lastIndexOf('/') + 1);
        base = base.replaceAll("[^A-Za-z0-9._ -]", "_");
        return base.length() > 200 ? base.substring(0, 200) : base;
    }
}
