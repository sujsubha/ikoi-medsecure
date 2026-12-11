package com.medsecure.artifact;

import com.medsecure.common.Classification;
import com.medsecure.identity.MedSecureUser;
import java.io.IOException;
import java.io.InputStream;
import java.util.UUID;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1/artifacts")
public class ArtifactController {

    private final ArtifactService artifacts;

    public ArtifactController(ArtifactService artifacts) {
        this.artifacts = artifacts;
    }

    /** 202 for a new upload (processing continues as a job); 200 when the idempotency key was already used. */
    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<ArtifactService.UploadResult> upload(
            @AuthenticationPrincipal MedSecureUser user,
            @RequestPart("file") MultipartFile file,
            @RequestParam("artifactType") String artifactType,
            @RequestParam("classification") Classification classification,
            @RequestHeader("Idempotency-Key") String idempotencyKey) throws IOException {
        ArtifactService.UploadResult result = artifacts.upload(user, file, artifactType, classification, idempotencyKey);
        return ResponseEntity.status(result.created() ? HttpStatus.ACCEPTED : HttpStatus.OK).body(result);
    }

    @GetMapping("/{artifactId}")
    public ArtifactService.ArtifactView get(@AuthenticationPrincipal MedSecureUser user, @PathVariable UUID artifactId) {
        return artifacts.get(user, artifactId);
    }

    /**
     * Original bytes, always as an attachment with a sandboxing CSP and no content sniffing, so uploaded
     * HTML or PDFs never render on the application origin. A separate content origin is configured at deployment.
     */
    @GetMapping("/{artifactId}/content")
    public ResponseEntity<InputStreamResource> content(@AuthenticationPrincipal MedSecureUser user,
                                                       @PathVariable UUID artifactId) throws IOException {
        ArtifactService.StoredArtifact artifact = artifacts.openForDownload(user, artifactId);
        InputStream in = artifacts.content(artifact);
        return ResponseEntity.ok()
            .contentType(MediaType.APPLICATION_OCTET_STREAM)
            .header(HttpHeaders.CONTENT_DISPOSITION,
                    ContentDisposition.attachment().filename(artifact.originalFileName()).build().toString())
            .header("X-Content-Type-Options", "nosniff")
            .header("Content-Security-Policy", "sandbox; default-src 'none'")
            .header(HttpHeaders.CACHE_CONTROL, "no-store")
            .body(new InputStreamResource(in));
    }
}
