package com.medsecure.job;

import com.medsecure.common.MedSecureProperties;
import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Validates result documents against contracts/jobs/&lt;type&gt;/&lt;version&gt;/result.schema.json (LLD 3.6).
 * The same schema files are used by the Python worker before it submits.
 *
 * Uses the json-schema-validator 3.x API (Jackson 3). If a future release renames these types,
 * this class is the only place to change.
 */
@Component
public class ResultSchemaValidator {

    private final Path contractsDir;
    private final SchemaRegistry registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    private final Map<String, Schema> cache = new ConcurrentHashMap<>();

    public ResultSchemaValidator(MedSecureProperties properties) {
        this.contractsDir = properties.contractsDir();
    }

    public boolean isSupported(String jobType, int contractVersion) {
        return Files.isRegularFile(schemaPath(jobType, contractVersion));
    }

    /** Returns validation messages; empty means valid. */
    public List<String> validate(String jobType, int contractVersion, JsonNode document) {
        Schema schema = cache.computeIfAbsent(jobType + "/" + contractVersion, k -> load(jobType, contractVersion));
        List<Error> errors = schema.validate(document);
        return errors.stream().map(Error::toString).limit(20).toList();
    }

    private Schema load(String jobType, int contractVersion) {
        try (InputStream in = Files.newInputStream(schemaPath(jobType, contractVersion))) {
            return registry.getSchema(in);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read result schema for " + jobType + " v" + contractVersion, e);
        }
    }

    private Path schemaPath(String jobType, int contractVersion) {
        if (!jobType.matches("^[A-Z][A-Z0-9_]{1,63}$")) {
            throw new IllegalArgumentException("invalid job type");
        }
        return contractsDir.resolve("jobs").resolve(jobType).resolve(String.valueOf(contractVersion))
                           .resolve("result.schema.json");
    }
}
