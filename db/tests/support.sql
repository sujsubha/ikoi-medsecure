-- Test helpers. Installed only in the test database.
CREATE SCHEMA test_support;
GRANT USAGE ON SCHEMA test_support TO PUBLIC;

-- Runs a statement and requires it to fail with a message matching p_pattern (case-insensitive regex).
CREATE FUNCTION test_support.expect_error(p_sql text, p_pattern text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    BEGIN
        EXECUTE p_sql;
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM !~* p_pattern THEN
            RAISE EXCEPTION 'expected error matching "%" but got: %  [statement: %]', p_pattern, SQLERRM, p_sql;
        END IF;
        RETURN;
    END;
    RAISE EXCEPTION 'expected error matching "%" but the statement succeeded: %', p_pattern, p_sql;
END
$$;

CREATE FUNCTION test_support.check(p_condition boolean, p_message text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    IF p_condition IS NOT TRUE THEN
        RAISE EXCEPTION 'check failed: %', p_message;
    END IF;
END
$$;

-- Fixture: two organizations with one user each.
CREATE FUNCTION test_support.seed() RETURNS void
LANGUAGE sql AS $$
    INSERT INTO organization (id, name) VALUES
        ('00000000-0000-0000-0000-00000000000a', 'Org A'),
        ('00000000-0000-0000-0000-00000000000b', 'Org B');
    INSERT INTO app_user (id, organization_id, username, password_hash) VALUES
        ('00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-00000000000a', 'alice', '{noop}x'),
        ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000000b', 'bob', '{noop}x');
    INSERT INTO artifact (id, organization_id, artifact_type, sha256, storage_key, original_file_name, media_type,
                          size_bytes, classification, collected_at, collection_method, idempotency_key,
                          created_by_type, created_by_user_id) VALUES
        ('00000000-0000-0000-0000-0000000000f1', '00000000-0000-0000-0000-00000000000a', 'ATTACHMENT',
         repeat('a', 64), 'sha256/aa/aa/' || repeat('a', 64), 'a.txt', 'text/plain', 10, 'INTERNAL', now(),
         'USER_UPLOAD', 'key-artifact-a', 'USER', '00000000-0000-0000-0000-0000000000a1');
$$;
