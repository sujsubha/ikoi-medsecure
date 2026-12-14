import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from medsecure_worker import document
from medsecure_worker.handlers import noop


class DocumentTests(unittest.TestCase):
    def test_digest_is_over_the_exact_transmitted_text(self):
        text = document.serialize_document({"b": 1, "a": "é"}, [], [])
        body = document.submission(job_id="j", attempt=1, lease_token="t", contract_version=1, outcome="SUCCEEDED",
                                   processor_name="p", processor_version="1", document_text=text)
        self.assertEqual(body["resultDigest"], hashlib.sha256(body["resultDocument"].encode("utf-8")).hexdigest())

    def test_serialization_is_deterministic(self):
        a = document.serialize_document({"b": 1, "a": 2}, [], ["w"])
        b = document.serialize_document({"a": 2, "b": 1}, [], ["w"])
        self.assertEqual(a, b)
        self.assertEqual(json.loads(a), {"result": {"a": 2, "b": 1}, "recordErrors": [], "warnings": ["w"]})

    def test_record_errors_make_the_outcome_partial(self):
        out = document.HandlerOutput(result={}, record_errors=[{"recordRef": "r", "code": "BAD", "message": "m"}])
        self.assertEqual(out.outcome, "PARTIAL")
        self.assertEqual(document.HandlerOutput(result={}).outcome, "SUCCEEDED")

    def test_failed_submission_carries_the_retry_decision(self):
        body = document.submission(job_id="j", attempt=1, lease_token="t", contract_version=1, outcome="FAILED",
                                   processor_name="p", processor_version="1",
                                   document_text=document.serialize_document(None, [], []),
                                   error=document.RetryableError("FEED_DOWN", "x"))
        self.assertEqual(body["error"], {"code": "FEED_DOWN", "message": "x", "retryable": True})

    def test_second_timeout_is_not_retryable(self):
        self.assertTrue(document.timeout_error(1, 120).retryable)
        self.assertFalse(document.timeout_error(2, 120).retryable)


class NoopHandlerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.content = b"medsecure test bytes"
        self.sha = hashlib.sha256(self.content).hexdigest()
        self.key = f"sha256/{self.sha[:2]}/{self.sha[2:4]}/{self.sha}"
        path = self.root / self.key
        path.parent.mkdir(parents=True)
        path.write_bytes(self.content)

    def test_verifies_the_stored_bytes(self):
        out = noop.handle({"storageKey": self.key, "sha256": self.sha}, self.root)
        self.assertEqual(out.result, {"observedSha256": self.sha, "sizeBytes": len(self.content)})

    def test_mismatch_is_not_retryable(self):
        with self.assertRaises(document.NonRetryableError) as ctx:
            noop.handle({"storageKey": self.key, "sha256": "0" * 64}, self.root)
        self.assertEqual(ctx.exception.code, "INTEGRITY_MISMATCH")

    def test_missing_file_is_retryable(self):
        other = "f" * 64
        with self.assertRaises(document.RetryableError):
            noop.handle({"storageKey": f"sha256/ff/ff/{other}", "sha256": other}, self.root)

    def test_rejects_keys_outside_the_layout(self):
        for bad in ["../etc/passwd", "sha256/../../x", "/abs/path"]:
            with self.assertRaises(document.NonRetryableError):
                noop.handle({"storageKey": bad, "sha256": self.sha}, self.root)


if __name__ == "__main__":
    unittest.main()
