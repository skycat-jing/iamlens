import json
import os
import tempfile
import unittest

from iamlens.config import PolicyError, guess_kind, load_document


def write(text, suffix=".json"):
    handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
    handle.write(text)
    handle.close()
    return handle.name


class LoadTests(unittest.TestCase):
    def tearDown(self):
        for name in self.paths:
            os.unlink(name)

    def setUp(self):
        self.paths = []

    def load(self, text):
        path = write(text)
        self.paths.append(path)
        return load_document(__import__("pathlib").Path(path))

    def test_bare_document(self):
        doc = self.load('{"Version": "2012-10-17", "Statement": []}')
        self.assertIn("Statement", doc)

    def test_wrapped_policy_version(self):
        inner = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow"}]}
        outer = {"PolicyVersion": {"Document": inner, "VersionId": "v1"}}
        doc = self.load(json.dumps(outer))
        self.assertEqual(len(doc["Statement"]), 1)

    def test_url_encoded_document(self):
        inner = {"Statement": [{"Effect": "Allow"}]}
        outer = {"PolicyVersion": {"Document": json.dumps(inner).replace("{", "%7B")}}
        doc = self.load(json.dumps(outer))
        self.assertEqual(doc["Statement"][0]["Effect"], "Allow")

    def test_document_key_string(self):
        inner = {"Statement": [{"Effect": "Deny"}]}
        doc = self.load(json.dumps({"document": json.dumps(inner)}))
        self.assertEqual(doc["Statement"][0]["Effect"], "Deny")

    def test_broken_json_reports_line(self):
        path = write('{"Statement": [}')
        self.paths.append(path)
        with self.assertRaises(PolicyError) as caught:
            load_document(__import__("pathlib").Path(path))
        self.assertIn("not valid JSON", str(caught.exception))

    def test_object_without_statement(self):
        with self.assertRaises(PolicyError) as caught:
            self.load('{"Version": "2012-10-17"}')
        self.assertIn("no Statement", str(caught.exception))

    def test_missing_file(self):
        with self.assertRaises(PolicyError) as caught:
            load_document(__import__("pathlib").Path("/nonexistent/policy.json"))
        self.assertIn("cannot read", str(caught.exception))

    def test_guess_kind_identity(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject"}]}
        self.assertEqual(guess_kind(doc), "identity")

    def test_guess_kind_resource(self):
        doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:x"}}]}
        self.assertEqual(guess_kind(doc), "resource")


if __name__ == "__main__":
    unittest.main()
