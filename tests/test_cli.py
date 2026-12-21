import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from iamlens.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def write(text):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    handle.write(text)
    handle.close()
    return handle.name


ADMIN = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
)
CLEAN = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
        ],
    }
)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for name in self.paths:
            os.unlink(name)

    def path_for(self, text):
        path = write(text)
        self.paths.append(path)
        return path

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_clean_file_exits_zero(self):
        code, out, _ = self.run_cli([self.path_for(CLEAN)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("no findings", out)

    def test_findings_do_not_fail_without_strict(self):
        code, out, _ = self.run_cli([self.path_for(ADMIN)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("allow-full-admin", out)

    def test_strict_exits_one(self):
        code, _, _ = self.run_cli([self.path_for(ADMIN), "--strict"])
        self.assertEqual(code, EXIT_FINDINGS)

    def test_json_output_is_parseable(self):
        code, out, _ = self.run_cli([self.path_for(ADMIN), "--json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(out)
        self.assertEqual(payload[0]["kind"], "identity")
        self.assertEqual(payload[0]["findings"][0]["rule"], "allow-full-admin")

    def test_min_severity_hides_low(self):
        document = json.dumps(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": "ecr:Get*", "Resource": "arn:aws:ecr:::x"}
                ]
            }
        )
        _, out, _ = self.run_cli([self.path_for(document), "--min-severity", "medium"])
        self.assertIn("no findings", out)

    def test_bad_file_exits_usage(self):
        code, _, err = self.run_cli([self.path_for("{not json")])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("iamlens:", err)

    def test_no_arguments_prints_help(self):
        code, _, err = self.run_cli([])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("usage:", err)

    def test_multiple_files_reported_separately(self):
        code, out, _ = self.run_cli([self.path_for(ADMIN), self.path_for(CLEAN)])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(out.count("no findings"), 1)
        self.assertIn("allow-full-admin", out)

    def test_one_bad_file_does_not_hide_the_good_one(self):
        code, out, _ = self.run_cli([self.path_for("{bad"), self.path_for(CLEAN)])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("no findings", out)

    def test_advice_is_printed(self):
        _, out, _ = self.run_cli([self.path_for(ADMIN)])
        self.assertIn("advice:", out)

    def test_resource_policy_kind_is_reported(self):
        document = json.dumps(
            {
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                     "Action": "sts:AssumeRole"}
                ]
            }
        )
        _, out, _ = self.run_cli([self.path_for(document), "--json"])
        self.assertEqual(json.loads(out)[0]["kind"], "resource")


if __name__ == "__main__":
    unittest.main()
