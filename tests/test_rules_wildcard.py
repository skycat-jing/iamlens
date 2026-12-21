import unittest

from iamlens.rules import run_rules
from iamlens.statements import parse_policy


def rules_for(document):
    return [f.rule for f in run_rules(parse_policy(document))]


class PassRoleTests(unittest.TestCase):
    def test_pass_role_on_all_resources(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "*"}
            ]
        }
        self.assertIn("pass-role-unscoped", rules_for(document))

    def test_pass_role_with_named_role_is_clean(self):
        document = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "arn:aws:iam::111122223333:role/ci-deploy",
                }
            ]
        }
        self.assertEqual(rules_for(document), [])

    def test_pass_role_case_insensitive(self):
        document = {
            "Statement": [{"Effect": "Allow", "Action": "IAM:PassRole", "Resource": "*"}]
        }
        self.assertIn("pass-role-unscoped", rules_for(document))


class WildcardTests(unittest.TestCase):
    def test_write_wildcard_is_medium(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"}
            ]
        }
        findings = [f for f in run_rules(parse_policy(document)) if f.rule == "action-wildcard"]
        self.assertEqual(findings[0].severity.value, "medium")

    def test_read_wildcard_is_low(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "ecr:Get*", "Resource": "arn:aws:ecr:::repo/x"}
            ]
        }
        findings = [f for f in run_rules(parse_policy(document)) if f.rule == "action-wildcard"]
        self.assertEqual(findings[0].severity.value, "low")

    def test_full_wildcard_not_double_reported(self):
        document = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        rules = rules_for(document)
        self.assertIn("allow-full-admin", rules)
        self.assertNotIn("action-wildcard", rules)
        self.assertNotIn("write-on-all-resources", rules)

    def test_write_on_all_resources(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": "*"}
            ]
        }
        self.assertIn("write-on-all-resources", rules_for(document))

    def test_read_on_all_resources_is_quiet(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*"}
            ]
        }
        self.assertEqual(rules_for(document), [])

    def test_wildcard_action_on_all_resources_reported_once(self):
        document = {
            "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]
        }
        rules = rules_for(document)
        self.assertIn("action-wildcard", rules)
        self.assertNotIn("write-on-all-resources", rules)

    def test_pass_role_not_also_reported_as_write_on_all(self):
        document = {
            "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]
        }
        rules = rules_for(document)
        self.assertIn("pass-role-unscoped", rules)
        self.assertNotIn("write-on-all-resources", rules)

    def test_conditioned_write_on_all_resources_is_quiet(self):
        document = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "dynamodb:PutItem",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}},
                }
            ]
        }
        self.assertNotIn("write-on-all-resources", rules_for(document))


if __name__ == "__main__":
    unittest.main()
