import unittest

from iamlens.rules import run_rules
from iamlens.statements import parse_policy


def rules_for(document):
    return [f.rule for f in run_rules(parse_policy(document))]


class AdminTests(unittest.TestCase):
    def test_full_admin_is_high(self):
        document = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        findings = run_rules(parse_policy(document))
        self.assertEqual(findings[0].rule, "allow-full-admin")
        self.assertEqual(findings[0].severity.value, "high")

    def test_full_admin_with_condition_is_not_reported(self):
        document = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                }
            ]
        }
        self.assertNotIn("allow-full-admin", rules_for(document))

    def test_scoped_action_and_resource_is_clean(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
            ]
        }
        self.assertEqual(rules_for(document), [])


class PublicPrincipalTests(unittest.TestCase):
    def test_public_principal_is_high(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                 "Resource": "arn:aws:s3:::b/*"}
            ]
        }
        self.assertIn("public-principal", rules_for(document))

    def test_source_account_condition_satisfies_rule(self):
        document = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::b/*",
                    "Condition": {"StringEquals": {"aws:SourceAccount": "111122223333"}},
                }
            ]
        }
        self.assertNotIn("public-principal", rules_for(document))

    def test_principal_list_containing_star(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Principal": ["*", "arn:aws:iam::1:root"],
                 "Action": "s3:GetObject", "Resource": "*"}
            ]
        }
        self.assertIn("public-principal", rules_for(document))

    def test_deny_with_star_principal_is_not_reported(self):
        document = {
            "Statement": [
                {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"}
            ]
        }
        self.assertNotIn("public-principal", rules_for(document))


if __name__ == "__main__":
    unittest.main()
