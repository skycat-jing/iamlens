import unittest

from iamlens.rules import run_rules
from iamlens.statements import parse_policy


def rules_for(document):
    return [f.rule for f in run_rules(parse_policy(document))]


def trust(condition=None, principal=None):
    statement = {
        "Effect": "Allow",
        "Principal": principal or {"AWS": "arn:aws:iam::444455556666:root"},
        "Action": "sts:AssumeRole",
    }
    if condition is not None:
        statement["Condition"] = condition
    return {"Statement": [statement]}


class TrustTests(unittest.TestCase):
    def test_trust_without_external_id(self):
        self.assertIn("trust-without-external-id", rules_for(trust()))

    def test_external_id_clears_rule(self):
        document = trust({"StringEquals": {"sts:ExternalId": "abc123"}})
        self.assertNotIn("trust-without-external-id", rules_for(document))

    def test_org_id_clears_rule(self):
        document = trust({"StringEquals": {"aws:PrincipalOrgID": "o-abc"}})
        self.assertNotIn("trust-without-external-id", rules_for(document))

    def test_service_principal_without_condition_is_reported(self):
        document = trust(principal={"Service": "ec2.amazonaws.com"})
        self.assertIn("trust-without-external-id", rules_for(document))

    def test_public_trust_uses_public_rule_only(self):
        rules = rules_for(trust(principal="*"))
        self.assertIn("public-principal", rules)
        self.assertNotIn("trust-without-external-id", rules)

    def test_data_policy_with_principal_is_not_trust(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"},
                 "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
            ]
        }
        self.assertNotIn("trust-without-external-id", rules_for(document))


class MisplacedFieldTests(unittest.TestCase):
    def test_principal_in_identity_policy_is_low(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "logs:PutLogEvents",
                 "Resource": "arn:aws:logs:::log-group:x"}
            ]
        }
        findings = [f for f in run_rules(parse_policy(document))
                    if f.rule == "principal-in-identity-policy"]
        self.assertEqual(findings[0].severity.value, "low")

    def test_deny_not_action_is_low(self):
        document = {
            "Statement": [{"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"}]
        }
        findings = [f for f in run_rules(parse_policy(document))
                    if f.rule == "deny-not-action"]
        self.assertEqual(findings[0].severity.value, "low")

    def test_allow_not_action_is_not_reported(self):
        document = {
            "Statement": [{"Effect": "Allow", "NotAction": "s3:Delete*", "Resource": "*"}]
        }
        self.assertNotIn("deny-not-action", rules_for(document))

    def test_empty_condition_block(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject",
                 "Resource": "arn:aws:s3:::b/*", "Condition": {"StringEquals": {}}}
            ]
        }
        self.assertIn("empty-condition", rules_for(document))

    def test_filled_condition_is_not_empty(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject",
                 "Resource": "arn:aws:s3:::b/*",
                 "Condition": {"StringEquals": {"s3:prefix": "public/"}}}
            ]
        }
        self.assertNotIn("empty-condition", rules_for(document))


class OrderingTests(unittest.TestCase):
    def test_high_findings_come_first(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "ecr:Get*", "Resource": "arn:aws:ecr:::x"},
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
            ]
        }
        from iamlens.findings import sort_findings

        findings = sort_findings(run_rules(parse_policy(document)))
        self.assertEqual(findings[0].severity.value, "high")

    def test_every_finding_carries_advice(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*"},
            ]
        }
        for finding in run_rules(parse_policy(document)):
            self.assertTrue(finding.advice)
            self.assertTrue(finding.where)


if __name__ == "__main__":
    unittest.main()
