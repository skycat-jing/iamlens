import unittest

from iamlens.statements import parse_policy, parse_statement, principal_values


class PrincipalTests(unittest.TestCase):
    def test_string_principal(self):
        self.assertEqual(principal_values("*"), ["*"])

    def test_list_principal(self):
        self.assertEqual(principal_values(["a", "b"]), ["a", "b"])

    def test_map_principal_is_flattened_in_key_order(self):
        value = {"Service": "lambda.amazonaws.com", "AWS": ["arn:aws:iam::1:root"]}
        self.assertEqual(
            principal_values(value), ["arn:aws:iam::1:root", "lambda.amazonaws.com"]
        )

    def test_unknown_principal_type_is_empty(self):
        self.assertEqual(principal_values(None), [])
        self.assertEqual(principal_values(7), [])

    def test_non_string_list_items_are_dropped(self):
        self.assertEqual(principal_values(["a", 1, None]), ["a"])


class StatementTests(unittest.TestCase):
    def test_effect_is_normalised(self):
        statement = parse_statement({"Effect": "allow"}, 0)
        self.assertTrue(statement.allows)
        self.assertFalse(statement.denies)

    def test_single_action_string_becomes_tuple(self):
        statement = parse_statement({"Effect": "Allow", "Action": "s3:GetObject"}, 3)
        self.assertEqual(statement.actions, ("s3:GetObject",))
        self.assertEqual(statement.index, 3)

    def test_missing_fields_are_empty(self):
        statement = parse_statement({}, 0)
        self.assertEqual(statement.actions, ())
        self.assertEqual(statement.resources, ())
        self.assertEqual(statement.principals, ())
        self.assertFalse(statement.has_condition())

    def test_condition_must_be_a_mapping(self):
        self.assertFalse(parse_statement({"Condition": []}, 0).has_condition())
        self.assertTrue(parse_statement({"Condition": {"Bool": {}}}, 0).has_condition())

    def test_sid_only_kept_when_string(self):
        self.assertEqual(parse_statement({"Sid": "x"}, 0).sid, "x")
        self.assertIsNone(parse_statement({"Sid": 5}, 0).sid)

    def test_trust_statement_detection(self):
        trust = parse_statement(
            {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"},
             "Action": "sts:AssumeRole"},
            0,
        )
        self.assertTrue(trust.is_trust_policy_statement())

    def test_plain_data_statement_is_not_trust(self):
        statement = parse_statement(
            {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}, 0
        )
        self.assertFalse(statement.is_trust_policy_statement())


class ParsePolicyTests(unittest.TestCase):
    def test_single_statement_object(self):
        document = {"Statement": {"Effect": "Allow", "Action": "s3:*"}}
        statements = parse_policy(document)
        self.assertEqual(len(statements), 1)
        self.assertEqual(statements[0].actions, ("s3:*",))

    def test_indices_follow_document_order(self):
        document = {
            "Statement": [
                {"Effect": "Allow"},
                "not a statement",
                {"Effect": "Deny"},
            ]
        }
        statements = parse_policy(document)
        self.assertEqual([s.index for s in statements], [0, 2])

    def test_missing_statement_returns_empty(self):
        self.assertEqual(parse_policy({}), [])
        self.assertEqual(parse_policy({"Statement": "oops"}), [])


if __name__ == "__main__":
    unittest.main()
