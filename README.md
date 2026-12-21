# iamlens

An IAM policy is a small file with a lot of reach. The dangerous ones usually look
tidy: a `*` here, a `PassRole` there, a trust policy that forgets an external ID. A
reviewer reading forty of them in a pull request stops noticing.

`iamlens` reads the JSON and names the specific over-grants. It is a static reader:
no AWS credentials, no API calls, no `iam simulate-principal-policy`. Point it at the
files in your repository and it tells you which statement to change.

## Install and run

```console
$ pip install .
$ iamlens policies/ci-deploy.json
policies/ci-deploy.json: 2 finding(s) (1 high, 1 medium)
  statement 2: high: [pass-role-unscoped] iam:PassRole is allowed on Resource *
    advice: PassRole is privilege escalation: a caller can hand any role to a
            service it controls. Name the role ARNs and add iam:PassedToService.
  statement 0: medium: [action-wildcard] Wildcard actions grant actions the author
            did not list (ecr:*)
    advice: Wildcards grow silently as a service adds actions. List the actions, or
            confirm the service has no write actions you would not grant.
```

Exit codes are 0 when the files were read, 1 with `--strict` when anything was
reported, and 2 when a file could not be parsed. `--json` prints the same findings as
machine-readable output, and `--min-severity medium` hides the low findings.

## What it reads

- A bare policy document: `{"Version": ..., "Statement": [...]}`.
- The output of `aws iam get-policy-version`, including the URL-encoded `Document`
  string that command returns.
- A wrapper with the document under `document`, `Document` or `policy`.

Both identity policies and trust policies are accepted; `Principal` is what tells them
apart, and it is reported as `resource` kind when present.

## Rules

| Rule | Severity | What it catches |
| --- | --- | --- |
| `allow-full-admin` | high | `Action: *` with `Resource: *` and no condition |
| `public-principal` | high | `Principal: "*"` with no account guard condition |
| `pass-role-unscoped` | high | `iam:PassRole` on `Resource: *` |
| `action-wildcard` | medium / low | Service or verb wildcards; medium when they can write |
| `write-on-all-resources` | medium | Write actions on `Resource: *` |
| `trust-without-external-id` | medium | A role assumed by another account with no `sts:ExternalId` |
| `empty-condition` | medium | A `Condition` operator with no keys |
| `deny-not-action` | low | A `Deny` written as `NotAction` |
| `principal-in-identity-policy` | low | `Principal` in a policy that ignores it |

Findings never overlap on purpose: one statement granting `s3:*` on `*` gets the
wildcard finding, not both the wildcard and the resource finding, and `PassRole` on
`*` gets the escalation finding alone.

### Why `Principal: "*"` is not always a bug

A public read on a static bucket, or a queue policy that only accepts writes from one
account, legitimately uses `Principal: "*"`. The rule stays quiet when the statement
also carries `aws:SourceAccount`, `aws:SourceArn`, `aws:PrincipalOrgID`,
`aws:PrincipalAccount` or `aws:UserID`. Those conditions are what turn "anyone" into
"one caller".

### Why `PassRole` gets its own rule

`iam:PassRole` on `*` is privilege escalation rather than a data exposure: a caller can
attach any role, including an administrator role, to a service it controls and then
run as that role. Scoping `Resource` to named role ARNs, plus
`iam:PassedToService`, is the usual fix. Because that is a different problem from
"writes on every resource", it is reported once.

## Limits

This is a review aid, not a policy simulator. It does not know:

- whether an action exists in the current AWS service catalogue, or whether a
  wildcard matches a write action the service added last week;
- the difference between a service wildcard on a read-only service and a permissive
  one — it guesses from the action verb;
- permissions boundaries, SCPs, session policies or resource-policy evaluation
  order, so a reported statement may be harmless in its account;
- `NotResource`, which is parsed but not yet used by a rule.

A clean run means "no known over-grant pattern in these files", not "this policy is
safe". Read the diff before you trust the tool.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT.
