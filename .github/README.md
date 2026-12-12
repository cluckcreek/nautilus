# CI

| Workflow          | When                                        | What                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ci.yml`          | every push to `main` and every pull request | format, lint, typecheck, test-vector reader, the same vectors cross-checked in Python with other libraries, all tests against a SeaweedFS S3 emulator (including the `S3Store` contract and the crash scenarios), 60 s of fuzzing per target, the crash harness over seeds 1–100 in both modes, cfn-lint and checkov, the desktop end-to-end tests (Xvfb + GNOME Keyring in Docker) and the packaged-build smoke test, and unsigned installers plus unit tests on Linux, macOS and Windows |
| `nightly.yml`     | daily at 06:17 UTC, or by hand              | one hour of fuzzing per target, the crash harness from a random start seed (1,000 seeds in-process, 500 with real processes), property tests at 10,000 runs each, and a check that regenerating the test vectors changes nothing                                                                                                                                                                                                                                                           |
| `deploy-test.yml` | by hand only                                | deploys the CloudFormation template to a sandbox AWS account, checks the bucket policy with a real device key, and deletes everything                                                                                                                                                                                                                                                                                                                                                      |

Fuzz crashers are uploaded as a `fuzz-crashers*` artifact. A failing crash seed is printed with
its schedule; replay it locally with
`pnpm crash --seed <n> --scenario <name> --mode <mode>`.

The M0 exit gate needs seven nightly runs in a row to pass.

## Running the same checks locally

- S3 emulator: `sh tools/ci/s3-emulator.sh`, then run tests with
  `NAUTILUS_TEST_S3_ENDPOINT=http://localhost:18333 NAUTILUS_TEST_S3_BUCKET=nautilus-test AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test pnpm test`.
- Fuzzing needs glibc 2.38 or newer. On older Linux, see the container command in
  `packages/core/fuzz/run.ts`.
- `pnpm cfn:lint` uses a Python container if cfn-lint and checkov aren't installed.
- Desktop end to end: `pnpm --filter @nautilus/desktop test:e2e` (needs Docker and the emulator).

## Setting up the deploy test

The workflow signs in to AWS with GitHub's OIDC provider; no AWS keys are stored in GitHub.

1. In a sandbox AWS account, add the OIDC identity provider
   `token.actions.githubusercontent.com` (audience `sts.amazonaws.com`).
2. Create a role that trusts it for this repository's `aws-sandbox` environment
   (condition `token.actions.githubusercontent.com:sub` =
   `repo:<owner>/<repo>:environment:aws-sandbox`), with the policy below.
3. In the repository settings, create the `aws-sandbox` environment (add required reviewers if
   you like) and set the variable `NAUTILUS_CI_ROLE_ARN` to the role's ARN.
4. Optional: set `NAUTILUS_DEPLOY_ROLE_ARN` to a standing CloudFormation service role. Without
   it the test creates a temporary one named `nautilus-deploytest-*-cfn` and deletes it.

The role's policy (replace `ACCOUNT`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cloudformation:CreateStack",
        "cloudformation:DescribeStacks",
        "cloudformation:DeleteStack"
      ],
      "Resource": "arn:aws:cloudformation:*:ACCOUNT:stack/nautilus-deploytest-*/*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:GetRole",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:PassRole"
      ],
      "Resource": "arn:aws:iam::ACCOUNT:role/nautilus-deploytest-*"
    },
    {
      "Effect": "Allow",
      "Action": ["iam:CreateAccessKey", "iam:DeleteAccessKey"],
      "Resource": "arn:aws:iam::ACCOUNT:user/nautilus-*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:DeleteObject", "s3:DeleteBucketPolicy", "s3:DeleteBucket"],
      "Resource": ["arn:aws:s3:::nautilus-*", "arn:aws:s3:::nautilus-*/*"]
    }
  ]
}
```
