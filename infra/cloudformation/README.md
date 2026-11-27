# Vault storage template

`nautilus.yaml` is the CloudFormation template a user deploys, once per vault, in their own AWS
account. The app ships a copy and saves it for the user to upload. The project hosts nothing,
so the template a user deploys is exactly the one in the app they installed.

## What it creates

| Resource           | Name                              | Notes                                                                                                                                                                                                                                   |
| ------------------ | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| S3 bucket          | `nautilus-<12 hex>`               | Block Public Access, bucket-owner-enforced, SSE-S3, incomplete multipart uploads aborted after 7 days. No versioning or Object Lock. **Kept when the stack is deleted.**                                                                |
| Bucket policy      |                                   | Applies to everyone, administrators included. Refuses plain HTTP and TLS older than 1.2; refuses writes without `If-None-Match`, except updates to `vault.json` with `If-Match` (format spec §7.4, §13); refuses deleting `vault.json`. |
| IAM managed policy | `nautilus-<id>-device`            | List the bucket; get, put and delete its objects; `GetObjectAttributes`; abort multipart uploads. Nothing else.                                                                                                                         |
| IAM group          | `nautilus-<id>-devices`           | Has the policy. Every device user is a member.                                                                                                                                                                                          |
| IAM user           | `nautilus-<id>-<FirstDeviceName>` | The first device. Its access key is created in the console, so the secret never appears in CloudFormation.                                                                                                                              |

The 12 hex characters come from the stack ID, so they stay the same when the stack is updated.

## Setup steps (what the app shows)

1. Sign in to the AWS console with an account that can create stacks and IAM users, and pick the
   region the vault should live in.
2. Open **CloudFormation → Create stack → With new resources**. The app opens
   `https://console.aws.amazon.com/cloudformation/home?region=<region>#/stacks/create`.
3. Choose **Upload a template file**, select the `nautilus.yaml` the app saved, then **Next**.
4. Enter a stack name (for example `nautilus`) and a name for this computer, then **Next**, and
   **Next** again on the options page.
5. Tick **I acknowledge that AWS CloudFormation might create IAM resources with custom names**,
   then **Submit**. Creation takes about a minute.
6. On the **Outputs** tab, open `CreateAccessKeyUrl`, choose **Create access key**, use case
   **Application running outside AWS**, and paste the key ID and secret into Nautilus along with
   `BucketName` and `Region`.

**Another device:** in IAM, create a user (named `nautilus-<id>-<device>` by convention), add it
to the `DevicesGroup` group, and create its access key. **Revoking a device:** delete its IAM user.

**Removing a vault:** deleting the stack removes the IAM resources and the bucket policy but
keeps the bucket and its data. Empty and delete the bucket in the S3 console to remove the data.

## Checks

```sh
pnpm cfn:lint            # cfn-lint and checkov (local installs, or a python container)
pnpm test                # includes test/template.test.ts: the rules above, checked statically
pnpm --filter @nautilus/infra test:deploy   # deploys to AWS, tests as the device, tears down
```

The deploy test uses your default AWS credentials and region (`NAUTILUS_TEST_S3_REGION` or
`AWS_REGION`). It creates a temporary CloudFormation service role limited to `nautilus-*` buckets
and IAM resources (or uses `NAUTILUS_DEPLOY_ROLE_ARN`), because CloudFormation can't act with
`aws login` session credentials. It then deploys a stack named `nautilus-deploytest-<random>`, and
deletes everything it created when it finishes, including the retained bucket and the role. A
run interrupted midway can leave resources named `nautilus-deploytest-*` behind.
