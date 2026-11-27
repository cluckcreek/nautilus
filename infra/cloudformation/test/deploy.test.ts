/**
 * Deploys the template to a real AWS account, then checks, as the device user it creates, that
 * Nautilus works and that everything else is refused. Tears everything down afterwards,
 * including the retained bucket.
 *
 * Skipped unless NAUTILUS_DEPLOY_TEST=1. Uses the default AWS credentials and
 * NAUTILUS_TEST_S3_REGION or AWS_REGION (default us-east-1). `pnpm --filter @nautilus/infra
 * test:deploy` sets the flag. Takes about two minutes; costs a few requests.
 *
 * CloudFormation creates the stack through a temporary service role that the test creates and
 * deletes, limited to nautilus-* buckets and IAM resources. CloudFormation can't act with
 * `aws login` session credentials ("The security token included in the request is invalid"),
 * and a role is how CI will deploy anyway. Set NAUTILUS_DEPLOY_ROLE_ARN to use an existing role.
 */
import { readFileSync } from "node:fs";
import {
  CloudFormationClient,
  CreateStackCommand,
  DeleteStackCommand,
  DescribeStacksCommand,
  waitUntilStackCreateComplete,
  waitUntilStackDeleteComplete,
} from "@aws-sdk/client-cloudformation";
import {
  CreateAccessKeyCommand,
  CreateRoleCommand,
  DeleteAccessKeyCommand,
  DeleteRoleCommand,
  DeleteRolePolicyCommand,
  IAMClient,
  PutRolePolicyCommand,
} from "@aws-sdk/client-iam";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import {
  DeleteBucketCommand,
  DeleteBucketPolicyCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetBucketPolicyCommand,
  ListBucketsCommand,
  ListObjectsV2Command,
  PutBucketVersioningCommand,
  PutObjectCommand,
  S3Client,
  type S3ClientConfig,
} from "@aws-sdk/client-s3";
import {
  ARGON2_TEST_PARAMS,
  ConflictError,
  createVault,
  openVault,
  randomBytes,
  S3Store,
  type AwsCredentials,
} from "@nautilus/core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TEMPLATE_PATH } from "./template.js";

const enabled = process.env.NAUTILUS_DEPLOY_TEST === "1";
const region = process.env.NAUTILUS_TEST_S3_REGION ?? process.env.AWS_REGION ?? "us-east-1";
const stackName = `nautilus-deploytest-${randomBytes(4).toString("hex")}`;
const roleName = `${stackName}-cfn`;
const ROLE_POLICY = "deploy";
const sleep = (ms: number) => new Promise((res) => setTimeout(res, ms));

/** Just what CloudFormation needs to create and delete this template's resources. */
function rolePolicy(account: string) {
  const iam = (kind: string) => `arn:aws:iam::${account}:${kind}/nautilus-*`;
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Action: [
          "s3:CreateBucket",
          "s3:DeleteBucket",
          "s3:PutBucket*",
          "s3:DeleteBucketPolicy",
          "s3:PutEncryptionConfiguration",
          "s3:PutLifecycleConfiguration",
          "s3:Get*",
          "s3:ListBucket",
        ],
        Resource: "arn:aws:s3:::nautilus-*",
      },
      {
        Effect: "Allow",
        Action: [
          "iam:CreateUser",
          "iam:DeleteUser",
          "iam:GetUser",
          "iam:TagUser",
          "iam:UntagUser",
          "iam:ListUserTags",
          "iam:AddUserToGroup",
          "iam:RemoveUserFromGroup",
          "iam:ListGroupsForUser",
          "iam:ListAttachedUserPolicies",
          "iam:ListUserPolicies",
          "iam:ListAccessKeys",
          "iam:GetLoginProfile",
        ],
        Resource: iam("user"),
      },
      {
        Effect: "Allow",
        Action: [
          "iam:CreateGroup",
          "iam:DeleteGroup",
          "iam:GetGroup",
          "iam:AttachGroupPolicy",
          "iam:DetachGroupPolicy",
          "iam:ListAttachedGroupPolicies",
          "iam:ListGroupPolicies",
          "iam:AddUserToGroup",
          "iam:RemoveUserFromGroup",
        ],
        Resource: iam("group"),
      },
      {
        Effect: "Allow",
        Action: [
          "iam:CreatePolicy",
          "iam:DeletePolicy",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "iam:ListPolicyVersions",
          "iam:CreatePolicyVersion",
          "iam:DeletePolicyVersion",
          "iam:ListEntitiesForPolicy",
          "iam:TagPolicy",
        ],
        Resource: iam("policy"),
      },
    ],
  };
}

/** The AWS error name of a failed call, or "ok". */
async function outcome(f: () => Promise<unknown>): Promise<string> {
  try {
    await f();
    return "ok";
  } catch (e) {
    return (e as Error).name;
  }
}

describe.runIf(enabled)(`deployed stack (${region})`, () => {
  const cfn = new CloudFormationClient({ region });
  const iam = new IAMClient({ region });
  const admin = new S3Client({ region });
  let bucket = "";
  let roleArn = process.env.NAUTILUS_DEPLOY_ROLE_ARN;
  let ownRole = false;
  let user = "";
  let key: AwsCredentials | undefined;
  let device: S3Client;
  let store: S3Store;
  const deviceClient = (extra: Partial<S3ClientConfig> = {}) =>
    new S3Client({ region, credentials: key!, ...extra });

  beforeAll(async () => {
    if (!roleArn) {
      const { Account } = await new STSClient({ region }).send(new GetCallerIdentityCommand({}));
      const { Role } = await iam.send(
        new CreateRoleCommand({
          RoleName: roleName,
          Description: "Temporary: lets CloudFormation deploy the Nautilus deploy test stack.",
          MaxSessionDuration: 3600,
          AssumeRolePolicyDocument: JSON.stringify({
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Principal: { Service: "cloudformation.amazonaws.com" },
                Action: "sts:AssumeRole",
                Condition: { StringEquals: { "aws:SourceAccount": Account } },
              },
            ],
          }),
        }),
      );
      ownRole = true;
      roleArn = Role!.Arn!;
      await iam.send(
        new PutRolePolicyCommand({
          RoleName: roleName,
          PolicyName: ROLE_POLICY,
          PolicyDocument: JSON.stringify(rolePolicy(Account!)),
        }),
      );
      await sleep(15_000); // a new role takes a few seconds before it can be assumed
    }
    const { StackId } = await cfn.send(
      new CreateStackCommand({
        StackName: stackName,
        TemplateBody: readFileSync(TEMPLATE_PATH, "utf8"),
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        Parameters: [{ ParameterKey: "FirstDeviceName", ParameterValue: "deploytest" }],
        RoleARN: roleArn,
        OnFailure: "DELETE",
      }),
    );
    // The template's naming rule: known now, so a bucket retained by a failed create is cleaned up.
    bucket = `nautilus-${StackId!.split("/")[2]!.split("-")[4]}`;
    await waitUntilStackCreateComplete({ client: cfn, maxWaitTime: 600 }, { StackName: StackId });
    const { Stacks } = await cfn.send(new DescribeStacksCommand({ StackName: stackName }));
    const out = Object.fromEntries(
      (Stacks?.[0]?.Outputs ?? []).map((o) => [o.OutputKey!, o.OutputValue!]),
    );
    expect(out.BucketName).toBe(bucket);
    user = out.FirstDeviceUser!;
    expect(out.Region).toBe(region);

    // What the user does in the IAM console after the stack is created.
    const { AccessKey } = await iam.send(new CreateAccessKeyCommand({ UserName: user }));
    key = { accessKeyId: AccessKey!.AccessKeyId!, secretAccessKey: AccessKey!.SecretAccessKey! };
    device = deviceClient();
    store = new S3Store({ bucket, region, credentials: key });

    // A new key takes a few seconds to work.
    for (let i = 0; ; i++) {
      const r = await outcome(() => device.send(new ListObjectsV2Command({ Bucket: bucket })));
      if (r === "ok") break;
      if (i === 60) throw new Error(`device key never started working: ${r}`);
      await sleep(2000);
    }
  });

  afterAll(async () => {
    if (key)
      await iam.send(new DeleteAccessKeyCommand({ UserName: user, AccessKeyId: key.accessKeyId }));
    // Ignores "does not exist": a failed create has already deleted the stack.
    await outcome(async () => {
      await cfn.send(new DeleteStackCommand({ StackName: stackName }));
      await waitUntilStackDeleteComplete(
        { client: cfn, maxWaitTime: 600 },
        { StackName: stackName },
      );
    });
    if (ownRole) {
      await iam.send(new DeleteRolePolicyCommand({ RoleName: roleName, PolicyName: ROLE_POLICY }));
      await iam.send(new DeleteRoleCommand({ RoleName: roleName }));
    }
    if (
      !bucket ||
      (await outcome(() => admin.send(new ListObjectsV2Command({ Bucket: bucket })))) !== "ok"
    )
      return;
    // The bucket is retained by design; the stack deletion removed its policy, so vault.json
    // can be deleted now. Clear it out and delete it.
    await outcome(() => admin.send(new DeleteBucketPolicyCommand({ Bucket: bucket })));
    for (;;) {
      const { Contents } = await admin.send(new ListObjectsV2Command({ Bucket: bucket }));
      if (!Contents?.length) break;
      await admin.send(
        new DeleteObjectsCommand({
          Bucket: bucket,
          Delete: { Objects: Contents.map((o) => ({ Key: o.Key! })) },
        }),
      );
    }
    await admin.send(new DeleteBucketCommand({ Bucket: bucket }));
  });

  it("names the bucket nautilus-<12 hex characters>", () => {
    expect(bucket).toMatch(/^nautilus-[0-9a-f]{12}$/);
  });

  it("lets the device create, unlock, change and recover a vault", async () => {
    const { vault, recoveryWords } = await createVault({
      store,
      passphrase: "first passphrase",
      kdf: ARGON2_TEST_PARAMS,
    });
    await vault.updateBody((b) => {
      if (!b.devices.length)
        b.devices.push({
          id: Buffer.alloc(16, 1),
          name: "deploy test",
          pub: Buffer.alloc(32, 2),
          added: Date.now(),
        });
    });
    await vault.changePassphrase("second passphrase", { kdf: ARGON2_TEST_PARAMS });
    vault.lock();
    const again = await (await openVault(store)).unlockWithPassphrase("second passphrase");
    expect(again.body.devices.map((d) => d.name)).toEqual(["deploy test"]);
    again.lock();
    const recovered = await (await openVault(store)).unlockWithRecoveryWords(recoveryWords);
    expect(recovered.body.devices).toHaveLength(1);
    recovered.lock();
  });

  it("lets the device create immutable objects, read them back and delete them", async () => {
    const k = `packs/${randomBytes(32).toString("hex")}`;
    await store.putIfAbsent(k, Buffer.from("pack"));
    await expect(store.putIfAbsent(k, Buffer.from("other"))).rejects.toBeInstanceOf(ConflictError);
    expect((await store.get(k)).body.toString()).toBe("pack");
    expect((await store.head(k))?.checksumSha256).toBeTruthy();
    const listed: string[] = [];
    for await (const o of store.list("packs/")) listed.push(o.key);
    expect(listed).toContain(k);
    await store.delete(k);
    expect(await store.head(k)).toBeNull();
  });

  describe("refuses", () => {
    const put = (c: S3Client, Key: string, cond: { IfNoneMatch?: string; IfMatch?: string }) =>
      outcome(() => c.send(new PutObjectCommand({ Bucket: bucket, Key, Body: "x", ...cond })));

    it("an unconditional write, from anyone, including an administrator", async () => {
      for (const c of [device, admin]) {
        expect(await put(c, `packs/${randomBytes(8).toString("hex")}`, {})).toBe("AccessDenied");
        expect(await put(c, "vault.json", {})).toBe("AccessDenied");
      }
    });

    it("overwriting an object other than vault.json, even with If-Match", async () => {
      const k = `packs/${randomBytes(8).toString("hex")}`;
      const { etag } = await store.putIfAbsent(k, Buffer.from("pack"));
      expect(await put(device, k, { IfMatch: etag })).toBe("AccessDenied");
      expect((await store.get(k)).body.toString()).toBe("pack");
    });

    it("deleting vault.json, from anyone", async () => {
      for (const c of [device, admin])
        expect(
          await outcome(() =>
            c.send(new DeleteObjectCommand({ Bucket: bucket, Key: "vault.json" })),
          ),
        ).toBe("AccessDenied");
      expect(await store.head("vault.json")).not.toBeNull();
    });

    it("plain HTTP", async () => {
      const http = deviceClient({
        endpoint: `http://s3.${region}.amazonaws.com`,
        forcePathStyle: true,
      });
      expect(await outcome(() => http.send(new ListObjectsV2Command({ Bucket: bucket })))).toBe(
        "AccessDenied",
      );
    });

    it("the device anything outside the bucket's objects", async () => {
      expect(await outcome(() => device.send(new ListBucketsCommand({})))).toBe("AccessDenied");
      expect(await outcome(() => device.send(new GetBucketPolicyCommand({ Bucket: bucket })))).toBe(
        "AccessDenied",
      );
      expect(
        await outcome(() => device.send(new DeleteBucketPolicyCommand({ Bucket: bucket }))),
      ).toBe("AccessDenied");
      expect(
        await outcome(() =>
          device.send(
            new PutBucketVersioningCommand({
              Bucket: bucket,
              VersioningConfiguration: { Status: "Suspended" },
            }),
          ),
        ),
      ).toBe("AccessDenied");
      expect(await outcome(() => device.send(new DeleteBucketCommand({ Bucket: bucket })))).toBe(
        "AccessDenied",
      );
      const deviceIam = new IAMClient({ region, credentials: key! });
      expect(
        await outcome(() => deviceIam.send(new CreateAccessKeyCommand({ UserName: user }))),
      ).toBe("AccessDenied");
    });
  });
});

describe.skipIf(enabled)("deployed stack", () => {
  it.skip("set NAUTILUS_DEPLOY_TEST=1 to deploy the template to AWS and test it", () => {});
});
