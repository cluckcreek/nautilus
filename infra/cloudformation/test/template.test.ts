/**
 * Properties of the template that cfn-lint and checkov don't check, but users' data depends on.
 * The deploy test (deploy.test.ts) checks the same rules against a real stack.
 */
import { describe, expect, it } from "vitest";
import { template, type Resource } from "./template.js";

interface Statement {
  Sid: string;
  Effect: "Allow" | "Deny";
  Action: string | string[];
  Resource?: unknown;
  NotResource?: unknown;
  Condition?: Record<string, Record<string, string>>;
}

const t = template();
const ofType = (type: string): [string, Resource][] =>
  Object.entries(t.Resources).filter(([, r]) => r.Type === type);
const statements = (r: Resource) =>
  (r.Properties.PolicyDocument as { Statement: Statement[] }).Statement;
const actions = (s: Statement) => (Array.isArray(s.Action) ? s.Action : [s.Action]);

describe("CloudFormation template", () => {
  it("has exactly one bucket, and keeps it when the stack is deleted or replaced", () => {
    const buckets = ofType("AWS::S3::Bucket");
    expect(buckets).toHaveLength(1);
    const [, b] = buckets[0]!;
    expect(b.DeletionPolicy).toBe("Retain");
    expect(b.UpdateReplacePolicy).toBe("Retain");
  });

  it("blocks public access, enforces bucket-owner ownership and encrypts at rest", () => {
    const [, b] = ofType("AWS::S3::Bucket")[0]!;
    const p = b.Properties;
    expect(p.PublicAccessBlockConfiguration).toEqual({
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    });
    expect(p.OwnershipControls).toEqual({ Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] });
    expect(JSON.stringify(p.BucketEncryption)).toContain("AES256");
    expect(p.VersioningConfiguration).toBeUndefined();
    expect(p.ObjectLockEnabled).toBeUndefined();
  });

  it("names the bucket nautilus-<12 hex characters of the stack ID>", () => {
    const [, b] = ofType("AWS::S3::Bucket")[0]!;
    expect(b.Properties.BucketName).toEqual({
      "Fn::Sub": [
        "nautilus-${Id}",
        {
          Id: {
            "Fn::Select": [
              4,
              {
                "Fn::Split": [
                  "-",
                  { "Fn::Select": [2, { "Fn::Split": ["/", { Ref: "AWS::StackId" }] }] },
                ],
              },
            ],
          },
        },
      ],
    });
  });

  it("gives devices object access to the vault bucket only, and no configuration rights", () => {
    const policies = ofType("AWS::IAM::ManagedPolicy");
    expect(policies).toHaveLength(1);
    const allowed = statements(policies[0]![1]);
    for (const s of allowed) {
      expect(s.Effect).toBe("Allow");
      expect(s.Condition).toBeUndefined();
      expect([
        { "Fn::GetAtt": ["VaultBucket", "Arn"] },
        { "Fn::Sub": "${VaultBucket.Arn}/*" },
      ]).toContainEqual(s.Resource);
      for (const a of actions(s)) expect(a).not.toContain("*");
    }
    expect(allowed.flatMap(actions).sort()).toEqual([
      "s3:AbortMultipartUpload",
      "s3:DeleteObject",
      "s3:GetObject",
      "s3:GetObjectAttributes",
      "s3:ListBucket",
      "s3:PutObject",
    ]);
  });

  it("creates no inline policies, access keys or roles", () => {
    for (const [name, r] of Object.entries(t.Resources)) {
      expect(r.Type, name).not.toMatch(/AccessKey|Role|::Policy$|InstanceProfile/);
      expect(r.Properties.Policies, name).toBeUndefined();
    }
    // An access key in the template would put the secret in the stack's records.
    expect(JSON.stringify(t.Outputs)).not.toMatch(/SecretAccessKey/);
  });

  describe("bucket policy", () => {
    const [, policy] = ofType("AWS::S3::BucketPolicy")[0]!;
    const byId = Object.fromEntries(statements(policy).map((s) => [s.Sid, s]));

    it("only denies, and applies to every principal", () => {
      for (const s of statements(policy)) {
        expect(s.Effect, s.Sid).toBe("Deny");
        expect((s as unknown as { Principal: string }).Principal, s.Sid).toBe("*");
      }
    });

    it("refuses plain HTTP and TLS older than 1.2", () => {
      expect(byId.DenyInsecureTransport!.Condition).toEqual({
        Bool: { "aws:SecureTransport": "false" },
      });
      expect(byId.DenyOldTls!.Condition).toEqual({ NumericLessThan: { "s3:TlsVersion": "1.2" } });
    });

    it("refuses any write to an object other than vault.json without If-None-Match", () => {
      const s = byId.RequireCreateOnlyWrites!;
      expect(actions(s)).toEqual(["s3:PutObject"]);
      expect(s.NotResource).toEqual({ "Fn::Sub": "${VaultBucket.Arn}/vault.json" });
      expect(s.Condition).toEqual({ Null: { "s3:if-none-match": "true" } });
    });

    it("refuses an unconditional write to vault.json", () => {
      const s = byId.RequireConditionalVaultJsonWrites!;
      expect(actions(s)).toEqual(["s3:PutObject"]);
      expect(s.Resource).toEqual({ "Fn::Sub": "${VaultBucket.Arn}/vault.json" });
      expect(s.Condition).toEqual({ Null: { "s3:if-none-match": "true", "s3:if-match": "true" } });
    });

    it("refuses to delete vault.json", () => {
      const s = byId.DenyVaultJsonDelete!;
      expect(actions(s)).toEqual(["s3:DeleteObject"]);
      expect(s.Resource).toEqual({ "Fn::Sub": "${VaultBucket.Arn}/vault.json" });
      expect(s.Condition).toBeUndefined();
    });
  });

  it("outputs what the app asks for", () => {
    expect(Object.keys(t.Outputs)).toEqual(
      expect.arrayContaining(["BucketName", "Region", "FirstDeviceUser", "DevicesGroup"]),
    );
  });
});
