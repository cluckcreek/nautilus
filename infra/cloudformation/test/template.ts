import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse, type ScalarTag, type CollectionTag } from "yaml";

export const TEMPLATE_PATH = fileURLToPath(new URL("../nautilus.yaml", import.meta.url));

/** CloudFormation's short-form tags (`!Ref x`), mapped to their long form (`{Ref: x}`). */
const FN = ["Sub", "GetAtt", "Select", "Split", "Join", "If", "Equals", "Not", "And", "Or"];
const tags: (ScalarTag | CollectionTag)[] = [
  { tag: "!Ref", resolve: (v: string) => ({ Ref: v }) } as ScalarTag,
  ...FN.flatMap((f) => [
    {
      tag: `!${f}`,
      resolve: (v: string) => ({ [`Fn::${f}`]: f === "GetAtt" ? v.split(".") : v }),
    } as ScalarTag,
    {
      tag: `!${f}`,
      collection: "seq",
      resolve: (v: { toJSON(): unknown }) => ({ [`Fn::${f}`]: v.toJSON() }),
    } as unknown as CollectionTag,
  ]),
];

export interface Resource {
  Type: string;
  DeletionPolicy?: string;
  UpdateReplacePolicy?: string;
  Properties: Record<string, unknown>;
}
export interface Template {
  Resources: Record<string, Resource>;
  Outputs: Record<string, { Value: unknown }>;
  Parameters: Record<string, unknown>;
}

export const template = (): Template =>
  parse(readFileSync(TEMPLATE_PATH, "utf8"), { customTags: tags }) as Template;
