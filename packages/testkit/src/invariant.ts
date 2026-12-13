/** A scenario's check found the store or the outcomes wrong: the run found a bug. */
export class InvariantViolation extends Error {
  override name = "InvariantViolation";
}

export function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new InvariantViolation(msg);
}
