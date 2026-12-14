import { describe, expect, test } from "vitest";
import { canWriteProject } from "./project-role";

describe("canWriteProject", () => {
  test.each(["owner", "collaborator", "admin"])("%s may write", (r) => expect(canWriteProject(r)).toBe(true));
  test.each(["viewer", "auditor", undefined, null, ""])("%s is read-only", (r) =>
    expect(canWriteProject(r as string | undefined)).toBe(false)
  );
});
