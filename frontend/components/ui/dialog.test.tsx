import { render, screen } from "@testing-library/react";
import { describe, expect, test } from "vitest";
import { Dialog, DialogContent, DialogFooter, DialogTitle } from "./dialog";

function renderDialog(size?: "sm" | "md" | "lg") {
  render(
    <Dialog open>
      <DialogContent size={size}>
        <DialogTitle>T</DialogTitle>
        <DialogFooter>f</DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

describe("Dialog primitive", () => {
  test("size lg is 2xl wide", () => {
    renderDialog("lg");
    expect(document.querySelector('[data-slot="dialog-content"]')?.className).toContain("sm:max-w-2xl");
  });
  test("default size is lg-less md", () => {
    renderDialog();
    expect(document.querySelector('[data-slot="dialog-content"]')?.className).toContain("sm:max-w-lg");
  });
  test("footer cancels the popup padding", () => {
    renderDialog();
    expect(screen.getByText("f").className).toContain("-mx-6");
  });
});
