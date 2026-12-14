/**
 * Who may use a project's WRITE controls. Client-side only: it removes UI, the server's
 * require_member is the real gate (default-deny for viewers). A control the user cannot use is
 * absent, never rendered disabled or badged. An unknown role (still loading, or the project read
 * refused as it is for an auditor) counts as read-only so nothing flashes in and out.
 */
export function canWriteProject(role: string | undefined | null): boolean {
  return role === "owner" || role === "collaborator" || role === "admin";
}
