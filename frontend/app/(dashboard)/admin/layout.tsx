import { AdminRoute } from "@/components/auth/admin-route";

/**
 * One guard for every /admin page: a non-admin gets the portal's 404 and the page's own queries never
 * mount (see AdminRoute). An Auditor keeps only /admin/audit-log.
 */
export default function AdminLayout({ children }: { children: React.ReactNode }) {
  return <AdminRoute>{children}</AdminRoute>;
}
