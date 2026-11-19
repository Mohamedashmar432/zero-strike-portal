"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { ApiError } from "@/lib/api/client";
import { queryKeys } from "@/lib/api/query-keys";
import {
  getWorkspaceSettings,
  updateWorkspaceSettings,
  type WorkspaceSettings,
} from "@/lib/api/workspace-settings";

const toLines = (items: string[] | null) => (items ?? []).join("\n");
const fromLines = (text: string) =>
  text
    .split(/[\n,]+/)
    .map((l) => l.trim())
    .filter(Boolean);

function status(domains: string[], emails: string[], isDefault: boolean) {
  if (domains.length === 0 && emails.length === 0) return { warn: true, text: "Anyone can register." };
  if (domains.length === 0) return { warn: false, text: "Only the listed addresses can register." };
  if (isDefault) return { warn: false, text: "Using the built-in default domains." };
  return { warn: false, text: "Only the listed domains and addresses can register." };
}

function Editor({ ws }: { ws: WorkspaceSettings }) {
  const queryClient = useQueryClient();
  const [domains, setDomains] = useState(toLines(ws.signup_allowed_domains));
  const [emails, setEmails] = useState(toLines(ws.signup_allowed_emails));

  const save = useMutation({
    mutationFn: () =>
      updateWorkspaceSettings({
        signup_allowed_domains: fromLines(domains),
        signup_allowed_emails: fromLines(emails),
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.settings.workspace(), updated);
      setDomains(toLines(updated.signup_allowed_domains));
      setEmails(toLines(updated.signup_allowed_emails));
      toast.success("Sign-up allowlist saved");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to save"),
  });

  const s = status(fromLines(domains), fromLines(emails), ws.signup_allowed_domains_is_default === true);

  return (
    <CardContent className="space-y-4">
      <p className={`text-sm ${s.warn ? "text-destructive" : "text-muted-foreground"}`}>{s.text}</p>
      <div className="space-y-1.5">
        <Label htmlFor="signup-domains">Allowed domains</Label>
        <Textarea
          id="signup-domains"
          rows={4}
          value={domains}
          placeholder="company.com"
          onChange={(e) => setDomains(e.target.value)}
        />
        <p className="text-xs text-muted-foreground">One per line. Anyone at these domains may register or be invited.</p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="signup-emails">Allowed individual emails</Label>
        <Textarea
          id="signup-emails"
          rows={4}
          value={emails}
          placeholder="partner@other.com"
          onChange={(e) => setEmails(e.target.value)}
        />
        <p className="text-xs text-muted-foreground">
          One per line. Allowed even when their domain is not listed. With both lists empty, anyone can
          register. Existing users are not affected.
        </p>
      </div>
      <Button size="sm" disabled={save.isPending} onClick={() => save.mutate()}>
        {save.isPending ? "Saving…" : "Save allowlist"}
      </Button>
    </CardContent>
  );
}

/** Admin-only: who may register or be invited (domain list plus individual addresses). */
export function SignupAllowlistCard() {
  const settings = useQuery({
    queryKey: queryKeys.settings.workspace(),
    queryFn: getWorkspaceSettings,
  });
  if (!settings.data) return null;
  const ws = settings.data;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheck className="size-4" /> Who can register
        </CardTitle>
      </CardHeader>
      {/* keyed so a refetch with new server data resets the editor */}
      <Editor
        key={`${toLines(ws.signup_allowed_domains)}|${toLines(ws.signup_allowed_emails)}`}
        ws={ws}
      />
    </Card>
  );
}
