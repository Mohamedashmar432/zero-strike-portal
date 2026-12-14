"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Segmented } from "@/components/ui/segmented";
import { Textarea } from "@/components/ui/textarea";
import {
  type AudienceType,
  type Broadcast,
  type BroadcastAudience,
  type BroadcastChannel,
  type BroadcastInput,
  CHANNEL_LABEL,
  DEFAULT_AUDIENCE,
  MAX_AUDIENCE_PROJECTS,
  MAX_TEST_ACCOUNTS,
  createBroadcast,
  updateBroadcast,
} from "@/lib/api/broadcasts";
import { ApiError } from "@/lib/api/client";
import { listProjects } from "@/lib/api/projects";
import { queryKeys } from "@/lib/api/query-keys";
import { listUsers } from "@/lib/api/users";

// SelectValue renders the raw value, so the visible label is passed as its child.
const SEVERITY_LABEL = { info: "Info", warning: "Warning" } as const;
type Severity = keyof typeof SEVERITY_LABEL;

// Two radio options share the `test` type; the editor tells them apart by whether accounts are chosen.
type AudienceChoice = "test_self" | "test_chosen" | "all" | "admins" | "projects";

const CHOICE_LABEL: Record<AudienceChoice, string> = {
  test_self: "Test: only me",
  test_chosen: "Test: me and chosen accounts",
  all: "Everyone",
  admins: "Portal admins",
  projects: "Members of projects",
};
const CHOICES = Object.keys(CHOICE_LABEL) as AudienceChoice[];

function choiceOf(a: BroadcastAudience): AudienceChoice {
  if (a.type === "test") return a.test_user_ids.length > 0 ? "test_chosen" : "test_self";
  return a.type;
}

function audienceFrom(choice: AudienceChoice, projectIds: string[], userIds: string[]): BroadcastAudience {
  const type: AudienceType = choice === "test_self" || choice === "test_chosen" ? "test" : choice;
  return {
    type,
    project_ids: type === "projects" ? projectIds : [],
    test_user_ids: choice === "test_chosen" ? userIds : [],
  };
}

function toggle(list: string[], id: string, max: number): string[] {
  if (list.includes(id)) return list.filter((x) => x !== id);
  return list.length >= max ? list : [...list, id];
}

/**
 * Create or edit a broadcast DRAFT. It never sends: the only thing here that reaches the server is a
 * draft save. Sending is a separate, count-confirmed step (BroadcastApproveDialog).
 */
export function BroadcastEditor({
  open,
  onOpenChange,
  draft,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Absent: a new broadcast. Present: edit that draft (saved against its revision). */
  draft?: Broadcast;
}) {
  const qc = useQueryClient();
  const initial = draft?.audience ?? DEFAULT_AUDIENCE;
  const [title, setTitle] = useState(draft?.title ?? "");
  const [body, setBody] = useState(draft?.body ?? "");
  const [link, setLink] = useState(draft?.link ?? "");
  const [severity, setSeverity] = useState<Severity>(draft?.severity ?? "info");
  const [channels, setChannels] = useState<BroadcastChannel[]>(draft?.channels ?? ["in_app"]);
  const [choice, setChoice] = useState<AudienceChoice>(choiceOf(initial));
  const [projectIds, setProjectIds] = useState<string[]>(initial.project_ids);
  const [userIds, setUserIds] = useState<string[]>(initial.test_user_ids);
  const [search, setSearch] = useState("");

  const needUsers = open && choice === "test_chosen";
  const needProjects = open && choice === "projects";
  const users = useQuery({
    queryKey: ["admin", "broadcasts", "audience-users"],
    queryFn: () => listUsers(1, 100, "approved"),
    enabled: needUsers,
  });
  const projects = useQuery({
    queryKey: ["admin", "broadcasts", "audience-projects"],
    queryFn: () => listProjects(1, 100),
    enabled: needProjects,
  });

  const input: BroadcastInput = {
    title: title.trim(),
    body: body.trim(),
    link: link.trim() || null,
    severity,
    channels,
    audience: audienceFrom(choice, projectIds, userIds),
  };
  const audienceReady =
    (choice !== "projects" || projectIds.length > 0) && (choice !== "test_chosen" || userIds.length > 0);

  const save = useMutation({
    mutationFn: () => (draft ? updateBroadcast(draft.id, draft.revision, input) : createBroadcast(input)),
    onSuccess: () => {
      toast.success(draft ? "Draft updated." : "Draft saved. Nothing has been sent.");
      qc.invalidateQueries({ queryKey: queryKeys.admin.broadcasts() });
      onOpenChange(false);
    },
    onError: (err) => {
      toast.error(err instanceof ApiError ? err.message : "Could not save the draft.");
      // A revision conflict means someone else changed it; reload the list so the next edit is current.
      if (err instanceof ApiError && err.status === 409) {
        qc.invalidateQueries({ queryKey: queryKeys.admin.broadcasts() });
      }
    },
  });

  const needle = search.trim().toLowerCase();
  const userRows = (users.data?.items ?? []).filter(
    (u) => !needle || u.email.toLowerCase().includes(needle) || u.name.toLowerCase().includes(needle)
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>{draft ? "Edit draft" : "New broadcast"}</DialogTitle>
          <DialogDescription>Saves a draft. Nothing is sent until you approve it.</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-1.5">
            <Label htmlFor="bc-title">Title</Label>
            <Input id="bc-title" value={title} maxLength={120} onChange={(e) => setTitle(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="bc-body">Message</Label>
            <Textarea id="bc-body" value={body} maxLength={4000} rows={5} onChange={(e) => setBody(e.target.value)} />
            <p className="text-xs text-muted-foreground">Optional.</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="bc-link">Link</Label>
            <Input id="bc-link" value={link} placeholder="/projects" onChange={(e) => setLink(e.target.value)} />
            <p className="text-xs text-muted-foreground">Optional. A portal path starting with /.</p>
          </div>
          <div className="space-y-1.5">
            <Label>Severity</Label>
            <Segmented
              ariaLabel="Severity"
              value={severity}
              onChange={setSeverity}
              options={(Object.keys(SEVERITY_LABEL) as Severity[]).map((v) => ({ value: v, label: SEVERITY_LABEL[v] }))}
            />
          </div>

          <fieldset className="space-y-1.5">
            <legend className="text-sm font-medium">Channels</legend>
            {(Object.keys(CHANNEL_LABEL) as BroadcastChannel[]).map((c) => (
              <label key={c} className="flex cursor-pointer items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  className="size-4"
                  checked={channels.includes(c)}
                  onChange={(e) =>
                    setChannels((cur) => {
                      const next = e.target.checked ? [...cur, c] : cur.filter((x) => x !== c);
                      return next.length === 0 ? cur : next; // at least one channel
                    })
                  }
                />
                {CHANNEL_LABEL[c]}
              </label>
            ))}
          </fieldset>

          <fieldset className="space-y-1.5">
            <legend className="text-sm font-medium">Audience</legend>
            {CHOICES.map((c) => (
              <label key={c} className="flex cursor-pointer items-center gap-2 text-sm">
                <input
                  type="radio"
                  name="bc-audience"
                  className="size-4"
                  checked={choice === c}
                  onChange={() => setChoice(c)}
                />
                {CHOICE_LABEL[c]}
              </label>
            ))}
            {choice === "test_chosen" && (
              <div className="space-y-2 rounded-sm border border-border/60 p-3">
                <Input
                  aria-label="Search accounts"
                  placeholder="Search by name or email"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">
                  {userIds.length} of {MAX_TEST_ACCOUNTS} chosen. You are always included.
                </p>
                <div className="max-h-40 space-y-1 overflow-y-auto">
                  {users.isLoading && <p className="text-xs text-muted-foreground">Loading accounts…</p>}
                  {userRows.map((u) => (
                    <label key={u.id} className="flex cursor-pointer items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        className="size-4"
                        checked={userIds.includes(u.id)}
                        disabled={!userIds.includes(u.id) && userIds.length >= MAX_TEST_ACCOUNTS}
                        onChange={() => setUserIds((cur) => toggle(cur, u.id, MAX_TEST_ACCOUNTS))}
                      />
                      <span className="truncate">
                        {u.name} <span className="text-muted-foreground">({u.email})</span>
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            )}
            {choice === "projects" && (
              <div className="space-y-2 rounded-sm border border-border/60 p-3">
                <p className="text-xs text-muted-foreground">
                  {projectIds.length} of {MAX_AUDIENCE_PROJECTS} projects chosen.
                </p>
                <div className="max-h-40 space-y-1 overflow-y-auto">
                  {projects.isLoading && <p className="text-xs text-muted-foreground">Loading projects…</p>}
                  {(projects.data?.items ?? []).map((p) => (
                    <label key={p.id} className="flex cursor-pointer items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        className="size-4"
                        checked={projectIds.includes(p.id)}
                        disabled={!projectIds.includes(p.id) && projectIds.length >= MAX_AUDIENCE_PROJECTS}
                        onChange={() => setProjectIds((cur) => toggle(cur, p.id, MAX_AUDIENCE_PROJECTS))}
                      />
                      <span className="truncate">{p.name}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}
          </fieldset>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={save.isPending}>
            Cancel
          </Button>
          <Button onClick={() => save.mutate()} disabled={!title.trim() || !audienceReady || save.isPending}>
            {save.isPending ? "Saving…" : draft ? "Save changes" : "Save draft"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
