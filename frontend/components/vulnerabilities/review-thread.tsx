"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Send } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { ApiError } from "@/lib/api/client";
import {
  MAX_MESSAGE_CHARS,
  getReviewThread,
  postReviewMessage,
  reviewThreadKey,
  type ReviewMessage,
  type ReviewThread as Thread,
} from "@/lib/api/review-threads";
import { queryKeys } from "@/lib/api/query-keys";
import type { FindingReview } from "@/lib/api/vulnerabilities";
import { extensionPendingLine } from "@/lib/review-labels";
import { cn } from "@/lib/utils";

export const REVIEW_THREAD_ID = "review-thread";

function MessageList({ messages }: { messages: ReviewMessage[] }) {
  return (
    <ol className="space-y-3">
      {messages.map((m) => (
        <li
          key={m.id}
          className={cn(
            "space-y-1 rounded-sm border-l-2 px-3 py-2",
            m.author_side === "admin" ? "border-signal bg-muted/40" : "border-border"
          )}
        >
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs">
            <span className="min-w-0 font-medium text-foreground [overflow-wrap:anywhere]">{m.author_name ?? m.author_email ?? "Unknown"}</span>
            <span className="legend rounded-sm border-l-2 border-border px-1.5 py-0.5 text-muted-foreground">
              {m.author_side === "admin" ? "Portal admin" : "Requester"}
            </span>
            <time className="font-mono text-[11px] text-muted-foreground" dateTime={m.created_at}>
              {new Date(m.created_at).toLocaleString()}
            </time>
          </div>
          <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground [overflow-wrap:anywhere]">{m.body}</p>
        </li>
      ))}
    </ol>
  );
}

/** Copy above the composer, per who is writing and what the request is waiting on. */
function composerHint(thread: Thread, review: Pick<FindingReview, "status"> | null): string | null {
  if (thread.post_as === "admin") {
    if (review?.status === "pending")
      return "Asking moves this request to In review. It keeps blocking CI until you decide.";
    if (review?.status === "provisional")
      return "Asking moves this request to In review. The exemption stays in effect while you wait.";
  }
  return null;
}

/**
 * The admin <-> requester conversation on a finding's review. The server decides who may post
 * (`can_post`/`post_as`), so the composer is only rendered when the server would accept it. A
 * `#review-thread` link (notifications) scrolls here once the thread has loaded, and focuses the
 * composer when the viewer is the requester being asked to answer.
 */
export function ReviewThread({
  projectId,
  vulnerabilityId,
  review,
}: {
  projectId: string;
  vulnerabilityId: string;
  review: (Pick<FindingReview, "status" | "exempt"> &
    Partial<Pick<FindingReview, "extension" | "expires_at" | "requested_expires_at">>) | null;
}) {
  const qc = useQueryClient();
  const [body, setBody] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);
  const composerRef = useRef<HTMLTextAreaElement>(null);
  const handledHash = useRef(false);

  const { data: thread, isLoading } = useQuery({
    queryKey: reviewThreadKey(projectId, vulnerabilityId),
    queryFn: () => getReviewThread(projectId, vulnerabilityId),
    // A finding with no review has no thread: the server 404s and there is nothing to show.
    retry: false,
  });

  useEffect(() => {
    if (!thread || handledHash.current) return;
    if (window.location.hash !== `#${REVIEW_THREAD_ID}`) return;
    handledHash.current = true;
    rootRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    if (thread.can_post && thread.post_as === "requester") composerRef.current?.focus({ preventScroll: true });
  }, [thread]);

  const send = useMutation({
    mutationFn: () => postReviewMessage(projectId, vulnerabilityId, body.trim()),
    onSuccess: (next) => {
      qc.setQueryData(reviewThreadKey(projectId, vulnerabilityId), next);
      setBody("");
      // The review's status / awaiting / message_count moved with the post.
      qc.invalidateQueries({ queryKey: queryKeys.projects.vulnerability(projectId, vulnerabilityId) });
      qc.invalidateQueries({ queryKey: ["admin", "finding-reviews"] });
      toast.success(next.post_as === "admin" ? "Question sent." : "Reply sent.");
    },
    // 403 / 409 / 422 refusals carry a readable message; a stale thread is refetched so the UI matches.
    onError: (e) => {
      toast.error(e instanceof ApiError ? e.message : "Could not send the message.");
      qc.invalidateQueries({ queryKey: reviewThreadKey(projectId, vulnerabilityId) });
    },
  });

  if (isLoading) return <Skeleton className="h-24 w-full" />;
  if (!thread) return null;
  if (!review && thread.messages.length === 0 && thread.earlier.length === 0) return null;

  const hint = composerHint(thread, review);
  const tooLong = body.length > MAX_MESSAGE_CHARS;
  const asked = thread.awaiting === "requester";

  return (
    <div id={REVIEW_THREAD_ID} ref={rootRef} className="scroll-mt-20">
      <Card>
        <CardHeader>
          <CardTitle>Conversation</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {asked && thread.post_as === "requester" && (
            <p
              role="status"
              className="rounded-sm border-l-2 border-severity-medium bg-severity-medium-tint px-3 py-2 text-sm text-severity-medium"
            >
              A portal admin asked a question. Your request stays in review until you answer.
            </p>
          )}
          {asked && thread.post_as !== "requester" && (
            <p className="legend text-muted-foreground">Waiting on: Requester</p>
          )}
          {thread.awaiting === "admin" && <p className="legend text-muted-foreground">Waiting on: Admin</p>}
          {review &&
            (() => {
              const line = extensionPendingLine({
                exempt: review.exempt,
                expires_at: review.expires_at ?? null,
                requested_expires_at: review.requested_expires_at ?? null,
                extension: review.extension,
              });
              return line ? (
                <p role="status" className="rounded-sm border-l-2 border-status-progress bg-status-progress-tint px-3 py-2 text-sm text-status-progress">
                  {line}
                </p>
              ) : null;
            })()}

          {thread.messages.length === 0 ? (
            <p className="text-sm text-muted-foreground">No questions yet.</p>
          ) : (
            <MessageList messages={thread.messages} />
          )}

          {thread.can_post && (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (body.trim() && !tooLong) send.mutate();
              }}
            >
              {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
              <Textarea
                ref={composerRef}
                value={body}
                onChange={(e) => setBody(e.target.value)}
                aria-label={thread.post_as === "admin" ? "Question for the requester" : "Reply to the portal admin"}
                placeholder={thread.post_as === "admin" ? "Ask the requester a question…" : "Write a reply…"}
                className="min-h-20"
                aria-invalid={tooLong}
                maxLength={MAX_MESSAGE_CHARS}
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className={cn("font-mono text-[11px]", tooLong ? "text-destructive" : "text-muted-foreground")}>
                  {body.length} / {MAX_MESSAGE_CHARS}
                </span>
                <Button type="submit" disabled={!body.trim() || tooLong || send.isPending}>
                  <Send />
                  {send.isPending
                    ? "Sending…"
                    : thread.messages.length === 0
                      ? "Send message"
                      : thread.post_as === "admin"
                        ? "Send question"
                        : "Send reply"}
                </Button>
              </div>
            </form>
          )}

          {thread.earlier.map((t) => (
            <details key={t.review_id} className="rounded-sm border border-border px-3 py-2">
              <summary className="cursor-pointer text-sm text-muted-foreground">
                Earlier request ({t.messages.length} {t.messages.length === 1 ? "message" : "messages"})
              </summary>
              <div className="pt-3">
                <MessageList messages={t.messages} />
              </div>
            </details>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
