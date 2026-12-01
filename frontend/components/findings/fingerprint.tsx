"use client";

import { Check, Copy, Hash } from "lucide-react";
import { useState } from "react";

/** A finding's full fingerprint with a copy button: the id a user pastes into the Vulnerabilities search
 *  (and the one printed in every report) to find and triage the same issue. */
export function Fingerprint({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="inline-flex items-start gap-1.5 font-mono text-xs">
      <Hash className="mt-px size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
      <span className="min-w-0 select-all" title={value}>
        {value}
      </span>
      <button
        type="button"
        aria-label={copied ? "Fingerprint copied" : "Copy fingerprint"}
        title="Copy fingerprint"
        onClick={(e) => {
          e.stopPropagation();
          navigator.clipboard.writeText(value).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          });
        }}
        className="shrink-0 rounded-sm text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-signal"
      >
        {copied ? <Check className="size-3.5 text-primary" /> : <Copy className="size-3.5" />}
      </button>
    </span>
  );
}
