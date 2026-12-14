"""The notification event catalog.

Every event a user can subscribe to is declared here once, and nothing may be notified that
is not in this table — `notification_service.notify` raises on an unknown key. That keeps the
preferences UI, the delivery path, and the emission sites from drifting apart, which is the
usual way a notification system ends up with switches that control nothing.

`audience` decides who can receive an event at all, before per-user preferences are applied:

- "project" — every member of the project the event names.
- "admin"   — portal admins only. Spend, quota and infrastructure events: these are decisions
              a project member cannot act on, and quota requests name a requester, so
              broadcasting them to the project would leak one team's asks to another.
- "all"     — every active, approved user (announcements, scanner and rule-pack releases). These are
              NEVER delivered by `notify()`: only `broadcast_service` sends them, after an admin approved
              the exact recipient counts.

`portal_health` marks events that describe the portal's own infrastructure (SMTP, queue, scanner
binary, advisory feed, unhandled errors). A test asserts every one of them is admin-audience, so a new
health event cannot ship to project members.
"""

from dataclasses import dataclass
from typing import Literal

Audience = Literal["project", "admin", "all"]
Category = Literal["project", "portal", "scanner"]
CATEGORIES: tuple[Category, ...] = ("project", "portal", "scanner")


@dataclass(frozen=True)
class NotificationEvent:
    key: str
    label: str
    description: str
    audience: Audience
    # Which tab of the notifications page the event lands in. Required (no default) so a new
    # event cannot forget to pick one. Derived from the key at read time, never stored on a row.
    category: Category
    # Whether a brand-new user is subscribed to this by default. Kept deliberately narrow:
    # a notification system whose defaults are "everything" trains people to ignore it.
    default_in_app: bool = True
    default_email: bool = False
    # False = in-app only; notify() never emails it, whatever a user's stored preference says.
    emailable: bool = True
    # Delivered in-app whatever the user's stored preference says (action-required or
    # announcement events a person must not miss). Email still honours preference.
    always_in_app: bool = False
    # Describes the portal's own infrastructure. Must be audience="admin" (asserted in tests).
    portal_health: bool = False


EVENTS: tuple[NotificationEvent, ...] = (
    NotificationEvent(
        key="scan.completed",
        label="Scan completed",
        description="A scan finished and its findings are available.",
        audience="project",
        category="project",
    ),
    NotificationEvent(
        key="scan.failed",
        label="Scan failed",
        description="A scan could not complete — clone, scanner or timeout failure.",
        audience="project",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="compliance.audit_completed",
        label="Compliance audit completed",
        description="An audit finished. Says how many controls failed.",
        audience="project",
        category="project",
    ),
    NotificationEvent(
        key="compliance.controls_failing",
        label="Compliance controls failing",
        description="An audit finished with one or more failing controls.",
        audience="project",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="autofix.proposal_created",
        label="Auto-fix proposal ready",
        description="An AI fix proposal is waiting for review.",
        audience="project",
        category="project",
    ),
    NotificationEvent(
        key="autofix.apply_failed",
        label="Auto-fix apply failed",
        description="An approved fix could not be applied or its re-scan blocked the PR.",
        audience="project",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="autofix.quota_exhausted",
        label="Auto-fix allowance exhausted",
        description="A scan used its full auto-fix allowance.",
        audience="project",
        category="project",
    ),
    NotificationEvent(
        key="ai.budget_threshold",
        label="AI budget alert",
        description="A project crossed its AI budget alert threshold or reached its monthly limit. "
        "Sent to the project owner.",
        audience="project",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="autofix.quota_requested",
        label="Auto-fix allowance requested",
        description="Someone asked for extra auto-fix headroom and is waiting on a decision.",
        audience="admin",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="finding.review_requested",
        label="Finding review requested",
        description="A member asked for a finding to stop blocking CI (false positive or accepted risk).",
        audience="admin",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="finding.review_decided",
        label="Finding review decided",
        description="An admin accepted, rejected or revoked your request to exempt a finding.",
        audience="project",
        category="project",
        emailable=False,
    ),
    NotificationEvent(
        key="risk.acknowledgement_requested",
        label="Risk acknowledgement requested",
        description="An admin asked the project owner to acknowledge the findings accepted as risk. "
        "Sent to the project owner only.",
        audience="project",
        category="project",
        emailable=False,
    ),
    NotificationEvent(
        key="risk.acknowledged",
        label="Risk acknowledged",
        description="A recipient acknowledged an accepted-risk batch an admin sent them.",
        audience="admin",
        category="project",
        emailable=False,
    ),
    NotificationEvent(
        key="scanner.unhealthy",
        label="Scanner unhealthy",
        description="The scanner binary is missing or failing to run.",
        audience="admin",
        category="scanner",
        default_email=True,
        portal_health=True,
    ),
    NotificationEvent(
        key="scanner.binary_missing",
        label="Scanner download missing",
        description="A published scanner binary's file is gone from storage, so CI downloads fail. "
        "Re-run the scanner release pipeline to republish it.",
        audience="admin",
        category="scanner",
        default_email=True,
        portal_health=True,
    ),
    NotificationEvent(
        key="user.signup_requested",
        label="New signup request",
        description="Someone registered and is waiting for an admin to approve their access.",
        audience="admin",
        category="portal",
        default_email=True,
    ),
    NotificationEvent(
        key="scan_engine.rule_noisy",
        label="Scanner rule is noisy",
        description="A scanner rule crossed the false-positive threshold. Review it in the Scan Engine.",
        audience="admin",
        category="scanner",
    ),
    NotificationEvent(
        key="email.delivery_failed",
        label="Email delivery failing",
        description="The portal could not send an email. Check SMTP settings and the server log.",
        audience="admin",
        category="portal",
        # Emailing about broken email is noise (and often impossible).
        emailable=False,
        portal_health=True,
    ),
    NotificationEvent(
        key="scanner.download_failed",
        label="Scanner download failed",
        description="A CI pipeline asked for a scanner binary the portal could not serve (unknown version, "
        "no build for that OS/arch, or the file is missing).",
        audience="admin",
        category="scanner",
        default_in_app=False,
        portal_health=True,
    ),
    NotificationEvent(
        key="pipeline.upload_stalled",
        label="Pipeline upload stalled",
        description="A CI/CD scan was created but never finished - the pipeline most likely died mid-run.",
        audience="project",
        category="project",
        default_in_app=False,
    ),
    NotificationEvent(
        key="pipeline.silent",
        label="Pipeline went silent",
        description="A project whose pipeline normally scans several days a week has sent no scan for 24 hours.",
        audience="project",
        category="project",
        default_in_app=False,
    ),
    NotificationEvent(
        key="dependency.new_advisory",
        label="New dependency advisory",
        description="An advisory published in the last 72 hours affects a package in your project's "
        "latest dependency inventory.",
        audience="project",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="advisories.feed_unreachable",
        label="Advisory feed unreachable",
        description="The portal could not read the OSV advisory feed for several hours, so new "
        "dependency advisories are not being checked.",
        audience="admin",
        category="portal",
        default_email=True,
        portal_health=True,
    ),
    NotificationEvent(
        key="portal.error",
        label="Portal error",
        description="The backend logged an error. Repeats of the same error are sent once an hour.",
        audience="admin",
        category="portal",
        default_in_app=False,
        portal_health=True,
    ),
    NotificationEvent(
        key="finding.review_query",
        label="Question on your exemption request",
        description="A portal admin asked a question about your false-positive or accepted-risk request.",
        audience="project",
        category="project",
        default_email=True,
        always_in_app=True,
    ),
    NotificationEvent(
        key="finding.review_reply",
        label="Reply on an exemption request",
        description="A requester answered or added to the conversation on an exemption request.",
        audience="admin",
        category="project",
        emailable=False,
    ),
    NotificationEvent(
        key="finding.risk_expiring",
        label="Risk acceptance ending",
        description="A risk acceptance ends within 7 days or 1 day. After it, the finding blocks CI again.",
        audience="project",
        category="project",
        default_email=True,
        always_in_app=True,
    ),
    NotificationEvent(
        key="portal.announcement",
        label="Portal announcement",
        description="A portal admin posted an announcement to everyone.",
        audience="all",
        category="portal",
        default_email=True,
        always_in_app=True,
    ),
    NotificationEvent(
        key="scanner.version_published",
        label="New scanner version",
        description="A new scanner version was published for CI pipelines to download.",
        audience="all",
        category="scanner",
        default_email=True,
        always_in_app=True,
    ),
    NotificationEvent(
        key="scan_engine.rule_pack_published",
        label="Rule pack published",
        description="A new Scan Engine rule pack version is active for scans.",
        audience="all",
        category="scanner",
    ),
    NotificationEvent(
        key="broadcast.draft_created",
        label="Broadcast draft waiting",
        description="A draft announcement for the whole portal is waiting for an admin to review and approve.",
        audience="admin",
        category="portal",
        emailable=False,
    ),
    NotificationEvent(
        key="scan.portal_failure",
        label="Scan failed on the portal side",
        description="A scan failed because of the portal's own infrastructure (scanner binary, disk or an "
        "unexpected error). The project only sees a generic message.",
        audience="admin",
        category="scanner",
        default_email=True,
        portal_health=True,
    ),
    NotificationEvent(
        key="finding.extension_requested",
        label="More time requested on a risk acceptance",
        description="A member asked for more time on an accepted risk and is waiting on a decision.",
        audience="admin",
        category="project",
        default_email=True,
    ),
    NotificationEvent(
        key="finding.risk_eta_set",
        label="End date set on risk acceptances",
        description="Risk acceptances in your project now have an end date. After it each finding "
        "blocks CI again unless more time is approved.",
        audience="project",
        category="project",
        default_email=True,
        always_in_app=True,
    ),
)

BY_KEY = {e.key: e for e in EVENTS}
EVENT_KEYS = frozenset(BY_KEY)

ALWAYS_IN_APP = frozenset(e.key for e in EVENTS if e.always_in_app)


def category_of(event_key: str) -> Category:
    """A retired key (a legacy row whose event left the catalog) lands in "portal"."""
    event = BY_KEY.get(event_key)
    return event.category if event else "portal"


def keys_in_category(category: Category) -> list[str]:
    return [e.key for e in EVENTS if e.category == category]


DEFAULT_IN_APP = [e.key for e in EVENTS if e.default_in_app]
DEFAULT_EMAIL = [e.key for e in EVENTS if e.default_email]


def visible_events(*, is_admin: bool) -> tuple[NotificationEvent, ...]:
    """The events this principal can actually receive.

    An admin-audience event is never delivered to a non-admin, so offering them the switch —
    or handing them a default subscription to it — would be a control that does nothing.
    Filtering here rather than in the UI keeps the event list and the two channel lists
    consistent by construction, so a non-admin pressing Save cannot persist a subscription
    to something they will never be sent.
    """
    return tuple(e for e in EVENTS if is_admin or e.audience != "admin")


def defaults_for(*, is_admin: bool, channel: str) -> list[str]:
    return [
        e.key
        for e in visible_events(is_admin=is_admin)
        if (e.default_email if channel == "email" else e.default_in_app)
    ]
