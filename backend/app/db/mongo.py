from beanie import init_beanie
from motor.motor_asyncio import AsyncIOMotorClient

from app.core.config import settings
from app.models.ai_analysis_job import AIAnalysisJob
from app.models.ai_finding_insight import AIFindingInsight
from app.models.ai_fix_proposal import AIFixProposal
from app.models.ai_provider_config import AIProviderConfig
from app.models.ai_remediation_job import RemediationJob
from app.models.ai_scan_insight import AIScanInsight
from app.models.ai_usage_event import AIUsageEvent
from app.models.api_key import ApiKey
from app.models.audit_log import AuditLog
from app.models.broadcast import Broadcast, BroadcastDelivery, BroadcastState
from app.models.auto_fix_quota import AutoFixQuotaRequest, ScanAutoFixQuota
from app.models.compliance_audit import ComplianceAudit
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.mcp_oauth import OAuthAuthorizationRequest, OAuthClient, OAuthCode, OAuthGrant, OAuthToken
from app.models.mcp_token import McpToken
from app.models.notification import Notification
from app.models.fix_conversation import FixConversation
from app.models.fix_pattern import FixPattern
from app.models.oauth_connection import OAuthConnection
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.project_repo import ProjectRepo
from app.models.remediation_project_doc import RemediationProjectDoc
from app.models.remediation_settings import RemediationSettings
from app.models.report import Report
from app.models.repo_credential import RepoCredential
from app.models.scan import Scan
from app.models.scanner_binary import ScannerBinary
from app.models.system_log import SystemLog
from app.models.user import User
from app.models.user_activity_day import UserActivityDay
from app.models.webhook_channel import WebhookChannel
from app.models.digest_settings import DigestSettings
from app.models.advisory_watch_state import AdvisoryWatchState
from app.models.dependency_inventory import DependencyInventory
from app.models.live_dependency_alert import LiveDependencyAlert
from app.models.scan_engine import CustomRule, NoisyRuleAlert, RuleOverride, RulePackVersion
from app.models.review_message import ReviewMessage
from app.models.risk_acknowledgement import RiskAcknowledgementBatch
from app.models.vulnerability import Vulnerability
from app.models.workspace_settings import WorkspaceSettings

_client: AsyncIOMotorClient | None = None


def get_database():
    """The active Motor database — for raw access (e.g. GridFS) outside Beanie's ODM layer."""
    assert _client is not None, "connect_to_mongo() has not run yet"
    return _client[settings.mongodb_db_name]


async def connect_to_mongo() -> None:
    global _client
    # tz_aware: hand back UTC-tagged datetimes. Naive ones serialize without an offset, and
    # the browser then reads a UTC time as local — every timestamp off by the viewer's offset
    # (5:30 in IST) on any route that forgot timeutils.as_utc.
    _client = AsyncIOMotorClient(settings.mongodb_uri, tz_aware=True)
    await init_beanie(
        database=_client[settings.mongodb_db_name],
        document_models=[
            User,
            Project,
            ProjectMember,
            ApiKey,
            McpToken,
            OAuthClient,
            OAuthAuthorizationRequest,
            OAuthCode,
            OAuthGrant,
            OAuthToken,
            Scan,
            Finding,
            Report,
            AuditLog,
            ScannerBinary,
            OAuthConnection,
            RepoCredential,
            ProjectRepo,
            WorkspaceSettings,
            Notification,
            AIFindingInsight,
            AIScanInsight,
            AIFixProposal,
            AIProviderConfig,
            AIAnalysisJob,
            AIUsageEvent,
            RemediationJob,
            FixConversation,
            RemediationProjectDoc,
            FindingComment,
            RemediationSettings,
            FixPattern,
            ComplianceAudit,
            ScanAutoFixQuota,
            AutoFixQuotaRequest,
            Vulnerability,
            SystemLog,
            RuleOverride,
            CustomRule,
            RulePackVersion,
            NoisyRuleAlert,
            UserActivityDay,
            WebhookChannel,
            DigestSettings,
            DependencyInventory,
            LiveDependencyAlert,
            AdvisoryWatchState,
            RiskAcknowledgementBatch,
            ReviewMessage,
            Broadcast,
            BroadcastDelivery,
            BroadcastState,
        ],
    )
    await ensure_distributed_indexes()


async def ensure_distributed_indexes() -> None:
    """TTL indexes for the non-Beanie collections behind `distributed_locks_enabled` (core.mongo_lock,
    core.rate_limit, core.dedupe). `_id` is already unique. Idempotent; expiry is also checked in
    each query's filter, so the index (which Mongo sweeps about once a minute) is housekeeping."""
    db = get_database()
    for name in ("locks", "rate_limits", "dedupe_keys"):
        await db[name].create_index("expires_at", expireAfterSeconds=0, name="ttl")


async def close_mongo_connection() -> None:
    if _client is not None:
        _client.close()
