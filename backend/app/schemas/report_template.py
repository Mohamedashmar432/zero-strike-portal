from typing import Literal

from pydantic import BaseModel

from app.models.workspace_settings import ReportTemplate


class ReportTemplateSettingsResponse(BaseModel):
    default_report_template: ReportTemplate


class ReportTemplateSettingsUpdateRequest(BaseModel):
    # Executive is the only template still offered; "standard" is refused (422).
    default_report_template: Literal["executive"]
