from pydantic import BaseModel, Field, model_validator


class MfaRequiredResponse(BaseModel):
    mfa_required: bool = True
    mfa_token: str


class MfaVerifyRequest(BaseModel):
    mfa_token: str
    code: str | None = Field(default=None, max_length=16)
    recovery_code: str | None = Field(default=None, max_length=40)

    @model_validator(mode="after")
    def _one_factor(self):
        if bool(self.code) == bool(self.recovery_code):
            raise ValueError("Provide either code or recovery_code")
        return self


class MfaEnrollResponse(BaseModel):
    secret: str
    otpauth_uri: str


class MfaCodeRequest(BaseModel):
    code: str = Field(max_length=16)


class MfaDisableRequest(BaseModel):
    password: str
    code: str | None = Field(default=None, max_length=16)
    recovery_code: str | None = Field(default=None, max_length=40)

    @model_validator(mode="after")
    def _one_factor(self):
        if bool(self.code) == bool(self.recovery_code):
            raise ValueError("Provide either code or recovery_code")
        return self


class MfaRecoveryCodesResponse(BaseModel):
    recovery_codes: list[str]


class MfaStatusResponse(BaseModel):
    enabled: bool
    pending_enrolment: bool
    enrolled_at: str | None
    recovery_codes_remaining: int
    enrollment_required: bool
