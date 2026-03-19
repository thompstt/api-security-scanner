"""Pydantic models for config file validation."""

from __future__ import annotations

from pydantic import BaseModel, Field, model_validator


class AuthLoginSchema(BaseModel):
    url: str
    method: str = "POST"
    body: dict = Field(default_factory=dict)
    extract: dict = Field(default_factory=dict)


class AuthSchema(BaseModel):
    method: str = "bearer"
    token: str | None = None
    login: AuthLoginSchema | None = None
    secondary: AuthSecondarySchema | None = None

    @model_validator(mode="after")
    def validate_auth(self):
        if self.method == "login" and self.login is None:
            raise ValueError("Login config required when auth method is 'login'")
        if self.method in ("bearer", "cookie", "api_key") and self.token is None:
            raise ValueError(f"Token required when auth method is '{self.method}'")
        return self


class AuthSecondarySchema(BaseModel):
    method: str = "bearer"
    token: str | None = None
    login: AuthLoginSchema | None = None


# Rebuild AuthSchema to resolve the forward reference to AuthSecondarySchema
AuthSchema.model_rebuild()


class EndpointSchema(BaseModel):
    path: str
    method: str = "GET"
    auth_required: bool = False
    body: dict | None = None
    query_params: dict | None = None
    tags: list[str] = Field(default_factory=list)
    idor_params: list[str] | None = None


class RateLimitSchema(BaseModel):
    requests_per_burst: int = 50
    threshold_status_code: int = 429


class InjectionSchema(BaseModel):
    max_payloads_per_param: int = 20


class OutputSchema(BaseModel):
    terminal: bool = True
    markdown: str | None = None
    json_path: str | None = Field(default=None, alias="json")


class OpenAPISchema(BaseModel):
    path: str | None = None
    url: str | None = None

    @model_validator(mode="after")
    def validate_source(self):
        if self.path is None and self.url is None:
            raise ValueError("OpenAPI config must specify either 'path' or 'url'")
        return self


class ScanSchema(BaseModel):
    plugins: list[str] = Field(default_factory=lambda: ["all"])
    rate_limit_detection: RateLimitSchema = Field(default_factory=RateLimitSchema)
    injection: InjectionSchema = Field(default_factory=InjectionSchema)


class TargetSchema(BaseModel):
    base_url: str


class ConfigSchema(BaseModel):
    """Root config schema matching the YAML config format."""

    target: TargetSchema
    auth: AuthSchema | None = None
    endpoints: list[EndpointSchema] = Field(default_factory=list)
    openapi: OpenAPISchema | None = None
    scan: ScanSchema = Field(default_factory=ScanSchema)
    output: OutputSchema = Field(default_factory=OutputSchema)

    @model_validator(mode="after")
    def validate_has_endpoints(self):
        if not self.endpoints and self.openapi is None:
            raise ValueError(
                "Config must define at least one endpoint or an OpenAPI spec"
            )
        return self
