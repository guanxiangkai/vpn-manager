from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, SecretStr, field_validator, model_validator

from .destination_policy import cloud_grant_allowed, normalize_destinations, normalize_services

Network = Literal["home", "work", "cloud", "proxy"]
Role = Literal["admin", "user"]
DestinationGrants = Annotated[list[str] | None, AfterValidator(normalize_destinations)]
ServiceGrants = Annotated[list[dict] | None, AfterValidator(normalize_services)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    password: SecretStr = Field(min_length=1, max_length=256)


class UserCreate(StrictModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    password: SecretStr = Field(min_length=10, max_length=256)
    role: Role
    networks: list[Network] = Field(min_length=1, max_length=4)
    allowed_destinations: DestinationGrants = None
    allowed_services: ServiceGrants = None

    @model_validator(mode="after")
    def check_grant_scope(self):
        if self.networks == ["proxy"] and (self.allowed_destinations or self.allowed_services):
            raise ValueError("仅授权代理时不能指定内网访问地址或服务。")
        if not cloud_grant_allowed(self.username, self.role, self.networks):
            raise ValueError("云服务器内网仅限系统超级管理员。")
        return self

    @field_validator("networks")
    @classmethod
    def unique_networks(cls, value: list[Network]) -> list[Network]:
        if len(value) != len(set(value)):
            raise ValueError("网络权限不能重复")
        return value


class UserUpdate(StrictModel):
    password: SecretStr | None = Field(default=None, min_length=10, max_length=256)
    role: Role | None = None
    networks: list[Network] | None = Field(default=None, min_length=1, max_length=4)
    active: bool | None = None
    allowed_destinations: DestinationGrants = None
    allowed_services: ServiceGrants = None

    @field_validator("networks")
    @classmethod
    def unique_networks(cls, value: list[Network] | None) -> list[Network] | None:
        if value is not None and len(value) != len(set(value)):
            raise ValueError("网络权限不能重复")
        return value


class UserView(StrictModel):
    username: str
    role: Role
    networks: list[Network]
    allowed_destinations: DestinationGrants = None
    allowed_services: ServiceGrants = None
    active: bool
    protected: bool = False
    created_at: datetime
    updated_at: datetime


class LoginResponse(StrictModel):
    user: UserView
    csrf_token: str
    # 仅跨站部署返回；浏览器只在内存保存，禁止写入本地存储。
    session_token: str | None = None


class MeResponse(UserView):
    """当前有效账户及刚轮换的会话绑定 CSRF 令牌。"""

    csrf_token: str


class DeviceCreate(StrictModel):
    device_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


class DeviceView(StrictModel):
    account_id: str
    device_id: str
    state: Literal["registered", "removed"]
    created_at: datetime
    updated_at: datetime


class GatewayStatus(StrictModel):
    """当前期望版本及代理实际投影；只有版本相等的 applied 才表示已生效。"""

    username: str
    generation: int = Field(ge=0)
    applied_generation: int | None = Field(default=None, ge=1)
    state: Literal["not_provisioned", "queued", "pending", "applied", "failed", "superseded"]
    code: str | None = None
    updated_at: datetime | None = None


class VpnConnection(StrictModel):
    session_id: str = Field(pattern=r"^[0-9]{1,20}$")
    remote_address: IPvAnyAddress | None
    remote_port: int | None = Field(ge=1, le=65535, strict=True)
    virtual_addresses: list[IPvAnyAddress] = Field(max_length=16)
    connected_at: AwareDatetime | None


class ObservedVpnConnection(VpnConnection):
    username: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")


class VpnConnectionSnapshot(StrictModel):
    sampled_at: AwareDatetime
    sessions: list[ObservedVpnConnection] = Field(max_length=512)


class AccountVpnConnections(StrictModel):
    username: str
    sessions: list[VpnConnection]


class VpnConnectionsView(StrictModel):
    sampled_at: AwareDatetime
    accounts: list[AccountVpnConnections]


class MessageResponse(StrictModel):
    message: str


class AuditEvent(StrictModel):
    id: int
    occurred_at: datetime
    actor: str | None
    source_ip: str | None
    action: str
    target: str | None
    outcome: Literal["success", "failure", "denied"]


class AuditPage(StrictModel):
    items: list[AuditEvent]
    next_cursor: int | None


class ErrorDetail(StrictModel):
    code: str
    message: str


class ErrorResponse(StrictModel):
    error: ErrorDetail


class NetworkCreate(StrictModel):
    """这里只维护目录资料；新增目录不能自动变成可用的 VPN 路由。"""

    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=256)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if any(ord(char) < 32 for char in value):
            raise ValueError("网络名称不能包含控制字符")
        return value

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str) -> str:
        value = value.strip()
        if any(ord(char) < 32 and char not in "\n\r\t" for char in value):
            raise ValueError("网络说明不能包含不可见控制字符")
        return value

    @model_validator(mode="after")
    def name_is_not_blank(self) -> "NetworkCreate":
        if not self.name:
            raise ValueError("网络名称不能为空")
        return self


class NetworkUpdate(NetworkCreate):
    version: int = Field(ge=1)


class NetworkView(StrictModel):
    id: str
    name: str
    description: str
    # existing 只表示沿用的权限标识，不宣称网关已切换或 VPN 正在连接。
    state: Literal["existing", "draft"]
    version: int = Field(ge=1)
    created_at: datetime
    updated_at: datetime
