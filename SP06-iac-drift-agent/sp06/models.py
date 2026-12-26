from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class ResourceRequest(BaseModel):
    """FR-01: typed request with owner, region, environment and budget."""
    owner: str = Field(pattern=r"^[a-z][a-z0-9._-]{2,31}$")
    region: str = Field(pattern=r"^[a-z]{2}-[a-z]+-\d$")
    environment: Literal["sandbox", "dev", "prod"]  # prod parses; policy denies it
    budget_usd_month: float = Field(gt=0, le=100000)
    project: str = Field(default="sp06", pattern=r"^[a-z][a-z0-9-]{2,23}$")
    want_network: bool = True
    want_storage: bool = True
    vpc_cidr: str = "10.20.0.0/24"

    @field_validator("vpc_cidr")
    @classmethod
    def _cidr(cls, v: str) -> str:
        net = ipaddress.ip_network(v, strict=True)
        if net.version != 4 or not 16 <= net.prefixlen <= 28:
            raise ValueError("vpc_cidr must be IPv4 with prefix /16../28")
        return str(net)


class ResourceSpec(BaseModel):
    """Validated resource specification produced by the Requirements agent."""
    request_id: str
    request: ResourceRequest
    name_prefix: str
    required_tags: dict[str, str]
    needs: list[str]


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()
