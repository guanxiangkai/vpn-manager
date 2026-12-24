"""Canonical representation shared by the API and the gateway projection."""

import json
from ipaddress import IPv4Network

MAX_DESTINATIONS = 64
MAX_SERVICES = 128
MAX_SERVICE_POLICY_BYTES = 6 * 1024
SYSTEM_ADMIN_USERNAME = "guanxiangkai"


def cloud_grant_allowed(username: str, role: str, networks: list[str]) -> bool:
    return "cloud" not in networks or (username == SYSTEM_ADMIN_USERNAME and role == "admin")


def normalize_destinations(values: object) -> list[str] | None:
    if values is None:
        return None
    if not isinstance(values, list) or len(values) > MAX_DESTINATIONS:
        raise ValueError("最多配置 64 条访问地址。")

    networks: set[IPv4Network] = set()
    for value in values:
        if not isinstance(value, str) or len(value) > 32:
            raise ValueError("请输入 IPv4 地址或 CIDR 网段。")
        address, slash, prefix = value.strip().partition("/")
        if slash and (not prefix.isascii() or not prefix.isdecimal()):
            raise ValueError("请使用数字形式的 CIDR 前缀。")
        try:
            network = IPv4Network((address, int(prefix) if slash else 32))
        except ValueError as error:
            raise ValueError("请输入有效的 IPv4 地址或 CIDR 网段。") from error
        if not network.prefixlen:
            raise ValueError("请指定具体网段，不能使用默认路由。")
        networks.add(network)
    return [str(network) for network in sorted(networks)]


def normalize_services(values: object) -> list[dict] | None:
    if values is None:
        return None
    if not isinstance(values, list) or len(values) > MAX_SERVICES:
        raise ValueError("最多配置 128 条端口规则。")
    rules = []
    for item in values:
        if not isinstance(item, dict) or set(item) != {"destination", "protocol", "ports"}:
            raise ValueError("端口规则必须包含 destination、protocol、ports。")
        destination = normalize_destinations([item["destination"]])[0]
        protocol = item["protocol"]
        ports = item["ports"]
        if not isinstance(ports, list) or protocol not in ("tcp", "udp", "any"):
            raise ValueError("端口规则无效。")
        if (protocol == "any" and ports) or (protocol != "any" and not 1 <= len(ports) <= 64):
            raise ValueError("端口规则无效。")
        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError("端口必须为 1 到 65535。")
        rules.append({"destination": destination, "protocol": protocol, "ports": sorted(set(ports))})
    rules.sort(key=lambda rule: (rule["destination"], rule["protocol"], rule["ports"]))
    # Leave room for the credential envelope and destination ranges in a gateway request.
    encoded = json.dumps(rules, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_SERVICE_POLICY_BYTES:
        raise ValueError("端口规则配置过大，请减少规则或端口数量。")
    return rules
