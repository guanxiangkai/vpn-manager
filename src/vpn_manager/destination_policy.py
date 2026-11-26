"""Canonical representation shared by the API and the gateway projection."""

from ipaddress import IPv4Network

MAX_DESTINATIONS = 64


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
