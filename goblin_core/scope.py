"""Canonical IP scope parsing shared by private and public runtimes."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
import ipaddress
import re
from urllib.parse import urlsplit

MAX_IP_SCOPE_ADDRESSES = 16


def canonical_ip_scope(
    value: str, *, max_addresses: int | None = None
) -> IPv4Network | IPv6Network:
    """Reject malformed, noncanonical, or over-budget IP scope values."""

    network = ip_network(value, strict=True)
    if max_addresses is not None and network.num_addresses > max_addresses:
        raise ValueError("IP scope exceeds the address budget.")
    return network


def ip_scope_matches_host(value: str, host: str) -> bool:
    """A canonical exact IP or CIDR matches only its member addresses."""

    try:
        return ip_address(host) in canonical_ip_scope(value)
    except ValueError:
        return False


def canonical_endpoint(endpoint: object) -> str:
    """Validate an explicit HTTP endpoint without query, fragment, or credentials."""
    if not isinstance(endpoint, str) or any(c.isspace() for c in endpoint):
        raise ValueError("Each endpoint must be an absolute HTTP URL.")
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in endpoint
        or "#" in endpoint
        or parsed.port == 0
    ):
        raise ValueError("Endpoint URLs must use HTTP or HTTPS without credentials, queries, or fragments.")
    return endpoint


def canonical_target_urls(target: object) -> list[str]:
    """Expand one explicit host/IP/CIDR target under the small-address budget."""
    if not isinstance(target, dict):
        raise ValueError("Each target must be an object with a host or cidr.")
    if set(target) - {"host", "cidr", "scheme", "port", "path"}:
        raise ValueError("Target contains an unsupported field.")
    if ("host" in target) == ("cidr" in target):
        raise ValueError("Each target needs exactly one host or cidr.")

    scheme = target.get("scheme", "https")
    port = target.get("port")
    path = target.get("path", "/")
    if not isinstance(scheme, str) or scheme not in {"http", "https"}:
        raise ValueError("Target scheme must be http or https.")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
        raise ValueError("Target port must be between 1 and 65535.")
    if not isinstance(path, str) or not path.startswith("/") or any(c.isspace() for c in path) or "?" in path or "#" in path:
        raise ValueError("Target path must start with / and contain no query or fragment.")

    if "cidr" in target:
        cidr = target["cidr"]
        if not isinstance(cidr, str):
            raise ValueError("Target cidr must be a network address.")
        try:
            network = canonical_ip_scope(cidr)
        except ValueError as error:
            raise ValueError("Target cidr must be a valid network address.") from error
        if network.num_addresses > MAX_IP_SCOPE_ADDRESSES:
            raise ValueError("A target cidr may cover at most 16 addresses.")
        hosts = [str(address) for address in network.hosts()]
    else:
        host = target["host"]
        if not isinstance(host, str) or not host or len(host) > 253:
            raise ValueError("Target host must be a hostname or IP address.")
        try:
            hosts = [str(ipaddress.ip_address(host))]
        except ValueError:
            if re.fullmatch(r"[0-9.]+", host):
                raise ValueError("Target host is not a valid IP address.")
            labels = host.split(".")
            if any(
                not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in labels
            ):
                raise ValueError("Target host must be a hostname or IP address.")
            hosts = [host.lower()]

    port_suffix = f":{port}" if port is not None else ""
    urls = []
    for host in hosts:
        authority = f"[{host}]" if ":" in host else host
        urls.append(canonical_endpoint(f"{scheme}://{authority}{port_suffix}{path}"))
    return urls
