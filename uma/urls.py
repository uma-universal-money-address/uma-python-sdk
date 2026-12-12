import ipaddress
import re

from uma.exceptions import InvalidRequestException
from uma.generated.errors import ErrorCode

_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_LOCAL_HOST_AND_PORT = re.compile(
    r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?"
)


def is_domain_local(domain: str) -> bool:
    domain_tld = domain.split(".")[-1].split(":")[0]
    return (
        domain.startswith("localhost:")
        or domain.startswith("127.0.0.1:")
        or domain_tld == "local"
        or domain_tld == "internal"
    )


def vasp_url(domain: str, path: str, allow_local_development: bool = False) -> str:
    """
    Builds the URL for `path` on a counterparty VASP's domain.

    Without `allow_local_development`, `domain` must be a bare public hostname
    such as `vasp.example.com` (no port, IP address, path, query or userinfo)
    and the URL is https. With it, a port and IP literals are also accepted,
    and localhost, 127.0.0.1, *.local and *.internal domains use http.

    Raises:
        InvalidRequestException: if `domain` is not an acceptable VASP domain.
    """
    if not isinstance(domain, str) or not _is_valid_vasp_domain(
        domain, allow_local_development
    ):
        raise InvalidRequestException(
            "Invalid VASP domain: expected a bare hostname such as vasp.example.com.",
            ErrorCode.INVALID_INPUT,
        )
    scheme = "http" if allow_local_development and is_domain_local(domain) else "https"
    return f"{scheme}://{domain}{path}"


def _is_valid_vasp_domain(domain: str, allow_local_development: bool) -> bool:
    if not allow_local_development:
        return _is_hostname(domain, require_dot=True)

    match = _LOCAL_HOST_AND_PORT.fullmatch(domain)
    if not match:
        return False
    host, port = match.group(1), match.group(2)
    if port is not None and not 0 < int(port) < 65536:
        return False
    if host.startswith("["):
        return _is_ip(host[1:-1], ipaddress.IPv6Address)
    return _is_ip(host, ipaddress.IPv4Address) or _is_hostname(host, require_dot=False)


def _is_hostname(host: str, require_dot: bool) -> bool:
    labels = host.split(".")
    return (
        len(host) <= 253
        and (len(labels) > 1 or not require_dot)
        and all(_LABEL.fullmatch(label) for label in labels)
        # Real TLDs start with a letter; this also refuses IPv4 spellings such
        # as 2130706433 and 0x7f.0x1 that some parsers read as addresses.
        and labels[-1][:1].isalpha()
    )


def _is_ip(text: str, ip_type: type) -> bool:
    try:
        ip_type(text)
        return True
    except ValueError:
        return False
