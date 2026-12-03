import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit


ALLOWED_SCHEMES = {"http", "https"}


def normalize_target(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Target must be a URL string")

    value = value.strip()

    if not value or any(ord(c) < 32 for c in value):
        raise ValueError("Target is empty or contains control characters")

    if "\\" in value:
        raise ValueError("Backslashes are not allowed in target URLs")

    if "://" not in value:
        value = "https://" + value

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()

        if scheme not in ALLOWED_SCHEMES:
            raise ValueError("Only HTTP and HTTPS targets are supported")

        if not parsed.hostname:
            raise ValueError("Target hostname is missing")

        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credentials in target URLs are not supported")

        port = parsed.port

    except ValueError as exc:
        raise ValueError(f"Invalid target URL: {exc}") from exc

    host = parsed.hostname.lower()

    try:
        ip = ipaddress.ip_address(host)
        host = ip.compressed
        if ip.version == 6:
            host = f"[{host}]"
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized hostname") from exc

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid port")

    default_port = (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    )

    netloc = host
    if port is not None and not default_port:
        netloc = f"{host}:{port}"

    path = parsed.path or "/"

    return urlunsplit((
        scheme,
        netloc,
        path,
        parsed.query,
        "",
    ))


def origin(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname

    if scheme not in ALLOWED_SCHEMES or not host:
        raise ValueError("Cannot determine origin from invalid URL")

    host = host.lower()
    port = parsed.port

    try:
        ip = ipaddress.ip_address(host)
        host = ip.compressed
        if ip.version == 6:
            host = f"[{host}]"
    except ValueError:
        pass

    if port is None or (
        scheme == "http" and port == 80
    ) or (
        scheme == "https" and port == 443
    ):
        return f"{scheme}://{host}"

    return f"{scheme}://{host}:{port}"


def host_of(url: str) -> str:
    return urlsplit(url).hostname or ""


def same_origin(first: str, second: str) -> bool:
    try:
        return origin(first) == origin(second)
    except ValueError:
        return False


def is_local_host(host: str) -> bool:
    if not host:
        return False

    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass

    try:
        addresses = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM,
        )

        resolved = {
            ipaddress.ip_address(item[4][0])
            for item in addresses
        }

        return bool(resolved) and all(
            address.is_loopback for address in resolved
        )

    except (OSError, ValueError):
        return False
