"""Guardia de red saliente anti-SSRF con `NEVER_CIDRS`, IPv6/NAT64/6to4 y fijación DNS de 3 pasos."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

OFFICIAL_DOCS_HOSTS: frozenset[str] = frozenset(
    {
        "docs.python.org",
        "docs.djangoproject.com",
        "flask.palletsprojects.com",
        "docs.sqlalchemy.org",
        "cryptography.io",
        "fastapi.tiangolo.com",
        "docs.pydantic.dev",
        "gofastmcp.com",
        "www.fastht.ml",
        "fastht.ml",
        "htmx.org",
        "flet.dev",
        "docs.flet.dev",
        "modelcontextprotocol.io",
    }
)

NEVER_CIDRS_V4: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "100.100.100.200/32",
        "127.0.0.0/8",
        "168.63.129.16/32",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

NEVER_CIDRS_V6: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        "64:ff9b:1::/48",
        "fc00::/7",
        "fe80::/10",
        "fd00:ec2::254/128",
        "fd20:ce::254/128",
        "fd7a:115c:a1e0::/48",
        "ff00::/8",
        "2001:db8::/32",
    )
)

_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
_SIXTOFOUR = ipaddress.IPv6Network("2002::/16")
_TEREDO = ipaddress.IPv6Network("2001::/32")
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class NetGuardError(ValueError):
    """Error de política saliente anti-SSRF o validación de transporte."""


def _validate_ipv4(ip: ipaddress.IPv4Address) -> None:
    for net in NEVER_CIDRS_V4:
        if ip in net:
            raise NetGuardError(f"Dirección IPv4 bloqueada por política NEVER_CIDRS ({net}): {ip}")
    if not ip.is_global:
        raise NetGuardError(f"Dirección IPv4 no pública rechazada: {ip}")


def _validate_ipv6(ip: ipaddress.IPv6Address) -> None:
    # RFC 8215: el prefijo local de NAT64 es arbitrario por operador, se rechaza íntegro.
    if ip in ipaddress.IPv6Network("64:ff9b:1::/48"):
        raise NetGuardError(f"Prefijo NAT64 local RFC 8215 bloqueado: {ip}")
    if ip.ipv4_mapped is not None:
        _validate_ipv4(ip.ipv4_mapped)
        raise NetGuardError(f"Dirección IPv4 mapeada en IPv6 (::ffff:0:0/96) bloqueada: {ip}")
    # En Python 3.12+, ip.is_global puede devolver True para 64:ff9b::10.0.0.1;
    # por eso desenvolvemos y revalidamos manualmente los 32 bits IPv4 embebidos.
    if ip in _NAT64_WKP:
        embedded = ipaddress.IPv4Address(ip.packed[12:16])
        _validate_ipv4(embedded)
        raise NetGuardError(f"Traducción NAT64 RFC 6052 bloqueada por política fail-closed: {ip}")
    if ip in _SIXTOFOUR:
        embedded = ipaddress.IPv4Address(ip.packed[2:6])
        _validate_ipv4(embedded)
        raise NetGuardError(f"Traducción 6to4 RFC 3056 bloqueada por política fail-closed: {ip}")
    if ip in _TEREDO:
        raise NetGuardError(f"Prefijo Teredo bloqueado por política fail-closed: {ip}")
    for net in NEVER_CIDRS_V6:
        if ip in net:
            raise NetGuardError(f"Dirección IPv6 bloqueada por política NEVER_CIDRS ({net}): {ip}")
    if not ip.is_global:
        raise NetGuardError(f"Dirección IPv6 no pública rechazada: {ip}")


def validate_public_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Valida de forma fail-closed que una IP sea pública y no esté embebida en rangos prohibidos."""
    cleaned = (raw_ip or "").strip()
    if not cleaned:
        raise NetGuardError("Dirección IP vacía.")
    if "%" in cleaned:
        raise NetGuardError(f"Identificador de zona IPv6 rechazado: {cleaned}")
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise NetGuardError(f"Dirección IP inválida: {cleaned}") from exc
    if isinstance(parsed, ipaddress.IPv4Address):
        _validate_ipv4(parsed)
    else:
        _validate_ipv6(parsed)
    return parsed


def _validate_target_url(url: str, allowed_hosts: frozenset[str]) -> tuple[str, str, int, str]:
    """Valida esquema HTTPS, ausencia de credenciales y host en lista blanca oficial."""
    parts = urlsplit((url or "").strip())
    if parts.scheme.lower() != "https":
        raise NetGuardError(f"Solo se permite esquema https:// (recibido: {parts.scheme or 'vacío'}).")
    if parts.username is not None or parts.password is not None:
        raise NetGuardError("URLs con credenciales embebidas (user:pass@) están prohibidas.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise NetGuardError("La URL no contiene un nombre de host válido.")
    if host not in allowed_hosts:
        raise NetGuardError(f"Host fuera de la lista blanca oficial de documentación: {host}")
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise NetGuardError("Puerto inválido en la URL.") from exc
    path = parts.path or "/"
    target = f"{path}?{parts.query}" if parts.query else path
    return host, parts.scheme.lower(), port, target


def _resolve_and_pin_ip(
    host: str,
    port: int,
    addrinfo_fn: Callable[..., list[Any]],
) -> tuple[str, list[str]]:
    """Resuelve DNS y valida todas las IPs devueltas antes de elegir la IP fijada."""
    try:
        infos = addrinfo_fn(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise NetGuardError(f"No se pudo resolver DNS para {host}: {exc}") from exc
    if not infos:
        raise NetGuardError(f"DNS no devolvió direcciones para {host}.")
    validated: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        # Si cualquier registro DNS cae en rango privado/IMDS/NAT64/6to4, abortamos fail-closed.
        parsed = validate_public_ip(raw_ip)
        ip_str = str(parsed)
        if ip_str not in seen:
            seen.add(ip_str)
            validated.append(ip_str)
    return validated[0], validated


def _build_pinned_url(ip_str: str, port: int, target_path_query: str) -> str:
    formatted_ip = f"[{ip_str}]" if ":" in ip_str else ip_str
    port_suffix = "" if port == 443 else f":{port}"
    return f"https://{formatted_ip}{port_suffix}{target_path_query}"


def _perform_single_hop(
    client: httpx.Client,
    logical_url: str,
    hop_index: int,
    *,
    allowed_hosts: frozenset[str],
    max_redirects: int,
    max_bytes: int,
    addrinfo_fn: Callable[..., list[Any]],
) -> tuple[dict[str, Any], dict[str, Any] | None, str | None]:
    """Ejecuta un único salto HTTPS con fijación DNS y valida redirecciones."""
    host, _scheme, port, target = _validate_target_url(logical_url, allowed_hosts)
    pinned_ip, all_ips = _resolve_and_pin_ip(host, port, addrinfo_fn)
    pinned_url = _build_pinned_url(pinned_ip, port, target)
    host_header = host if port == 443 else f"{host}:{port}"
    headers = {"Host": host_header, "User-Agent": "Masterpython/1.0.0"}
    extensions: dict[str, Any] = {"sni_hostname": host}
    hop_meta = {
        "hop": hop_index,
        "logical_url": logical_url,
        "pinned_ip": pinned_ip,
        "resolved_ips": all_ips,
        "host_header": host_header,
        "sni_hostname": host,
    }
    try:
        with client.stream("GET", pinned_url, headers=headers, extensions=extensions) as response:
            status_code = response.status_code
            if status_code in _REDIRECT_CODES:
                next_url = _resolve_redirect_target(response, logical_url, status_code, hop_index, max_redirects)
                return hop_meta, None, next_url
            if status_code < 200 or status_code >= 300:
                raise NetGuardError(f"Respuesta HTTP no exitosa ({status_code}) desde {host}.")
            content = _read_bounded_bytes(response, max_bytes)
            return hop_meta, {
                "ok": True,
                "url": logical_url,
                "status_code": status_code,
                "content": content,
                "content_type": response.headers.get("content-type", ""),
            }, None
    except httpx.HTTPError as exc:
        raise NetGuardError(f"Error de transporte HTTPS hacia {host}: {exc}") from exc


def _resolve_redirect_target(
    response: httpx.Response,
    logical_url: str,
    status_code: int,
    hop_index: int,
    max_redirects: int,
) -> str:
    location = response.headers.get("location", "").strip()
    if not location:
        raise NetGuardError(f"Redirección HTTP {status_code} sin cabecera Location.")
    if hop_index >= max_redirects:
        raise NetGuardError(f"Se excedió el límite de {max_redirects} redirecciones.")
    next_url = urljoin(logical_url, location)
    if urlsplit(next_url).scheme.lower() != "https":
        raise NetGuardError(f"Degradación de esquema bloqueada en redirección: {next_url}")
    return next_url


def _read_bounded_bytes(response: httpx.Response, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes(chunk_size=65536):
        total += len(chunk)
        if total > max_bytes:
            raise NetGuardError(f"El cuerpo descargado supera el máximo permitido ({max_bytes} bytes).")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_pinned_https(
    url: str,
    *,
    allowed_hosts: frozenset[str] = OFFICIAL_DOCS_HOSTS,
    max_redirects: int = 3,
    max_bytes: int = 8 * 1024 * 1024,
    timeout_seconds: float = 15.0,
    addrinfo_fn: Callable[..., list[Any]] = socket.getaddrinfo,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Descarga HTTPS usando fijación DNS de 3 pasos, `trust_env=False` y redirecciones seguras."""
    logical_url = (url or "").strip()
    hops: list[dict[str, Any]] = []
    with httpx.Client(
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(timeout_seconds),
        transport=transport,
    ) as client:
        for hop_index in range(max_redirects + 1):
            hop_meta, result, next_url = _perform_single_hop(
                client,
                logical_url,
                hop_index,
                allowed_hosts=allowed_hosts,
                max_redirects=max_redirects,
                max_bytes=max_bytes,
                addrinfo_fn=addrinfo_fn,
            )
            hops.append(hop_meta)
            if result is not None:
                return {**result, "hops": hops}
            logical_url = str(next_url)

    raise NetGuardError("No se pudo completar la solicitud HTTPS tras evaluar redirecciones.")
