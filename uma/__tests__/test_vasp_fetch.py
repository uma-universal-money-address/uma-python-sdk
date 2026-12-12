import ipaddress
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Awaitable, Callable, Dict, Iterator, List, Optional, Tuple, Union

import pytest
from coincurve.keys import PrivateKey
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import uma.uma
from uma import (
    InMemoryPublicKeyCache,
    IPublicKeyCache,
    KycStatus,
    PayRequest,
    PubkeyResponse,
    create_compliance_payer_data,
    create_pay_req_response,
    create_pay_request,
    create_uma_lnurlp_request_url,
    create_uma_lnurlp_response,
    fetch_public_key_for_vasp,
    gen_fetch_public_key_for_vasp,
    parse_lnurlp_request,
    verify_pay_req_response_backing_signatures,
    verify_pay_request_backing_signatures,
    verify_uma_lnurlp_query_backing_signatures,
    verify_uma_lnurlp_response_backing_signatures,
)
from uma.__tests__.test_uma import (
    DummyUmaInvoiceCreator,
    TestAsyncPublicKeyCache,
    _create_metadata,
)
from uma.exceptions import InvalidRequestException
from uma.generated.errors import ErrorCode
from uma.protocol.lnurlp_request import LnurlpRequest

PUBLIC_IP = "8.8.8.8"
PUBLIC_IP_2 = "1.1.1.1"
DOMAIN = "vasp.example"

BAD_DOMAINS = [
    "",
    "vasp",
    "vasp.example/path",
    "vasp.example?query",
    "vasp.example#.local",
    "user@vasp.example",
    "vasp.example:8443",
    " vasp.example",
    "vasp.example ",
    "vasp .example",
    "vasp.example\\",
    "vasp.example.",
    "vasp..example",
    "-vasp.example",
    "vásp.example",
    "127.0.0.1",
    "2130706433",
    "0x7f.0x1",
    "1.2.3.0x4",
    "[::1]",
    "localhost:8080",
    "evil.example/x?.local",
]


def _pubkey() -> PubkeyResponse:
    key = PrivateKey()
    return PubkeyResponse(
        None, None, key.public_key.format(), key.public_key.format(), None
    )


class _Server:
    """A local server that stands in for one remote VASP."""

    def __init__(self, tls_context: Optional[ssl.SSLContext]) -> None:
        self.pubkey = _pubkey()
        self.requests: List[str] = []
        self.respond: Callable[[BaseHTTPRequestHandler], None] = self._serve_pubkey
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # pylint: disable=invalid-name
                server.requests.append(f"{self.headers['Host']}{self.path}")
                server.respond(self)

            def log_message(self, *args: object) -> None:
                pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self._httpd.block_on_close = False
        if tls_context:
            self._httpd.socket = tls_context.wrap_socket(
                self._httpd.socket, server_side=True
            )
        self.port: int = self._httpd.server_address[1]
        threading.Thread(
            target=self._httpd.serve_forever, args=(0.05,), daemon=True
        ).start()

    def _serve_pubkey(self, handler: BaseHTTPRequestHandler) -> None:
        body = self.pubkey.to_json().encode()
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class FakeNetwork:
    """
    Fake DNS plus a connect() hook. Connections to a fake IP on port 443 or
    80 land on the local https or http server that plays that IP's role.
    Any other outbound connection fails the test, so nothing leaves the host.
    """

    def __init__(self, tls_context: ssl.SSLContext) -> None:
        self.dns: Dict[str, List[str]] = {}
        # Answers that replace `dns` after the first lookup of a host.
        self.later_dns: Dict[str, List[str]] = {}
        self.lookups: List[str] = []
        self.connects: List[Tuple] = []
        self.unexpected: List[Tuple] = []
        self.https: Dict[str, _Server] = {}
        self.http: Dict[str, _Server] = {}
        self._tls_context = tls_context

    def server(self, ip: str, https: bool = True) -> _Server:
        servers = self.https if https else self.http
        if ip not in servers:
            servers[ip] = _Server(self._tls_context if https else None)
        return servers[ip]

    def all_requests(self) -> List[str]:
        servers = list(self.https.values()) + list(self.http.values())
        return [request for server in servers for request in server.requests]

    def route(self, address: Tuple) -> Tuple:
        self.connects.append(address)
        host, port = address[0], address[1]
        servers = {443: self.https, 80: self.http}.get(port, {})
        if host in servers:
            return ("127.0.0.1", servers[host].port)
        local_ports = {
            s.port for s in list(self.https.values()) + list(self.http.values())
        }
        if ipaddress.ip_address(host).is_loopback and port in local_ports:
            return address
        # The SDK may turn this error into a fetch error, so teardown checks too.
        self.unexpected.append(address)
        raise AssertionError(f"unexpected outbound connection to {address}")

    def close(self) -> None:
        for server in list(self.https.values()) + list(self.http.values()):
            server.close()


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _write_test_ca(tmp_path: object) -> Tuple[str, ssl.SSLContext]:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UMA test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    names = [
        DOMAIN,
        "other.example",
        "vasp.local",
        "internal.example",
        "rebind.example",
    ]
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DOMAIN)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in names]),
            False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = f"{tmp_path}/ca.pem"
    leaf_path = f"{tmp_path}/leaf.pem"
    with open(ca_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open(leaf_path, "wb") as f:
        f.write(leaf_cert.public_bytes(serialization.Encoding.PEM))
        f.write(
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(leaf_path)
    return ca_path, server_context


@pytest.fixture
def network(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeNetwork]:
    ca_path, server_context = _write_test_ca(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", ca_path)
    monkeypatch.setattr(uma.uma, "_FETCH_TIMEOUT_SECONDS", 2)
    net = FakeNetwork(server_context)

    real_getaddrinfo = socket.getaddrinfo
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def fake_getaddrinfo(host, port, *args, **kwargs):  # type: ignore
        if isinstance(host, bytes):
            host = host.decode()
        if _is_ip(host):
            return real_getaddrinfo(host, port, *args, **kwargs)
        net.lookups.append(host)
        if host == "localhost":
            return real_getaddrinfo("127.0.0.1", port, *args, **kwargs)
        if host not in net.dns:
            raise socket.gaierror(socket.EAI_NONAME, "unknown host")
        ips = net.dns[host]
        if host in net.later_dns:
            net.dns[host] = net.later_dns.pop(host)
        return [
            (
                socket.AF_INET6 if ":" in ip else socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (ip, int(port), 0, 0) if ":" in ip else (ip, int(port)),
            )
            for ip in ips
        ]

    def fake_connect(sock: socket.socket, address: Tuple) -> None:
        return real_connect(sock, net.route(address))

    def fake_connect_ex(sock: socket.socket, address: Tuple) -> int:
        return real_connect_ex(sock, net.route(address))

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", fake_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", fake_connect_ex)
    yield net
    net.close()
    assert net.unexpected == []


class SpyCache(InMemoryPublicKeyCache):
    def __init__(self) -> None:
        super().__init__()
        self.lookups: List[str] = []

    def fetch_public_key_for_vasp(self, vasp_domain: str) -> Optional[PubkeyResponse]:
        self.lookups.append(vasp_domain)
        return super().fetch_public_key_for_vasp(vasp_domain)


class AsyncSpyCache(TestAsyncPublicKeyCache):
    def __init__(self) -> None:
        super().__init__()
        self.lookups: List[str] = []

    async def gen_fetch_public_key_for_vasp(
        self, vasp_domain: str
    ) -> Optional[PubkeyResponse]:
        self.lookups.append(vasp_domain)
        return await super().gen_fetch_public_key_for_vasp(vasp_domain)


def _fetch_sync(domain: str, **kwargs: bool) -> PubkeyResponse:
    return fetch_public_key_for_vasp(domain, InMemoryPublicKeyCache(), **kwargs)


async def _fetch_async(domain: str, **kwargs: bool) -> PubkeyResponse:
    return await gen_fetch_public_key_for_vasp(domain, AsyncSpyCache(), **kwargs)


def _assert_fetch_refused(ex: pytest.ExceptionInfo) -> None:
    assert isinstance(ex.value, InvalidRequestException)
    assert ex.value.error_code == ErrorCode.COUNTERPARTY_PUBKEY_FETCH_ERROR


# Domain validation


@pytest.mark.parametrize("domain", BAD_DOMAINS)
def test_fetch_refuses_domain_that_is_not_a_bare_hostname(
    network: FakeNetwork, domain: str
) -> None:
    cache = SpyCache()
    with pytest.raises(InvalidRequestException) as ex:
        fetch_public_key_for_vasp(domain, cache)
    assert ex.value.error_code == ErrorCode.INVALID_INPUT
    assert cache.lookups == []
    assert network.lookups == []
    assert network.connects == []


@pytest.mark.asyncio
@pytest.mark.parametrize("domain", BAD_DOMAINS)
async def test_async_fetch_refuses_domain_that_is_not_a_bare_hostname(
    network: FakeNetwork, domain: str
) -> None:
    cache = AsyncSpyCache()
    with pytest.raises(InvalidRequestException) as ex:
        await gen_fetch_public_key_for_vasp(domain, cache)
    assert ex.value.error_code == ErrorCode.INVALID_INPUT
    assert cache.lookups == []
    assert network.lookups == []
    assert network.connects == []


def _signed_lnurlp_request() -> LnurlpRequest:
    return parse_lnurlp_request(
        create_uma_lnurlp_request_url(
            signing_private_key=PrivateKey().secret,
            receiver_address="$bob@vasp2.com",
            sender_vasp_domain="vasp1.com",
            is_subject_to_travel_rule=True,
        )
    )


def _verify_lnurlp_query(domain: str, cache: IPublicKeyCache) -> None:
    request = _signed_lnurlp_request()
    request.append_backing_signature(PrivateKey().secret, domain)
    verify_uma_lnurlp_query_backing_signatures(request, cache)


def _verify_lnurlp_response(domain: str, cache: IPublicKeyCache) -> None:
    response = create_uma_lnurlp_response(
        request=_signed_lnurlp_request(),
        signing_private_key=PrivateKey().secret,
        requires_travel_rule_info=True,
        callback="https://vasp2.com/api/lnurl/payreq/$bob",
        encoded_metadata='["text/plain","Pay to Bob"]',
        min_sendable_sats=1,
        max_sendable_sats=10_000_000,
        payer_data_options={},
        currency_options=[],
        receiver_kyc_status=KycStatus.VERIFIED,
    )
    response.append_backing_signature(PrivateKey().secret, domain)
    verify_uma_lnurlp_response_backing_signatures(response, cache)


def _pay_request() -> PayRequest:
    payer = "$alice@vasp1.com"
    return create_pay_request(
        receiving_currency_code="USD",
        is_amount_in_receiving_currency=True,
        amount=1000,
        payer_identifier=payer,
        uma_major_version=1,
        payer_name=None,
        payer_email=None,
        payer_compliance=create_compliance_payer_data(
            signing_private_key=PrivateKey().secret,
            receiver_encryption_pubkey=PrivateKey().public_key.format(),
            payer_identifier=payer,
            travel_rule_info=None,
            payer_kyc_status=KycStatus.VERIFIED,
            payer_utxos=[],
            payer_node_pubkey=None,
            utxo_callback="/utxo",
        ),
    )


def _verify_pay_request(domain: str, cache: IPublicKeyCache) -> None:
    request = _pay_request()
    request.append_backing_signature(PrivateKey().secret, domain)
    verify_pay_request_backing_signatures(request, cache)


def _verify_pay_req_response(domain: str, cache: IPublicKeyCache) -> None:
    payer, payee = "$alice@vasp1.com", "$bob@vasp2.com"
    response = create_pay_req_response(
        request=_pay_request(),
        invoice_creator=DummyUmaInvoiceCreator(),
        metadata=_create_metadata(),
        receiving_currency_code="USD",
        receiving_currency_decimals=2,
        msats_per_currency_unit=24_150,
        receiver_fees_msats=2_000,
        receiver_utxos=[],
        receiver_node_pubkey=None,
        utxo_callback="/utxo",
        payee_identifier=payee,
        signing_private_key=PrivateKey().secret,
    )
    response.append_backing_signature(PrivateKey().secret, domain, payer, payee)
    verify_pay_req_response_backing_signatures(response, cache, payer, payee)


BACKING_SIGNATURE_VERIFIERS = [
    _verify_lnurlp_query,
    _verify_lnurlp_response,
    _verify_pay_request,
    _verify_pay_req_response,
]


@pytest.mark.parametrize("verify", BACKING_SIGNATURE_VERIFIERS)
@pytest.mark.parametrize(
    "domain", ["vasp.example#.local", "vasp.example/x", "127.0.0.1", "u@vasp.example"]
)
def test_backing_signature_verifiers_refuse_bad_domain(
    network: FakeNetwork,
    verify: Callable[[str, IPublicKeyCache], None],
    domain: str,
) -> None:
    cache = SpyCache()
    with pytest.raises(InvalidRequestException) as ex:
        verify(domain, cache)
    assert ex.value.error_code == ErrorCode.INVALID_INPUT
    assert cache.lookups == []
    assert network.lookups == []
    assert network.connects == []


@pytest.mark.parametrize("verify", BACKING_SIGNATURE_VERIFIERS)
def test_backing_signature_verifiers_refuse_private_address(
    network: FakeNetwork, verify: Callable[[str, IPublicKeyCache], None]
) -> None:
    network.dns["internal.example"] = ["10.0.0.5"]
    network.server("10.0.0.5")
    with pytest.raises(InvalidRequestException) as ex:
        verify("internal.example", SpyCache())
    _assert_fetch_refused(ex)
    assert network.connects == []


# Fetching


def test_fetch_caches_by_domain(network: FakeNetwork) -> None:
    network.dns[DOMAIN] = [PUBLIC_IP]
    vasp = network.server(PUBLIC_IP)
    cache = InMemoryPublicKeyCache()
    assert fetch_public_key_for_vasp(DOMAIN, cache) == vasp.pubkey
    assert fetch_public_key_for_vasp(DOMAIN, cache) == vasp.pubkey
    assert len(vasp.requests) == 1


Fetcher = Callable[..., Union[PubkeyResponse, Awaitable[PubkeyResponse]]]


async def _call(fetch: Fetcher, domain: str, **kwargs: bool) -> PubkeyResponse:
    result = fetch(domain, **kwargs)
    return result if isinstance(result, PubkeyResponse) else await result


FETCHERS = [_fetch_sync, _fetch_async]


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_fetch_from_public_domain(network: FakeNetwork, fetch: Fetcher) -> None:
    network.dns[DOMAIN] = [PUBLIC_IP]
    vasp = network.server(PUBLIC_IP)
    assert await _call(fetch, DOMAIN) == vasp.pubkey
    assert vasp.requests == [f"{DOMAIN}/.well-known/lnurlpubkey"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
@pytest.mark.parametrize(
    "ips",
    [
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["192.168.1.1"],
        ["169.254.169.254"],
        ["100.64.0.1"],
        ["0.0.0.0"],
        ["::1"],
        ["fe80::1"],
        ["fd00::1"],
        ["fec0::1"],
        ["::127.0.0.1"],
        ["64:ff9b::a00:1"],
        ["2001::1"],
        ["2002:a00:1::1"],
        ["::ffff:127.0.0.1"],
        [PUBLIC_IP, "10.0.0.5"],
    ],
)
async def test_fetch_refuses_host_resolving_to_non_public_address(
    network: FakeNetwork, fetch: Fetcher, ips: List[str]
) -> None:
    network.dns["internal.example"] = ips
    for ip in ips:
        network.server(ip)
    with pytest.raises(InvalidRequestException) as ex:
        await _call(fetch, "internal.example")
    _assert_fetch_refused(ex)
    assert network.connects == []


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_fetch_connects_to_the_checked_address_only(
    network: FakeNetwork, fetch: Fetcher
) -> None:
    network.dns["rebind.example"] = [PUBLIC_IP]
    network.later_dns["rebind.example"] = ["127.0.0.1"]
    public = network.server(PUBLIC_IP)
    internal = network.server("127.0.0.1")
    assert await _call(fetch, "rebind.example") == public.pubkey
    assert internal.requests == []
    assert network.lookups == ["rebind.example"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_fetch_refuses_redirect(network: FakeNetwork, fetch: Fetcher) -> None:
    network.dns[DOMAIN] = [PUBLIC_IP]
    network.dns["other.example"] = [PUBLIC_IP_2]
    vasp = network.server(PUBLIC_IP)
    target = network.server(PUBLIC_IP_2)

    def redirect(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(302)
        handler.send_header("Location", "https://other.example/.well-known/lnurlpubkey")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    vasp.respond = redirect
    with pytest.raises(InvalidRequestException) as ex:
        await _call(fetch, DOMAIN)
    _assert_fetch_refused(ex)
    assert len(vasp.requests) == 1
    assert target.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_fetch_times_out(
    network: FakeNetwork, monkeypatch: pytest.MonkeyPatch, fetch: Fetcher
) -> None:
    monkeypatch.setattr(uma.uma, "_FETCH_TIMEOUT_SECONDS", 0.5)
    network.dns[DOMAIN] = [PUBLIC_IP]
    vasp = network.server(PUBLIC_IP)
    vasp.respond = lambda handler: time.sleep(3)
    start = time.monotonic()
    with pytest.raises(InvalidRequestException) as ex:
        await _call(fetch, DOMAIN)
    _assert_fetch_refused(ex)
    assert time.monotonic() - start < 2


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_fetch_refuses_certificate_for_another_host(
    network: FakeNetwork, fetch: Fetcher
) -> None:
    network.dns["nocert.example"] = [PUBLIC_IP]
    vasp = network.server(PUBLIC_IP)
    with pytest.raises(InvalidRequestException) as ex:
        await _call(fetch, "nocert.example")
    _assert_fetch_refused(ex)
    assert vasp.requests == []


@pytest.mark.parametrize("domain", [None, 42, b"vasp.example"])
def test_fetch_refuses_domain_that_is_not_a_string(
    network: FakeNetwork, domain: object
) -> None:
    with pytest.raises(InvalidRequestException) as ex:
        fetch_public_key_for_vasp(domain, SpyCache())  # pyre-ignore[6]
    assert ex.value.error_code == ErrorCode.INVALID_INPUT
    assert network.lookups == []


# The local development opt-in


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_fetch_uses_https_for_local_domain_by_default(
    network: FakeNetwork, fetch: Fetcher
) -> None:
    network.dns["vasp.local"] = [PUBLIC_IP]
    https_server = network.server(PUBLIC_IP)
    http_server = network.server(PUBLIC_IP, https=False)
    assert await _call(fetch, "vasp.local") == https_server.pubkey
    assert http_server.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_opt_in_uses_http_for_local_domain(
    network: FakeNetwork, fetch: Fetcher
) -> None:
    network.dns["vasp.local"] = ["10.0.0.5"]
    http_server = network.server("10.0.0.5", https=False)
    result = await _call(fetch, "vasp.local", allow_local_development=True)
    assert result == http_server.pubkey


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_opt_in_allows_localhost_with_port(
    network: FakeNetwork, fetch: Fetcher
) -> None:
    local = _Server(None)
    try:
        network.http["127.0.0.1"] = local
        domain = f"localhost:{local.port}"
        with pytest.raises(InvalidRequestException):
            await _call(fetch, domain)
        assert local.requests == []
        assert await _call(fetch, domain, allow_local_development=True) == local.pubkey
    finally:
        local.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch", FETCHERS)
async def test_opt_in_still_refuses_redirect(
    network: FakeNetwork, fetch: Fetcher
) -> None:
    network.dns["vasp.local"] = ["10.0.0.5"]
    vasp = network.server("10.0.0.5", https=False)

    def redirect(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(302)
        handler.send_header("Location", "http://vasp.local/elsewhere")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    vasp.respond = redirect
    with pytest.raises(InvalidRequestException) as ex:
        await _call(fetch, "vasp.local", allow_local_development=True)
    _assert_fetch_refused(ex)
    assert len(vasp.requests) == 1


@pytest.mark.parametrize(
    "domain", ["vasp.example/path", "user@vasp.example", "vasp.example#.local", ""]
)
def test_opt_in_still_refuses_domain_with_path_or_userinfo(
    network: FakeNetwork, domain: str
) -> None:
    with pytest.raises(InvalidRequestException) as ex:
        fetch_public_key_for_vasp(domain, SpyCache(), allow_local_development=True)
    assert ex.value.error_code == ErrorCode.INVALID_INPUT
    assert network.lookups == []


# encode_to_url


def _lnurlp_request(receiver_address: str) -> LnurlpRequest:
    return LnurlpRequest(
        receiver_address=receiver_address,
        nonce="1",
        signature="00",
        is_subject_to_travel_rule=True,
        vasp_domain="vasp1.com",
        timestamp=datetime.now(timezone.utc),
        uma_version="1.0",
    )


@pytest.mark.parametrize(
    "host",
    [domain for domain in BAD_DOMAINS if "@" not in domain],
)
def test_encode_to_url_refuses_receiver_host_that_is_not_a_bare_hostname(
    host: str,
) -> None:
    with pytest.raises(InvalidRequestException) as ex:
        _lnurlp_request(f"$bob@{host}").encode_to_url()
    assert ex.value.error_code == ErrorCode.INVALID_INPUT


def test_encode_to_url_uses_https() -> None:
    url = _lnurlp_request("$bob@vasp.local").encode_to_url()
    assert url.startswith("https://vasp.local/.well-known/lnurlp/$bob?")


def test_encode_to_url_opt_in_uses_http_for_local_domain() -> None:
    request = _lnurlp_request("$bob@localhost:8080")
    url = request.encode_to_url(allow_local_development=True)
    assert url.startswith("http://localhost:8080/.well-known/lnurlp/$bob?")


def test_create_uma_lnurlp_request_url_refuses_bad_receiver_host() -> None:
    with pytest.raises(InvalidRequestException) as ex:
        create_uma_lnurlp_request_url(
            signing_private_key=PrivateKey().secret,
            receiver_address="$bob@internal.example#.local",
            sender_vasp_domain="vasp1.com",
            is_subject_to_travel_rule=True,
        )
    assert ex.value.error_code == ErrorCode.INVALID_INPUT
