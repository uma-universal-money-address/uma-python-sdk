# Copyright ©, 2022-present, Lightspark Group, Inc. - All Rights Reserved

import json
from math import floor
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from unittest.mock import patch

import pytest
from ecies import PrivateKey, decrypt
from ecies.utils import generate_key
from uma.protocol.counterparty_data import create_counterparty_data_options

from uma.protocol.counterparty_data import CounterpartyDataKeys
from uma.protocol.currency import Currency
from uma.exceptions import (
    InvalidNonceException,
    InvalidRequestException,
    InvalidSignatureException,
)
from uma.protocol.kyc_status import KycStatus
from uma.protocol.payer_data import CompliancePayerData, compliance_from_payer_data
from uma.nonce_cache import InMemoryNonceCache
from uma.protocol.pubkey_response import PubkeyResponse
from uma.public_key_cache import InMemoryPublicKeyCache, IAsyncPublicKeyCache
from uma.type_utils import none_throws
from uma.protocol.post_tx_callback import UtxoWithAmount, TransactionStatus
from uma.protocol.v0.payreq import PayRequest as V0PayRequest
from uma.protocol.invoice import InvoiceCurrency
from uma.protocol.settlement import SettlementInfo
from uma.uma import (
    create_compliance_payer_data,
    create_pubkey_response,
    create_uma_lnurlp_request_url,
    create_uma_lnurlp_response,
    create_uma_invoice,
    create_pay_req_response,
    create_pay_request,
    create_pay_req_response_for_settlement_layer,
    create_post_transaction_callback,
    fetch_public_key_for_vasp,
    gen_fetch_public_key_for_vasp,
    is_uma_lnurlp_query,
    parse_lnurlp_request,
    parse_lnurlp_response,
    parse_pay_req_response,
    parse_pay_request,
    parse_post_transaction_callback,
    parse_pubkey_response,
    verify_pay_request_signature,
    verify_pay_request_backing_signatures,
    verify_pay_req_response_signature,
    verify_pay_req_response_backing_signatures,
    verify_post_transaction_callback_signature,
    verify_uma_lnurlp_query_signature,
    verify_uma_lnurlp_query_backing_signatures,
    verify_uma_lnurlp_response_signature,
    verify_uma_lnurlp_response_backing_signatures,
    verify_uma_invoice_signature,
)
from uma.uma_invoice_creator import IUmaInvoiceCreator
from uma.generated.errors import ErrorCode


def test_fetch_public_key() -> None:
    cache = InMemoryPublicKeyCache()
    vasp_domain = "vasp2.com"
    timestamp = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    expected_pubkey = PubkeyResponse(
        signing_pubkey=secrets.token_bytes(16),
        encryption_pubkey=secrets.token_bytes(16),
        expiration_timestamp=datetime.fromtimestamp(timestamp, timezone.utc),
        encryption_cert_chain=None,
        signing_cert_chain=None,
    )
    url = "https://vasp2.com/.well-known/lnurlpubkey"

    with patch(
        "uma.uma._run_http_get",
        return_value=json.dumps(expected_pubkey.to_dict()),
    ) as mock:
        pubkey_response = fetch_public_key_for_vasp(vasp_domain, cache)
        mock.assert_called_once_with(url)
        assert pubkey_response == expected_pubkey
        assert cache.fetch_public_key_for_vasp(vasp_domain) == expected_pubkey


@pytest.mark.asyncio
async def test_fetch_public_key_async() -> None:
    cache = TestAsyncPublicKeyCache()
    vasp_domain = "vasp2.com"
    timestamp = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    expected_pubkey = PubkeyResponse(
        signing_pubkey=secrets.token_bytes(16),
        encryption_pubkey=secrets.token_bytes(16),
        expiration_timestamp=datetime.fromtimestamp(timestamp, timezone.utc),
        encryption_cert_chain=None,
        signing_cert_chain=None,
    )
    url = "https://vasp2.com/.well-known/lnurlpubkey"

    with patch(
        "uma.uma._gen_run_http_get",
        return_value=json.dumps(expected_pubkey.to_dict()),
    ) as mock:
        pubkey_response = await gen_fetch_public_key_for_vasp(vasp_domain, cache)
        mock.assert_called_once_with(url)
        assert pubkey_response == expected_pubkey
        assert await cache.gen_fetch_public_key_for_vasp(vasp_domain) == expected_pubkey


def _create_pubkey_response(
    signing_private_key: PrivateKey, encryption_private_key: PrivateKey
) -> PubkeyResponse:
    signing_public_key = signing_private_key.public_key.format()
    encryption_public_key = encryption_private_key.public_key.format()
    return PubkeyResponse(None, None, signing_public_key, encryption_public_key, None)


def test_pay_request_create_and_parse() -> None:
    sender_private_key = generate_key()
    sender_pubkey_response = _create_pubkey_response(
        sender_private_key, sender_private_key
    )
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )
    travel_rule_info = "some TR info for VASP2"
    currency_code = "USD"
    amount = 100
    payer_identifier = "$alice@vasp1.com"
    payer_kyc_status = KycStatus.VERIFIED
    utxo_callback = "/api/lnurl/utxocallback?txid=1234"
    node_pubkey = "dummy_node_key"
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    payer_compliance_data = create_compliance_payer_data(
        signing_private_key=sender_private_key.secret,
        receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
        payer_identifier=payer_identifier,
        travel_rule_info=travel_rule_info,
        payer_kyc_status=payer_kyc_status,
        payer_utxos=["abcdef12345"],
        payer_node_pubkey=node_pubkey,
        utxo_callback=utxo_callback,
    )
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=amount,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name=None,
        payer_email=None,
        payer_compliance=payer_compliance_data,
    )

    json_payload = pay_request.to_json()
    result_pay_request = parse_pay_request(json_payload)
    assert pay_request == result_pay_request
    verify_pay_request_signature(pay_request, sender_pubkey_response, nonce_cache)

    compliance_dict = none_throws(result_pay_request.payer_data).get(
        CounterpartyDataKeys.COMPLIANCE.value
    )
    assert compliance_dict is not None
    # test invalid signature
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    compliance_dict["signature"] = secrets.token_hex()
    with pytest.raises(InvalidSignatureException):
        verify_pay_request_signature(
            result_pay_request, sender_pubkey_response, nonce_cache
        )

    # verify encryption
    compliance = compliance_from_payer_data(none_throws(result_pay_request.payer_data))
    assert compliance is not None
    encrypted_travel_rule_info = compliance.encrypted_travel_rule_info
    assert encrypted_travel_rule_info is not None
    private_key = PrivateKey(receiver_private_key.secret)
    assert (
        decrypt(private_key.secret, bytes.fromhex(encrypted_travel_rule_info)).decode()
        == travel_rule_info
    )


def test_sign_and_verify_payreq_backing_signatures() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    backing_vasp_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )
    payer_identifier = "$alice@vasp1.com"
    payer_compliance_data = create_compliance_payer_data(
        signing_private_key=sender_private_key.secret,
        receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
        payer_identifier=payer_identifier,
        travel_rule_info=None,
        payer_kyc_status=KycStatus.VERIFIED,
        payer_utxos=["abcdef12345"],
        payer_node_pubkey="dummy_node_key",
        utxo_callback="/api/lnurl/utxocallback?txid=1234",
    )

    pay_request = create_pay_request(
        receiving_currency_code="USD",
        is_amount_in_receiving_currency=True,
        amount=1000,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name=None,
        payer_email=None,
        payer_compliance=payer_compliance_data,
    )
    pay_request_without_backing_signature = parse_pay_request(pay_request.to_json())

    # append backing signature
    backing_domain = "backingvasp.com"
    pay_request_without_backing_signature.append_backing_signature(
        backing_vasp_private_key.secret, backing_domain
    )
    pay_request_with_backing_signature = parse_pay_request(
        pay_request_without_backing_signature.to_json()
    )

    # verify backing signature
    compliance = compliance_from_payer_data(
        none_throws(pay_request_with_backing_signature.payer_data)
    )
    assert compliance is not None
    assert compliance.backing_signatures is not None
    assert len(compliance.backing_signatures) == 1
    public_key_cache = InMemoryPublicKeyCache()
    backing_vasp_pubkey_response = _create_pubkey_response(
        backing_vasp_private_key, backing_vasp_private_key
    )
    public_key_cache.add_public_key_for_vasp(
        backing_domain, backing_vasp_pubkey_response
    )
    verify_pay_request_backing_signatures(
        pay_request_with_backing_signature, public_key_cache
    )


def test_lnurlp_query_missing_params() -> None:
    url = "https://vasp2.com/.well-known/lnurlp/bob?nonce=12345&vaspDomain=vasp1.com&umaVersion=1.0&isSubjectToTravelRule=true&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)

    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&vaspDomain=vasp1.com&umaVersion=1.0&isSubjectToTravelRule=true&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)

    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&nonce=12345&umaVersion=1.0&isSubjectToTravelRule=true&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)

    # isSubjectToTravelRule is optional
    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&nonce=12345&vaspDomain=vasp1.com&timestamp=12345678&umaVersion=1.0"
    assert is_uma_lnurlp_query(url)

    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&nonce=12345&vaspDomain=vasp1.com&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)

    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&nonce=12345&vaspDomain=vasp1.com&umaVersion=1.0&isSubjectToTravelRule=true"
    assert not is_uma_lnurlp_query(url)

    url = "https://vasp2.com/.well-known/lnurlp/bob"
    assert not is_uma_lnurlp_query(url)


def test_lnurlp_query_unsupported_version() -> None:
    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&nonce=12345&vaspDomain=vasp1.com&isSubjectToTravelRule=true&timestamp=12345678&umaVersion=10.0"
    assert is_uma_lnurlp_query(url)

    # Imagine if we removed the travel rule field and nonce field in a future version:
    url = "https://vasp2.com/.well-known/lnurlp/bob?signature=signature&vaspDomain=vasp1.com&umaVersion=10.0&timestamp=12345678"
    assert is_uma_lnurlp_query(url)


def test_lnurlp_query_invalid_path() -> None:
    url = "https://vasp2.com/.well-known/lnurla/bob?signature=signature&nonce=12345&vaspDomain=vasp1.com&umaVersion=1.0&isSubjectToTravelRule=true&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)

    url = "https://vasp2.com/bob?signature=signature&nonce=12345&vaspDomain=vasp1.com&umaVersion=1.0&isSubjectToTravelRule=true&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)

    url = "https://vasp2.com/?signature=signature&nonce=12345&vaspDomain=vasp1.com&umaVersion=1.0&isSubjectToTravelRule=true&timestamp=12345678"
    assert not is_uma_lnurlp_query(url)


def test_parse_v0_currency() -> None:
    v0_currency = {
        "code": "USD",
        "name": "US Dollar",
        "symbol": "$",
        "minSendable": 1,
        "maxSendable": 10_000_000,
        "decimals": 2,
        "multiplier": 34_150,
    }
    currency = Currency.from_json(json.dumps(v0_currency))
    assert currency.code == "USD"
    assert currency.name == "US Dollar"
    assert currency.symbol == "$"
    assert currency.min_sendable == 1
    assert currency.max_sendable == 10_000_000
    assert currency.decimals == 2
    assert currency.millisatoshi_per_unit == 34_150
    assert currency.uma_major_version == 0

    assert json.loads(currency.to_json()) == v0_currency


def test_parse_v0_pay_request() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )
    v0_payreq = V0PayRequest(
        currency_code="USD",
        amount=100,
        payer_data={
            CounterpartyDataKeys.IDENTIFIER.value: "$alice@vasp1.com",
            CounterpartyDataKeys.COMPLIANCE.value: create_compliance_payer_data(
                receiver_pubkey_response.get_encryption_pubkey(),
                sender_private_key.secret,
                "$alice@vasp1.com",
                None,
                KycStatus.VERIFIED,
                ["abcdef12345"],
                None,
                "utxocallback",
            ),
        },
    )
    parsed_payreq = parse_pay_request(v0_payreq.to_json())
    assert parsed_payreq.uma_major_version == 0
    assert parsed_payreq.receiving_currency_code == "USD"
    assert compliance_from_payer_data(none_throws(parsed_payreq.payer_data)) is not None

    back_to_json = parsed_payreq.to_json()
    assert json.loads(back_to_json) == json.loads(v0_payreq.to_json())


def test_parse_missing_compliance_utxos() -> None:
    compliance_json = """
    {
        "kycStatus": "VERIFIED",
        "utxoCallback": "utxoCallback",
        "signature": "signature",
        "signatureNonce": "1234",
        "signatureTimestamp": 1234567,
        "travelRuleFormat": null
    }"""

    compliance = CompliancePayerData.from_json(compliance_json)
    assert compliance.utxos == []


def test_parse_lnurl_pay_request() -> None:
    simple_payreq = {"amount": "100"}
    parsed_payreq = parse_pay_request(json.dumps(simple_payreq))
    assert parsed_payreq.uma_major_version is None
    assert parsed_payreq.amount == 100
    assert parsed_payreq.receiving_currency_code is None
    assert parsed_payreq.payer_data is None

    back_to_json = parsed_payreq.to_json()
    assert json.loads(back_to_json) == simple_payreq


def test_lnurlp_request_url_create_and_parse() -> None:
    private_key = generate_key()
    pubkey_response = _create_pubkey_response(private_key, private_key)
    receiver_address = "bob@vasp2.com"
    sender_vasp_domain = "vasp1.com"
    is_subject_to_travel_rule = False
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))

    url = create_uma_lnurlp_request_url(
        signing_private_key=private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain=sender_vasp_domain,
        is_subject_to_travel_rule=is_subject_to_travel_rule,
    )

    request = parse_lnurlp_request(url)
    assert request.receiver_address == receiver_address
    assert request.is_subject_to_travel_rule == is_subject_to_travel_rule
    assert request.vasp_domain == sender_vasp_domain

    verify_uma_lnurlp_query_signature(request, pubkey_response, nonce_cache)

    # test invalid signature
    request.nonce = "new_nonce"
    request.signature = secrets.token_hex()
    with pytest.raises(InvalidSignatureException):
        verify_uma_lnurlp_query_signature(request, pubkey_response, nonce_cache)


class DummyUmaInvoiceCreator(IUmaInvoiceCreator):
    DUMMY_INVOICE = "DUMMY_INVOICE"
    last_requested_invoice_amount = 0
    last_metadata = ""

    def create_uma_invoice(
        self,
        amount_msats: int,
        metadata: str,
        receiver_identifier: Optional[str],
    ) -> str:
        self.last_requested_invoice_amount = amount_msats
        self.last_metadata = metadata
        return self.DUMMY_INVOICE


def test_pay_req_response_create_and_parse() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )
    travel_rule_info = "some TR info for VASP2"
    currency_code = "USD"
    amount = 100
    payer_identifier = "$alice@vasp1.com"
    payer_kyc_status = KycStatus.VERIFIED
    sender_utxo_callback = "/sender_api/lnurl/utxocallback?txid=1234"
    node_pubkey = "dummy_node_key"
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=amount,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name=None,
        payer_email=None,
        payer_compliance=create_compliance_payer_data(
            signing_private_key=sender_private_key.secret,
            receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
            payer_identifier=payer_identifier,
            travel_rule_info=travel_rule_info,
            payer_kyc_status=payer_kyc_status,
            payer_utxos=["abcdef12345"],
            payer_node_pubkey=node_pubkey,
            utxo_callback=sender_utxo_callback,
        ),
        invoice_uuid="c7c07fec-cf00-431c-916f-6c13fc4b69f9",
    )

    msats_per_currency_unit = 24_150
    receiver_fees_msats = 2_000
    currency_decimals = 2
    receiver_utxos = ["abcdef12345"]
    receiver_utxo_callback = "/receiver_api/lnurl/utxocallback?txid=1234"
    receiver_node_pubkey = "dummy_pub_key"
    invoice_creator = DummyUmaInvoiceCreator()
    response = create_pay_req_response(
        request=pay_request,
        invoice_creator=invoice_creator,
        metadata=_create_metadata(),
        receiving_currency_code=currency_code,
        receiving_currency_decimals=currency_decimals,
        msats_per_currency_unit=msats_per_currency_unit,
        receiver_fees_msats=receiver_fees_msats,
        receiver_utxos=receiver_utxos,
        receiver_node_pubkey=receiver_node_pubkey,
        utxo_callback=receiver_utxo_callback,
        payee_identifier="$bob@vasp2.com",
        signing_private_key=receiver_private_key.secret,
    )

    assert response == parse_pay_req_response(response.to_json())
    assert response.encoded_invoice == invoice_creator.DUMMY_INVOICE
    assert (
        invoice_creator.last_metadata
        == _create_metadata_with_invoice_uuid() + json.dumps(pay_request.payer_data)
    )
    compliance = response.get_compliance()
    assert compliance is not None
    assert compliance.utxo_callback == receiver_utxo_callback
    assert compliance.utxos == receiver_utxos
    assert compliance.node_pubkey == receiver_node_pubkey
    payment_info = response.payment_info
    assert payment_info is not None
    assert payment_info.currency_code == currency_code
    assert payment_info.decimals == currency_decimals
    assert payment_info.multiplier == msats_per_currency_unit
    assert payment_info.exchange_fees == receiver_fees_msats
    verify_pay_req_response_signature(
        sender_address="$alice@vasp1.com",
        receiver_address="$Bob@vasp2.com",
        response=response,
        other_vasp_pubkeys=receiver_pubkey_response,
        nonce_cache=nonce_cache,
    )


def test_v0_pay_req_response_create_and_parse() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )

    travel_rule_info = "some TR info for VASP2"
    currency_code = "USD"
    amount = 100
    payer_identifier = "$alice@vasp1.com"
    payer_kyc_status = KycStatus.VERIFIED
    sender_utxo_callback = "/sender_api/lnurl/utxocallback?txid=1234"
    node_pubkey = "dummy_node_key"
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=amount,
        payer_identifier=payer_identifier,
        uma_major_version=0,
        payer_name=None,
        payer_email=None,
        payer_compliance=create_compliance_payer_data(
            signing_private_key=sender_private_key.secret,
            receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
            payer_identifier=payer_identifier,
            travel_rule_info=travel_rule_info,
            payer_kyc_status=payer_kyc_status,
            payer_utxos=["abcdef12345"],
            payer_node_pubkey=node_pubkey,
            utxo_callback=sender_utxo_callback,
        ),
    )
    payreq_json_dict = json.loads(pay_request.to_json())
    assert payreq_json_dict["currency"] == "USD"

    msats_per_currency_unit = 24_150
    receiver_fees_msats = 2_000
    currency_decimals = 2
    receiver_utxos = ["abcdef12345"]
    receiver_utxo_callback = "/receiver_api/lnurl/utxocallback?txid=1234"
    receiver_node_pubkey = "dummy_pub_key"
    invoice_creator = DummyUmaInvoiceCreator()
    response = create_pay_req_response(
        request=pay_request,
        invoice_creator=invoice_creator,
        metadata=_create_metadata(),
        receiving_currency_code=currency_code,
        receiving_currency_decimals=currency_decimals,
        msats_per_currency_unit=msats_per_currency_unit,
        receiver_fees_msats=receiver_fees_msats,
        receiver_utxos=receiver_utxos,
        receiver_node_pubkey=receiver_node_pubkey,
        utxo_callback=receiver_utxo_callback,
        payee_identifier="$bob@vasp2.com",
        signing_private_key=receiver_private_key.secret,
    )

    assert response == parse_pay_req_response(response.to_json())
    assert response.encoded_invoice == invoice_creator.DUMMY_INVOICE
    assert response.uma_major_version == 0
    compliance = response.get_compliance()
    assert compliance is not None
    assert compliance.utxo_callback == receiver_utxo_callback
    assert compliance.utxos == receiver_utxos
    assert compliance.node_pubkey == receiver_node_pubkey
    payment_info = response.payment_info
    assert payment_info is not None
    assert payment_info.currency_code == currency_code
    assert payment_info.decimals == currency_decimals
    assert payment_info.multiplier == msats_per_currency_unit
    assert payment_info.exchange_fees == receiver_fees_msats


def test_pay_req_with_locked_sending_amount() -> None:
    sender_signing_private_key = generate_key()
    receiver_signing_private_key = generate_key()
    receiver_encryption_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_signing_private_key, receiver_encryption_private_key
    )

    travel_rule_info = "some TR info for VASP2"
    currency_code = "USD"
    amount_msats = 1_000_000
    payer_identifier = "$alice@vasp1.com"
    payer_kyc_status = KycStatus.VERIFIED
    sender_utxo_callback = "/sender_api/lnurl/utxocallback?txid=1234"
    node_pubkey = "dummy_node_key"
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=False,
        amount=amount_msats,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name=None,
        payer_email=None,
        payer_compliance=create_compliance_payer_data(
            signing_private_key=sender_signing_private_key.secret,
            receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
            payer_identifier=payer_identifier,
            travel_rule_info=travel_rule_info,
            payer_kyc_status=payer_kyc_status,
            payer_utxos=["abcdef12345"],
            payer_node_pubkey=node_pubkey,
            utxo_callback=sender_utxo_callback,
        ),
    )

    assert pay_request.amount == amount_msats
    assert pay_request.sending_amount_currency_code is None

    msats_per_currency_unit = 24_150
    receiver_fees_msats = 2_000
    currency_decimals = 2
    receiver_utxos = ["abcdef12345"]
    receiver_utxo_callback = "/receiver_api/lnurl/utxocallback?txid=1234"
    receiver_node_pubkey = "dummy_pub_key"
    invoice_creator = DummyUmaInvoiceCreator()
    response = create_pay_req_response(
        request=pay_request,
        invoice_creator=invoice_creator,
        metadata=_create_metadata(),
        receiving_currency_code=currency_code,
        receiving_currency_decimals=currency_decimals,
        msats_per_currency_unit=msats_per_currency_unit,
        receiver_fees_msats=receiver_fees_msats,
        receiver_utxos=receiver_utxos,
        receiver_node_pubkey=receiver_node_pubkey,
        utxo_callback=receiver_utxo_callback,
        payee_identifier="$bob@vasp2.com",
        signing_private_key=receiver_signing_private_key.secret,
    )

    assert response == parse_pay_req_response(response.to_json())
    assert invoice_creator.last_requested_invoice_amount == amount_msats
    assert response.encoded_invoice == invoice_creator.DUMMY_INVOICE
    compliance = response.get_compliance()
    assert compliance is not None
    assert compliance.utxo_callback == receiver_utxo_callback
    assert compliance.utxos == receiver_utxos
    assert compliance.node_pubkey == receiver_node_pubkey
    payment_info = response.payment_info
    assert payment_info is not None
    assert payment_info.amount == floor(
        (amount_msats - receiver_fees_msats) / msats_per_currency_unit
    )
    assert payment_info.currency_code == currency_code
    assert payment_info.decimals == currency_decimals
    assert payment_info.multiplier == msats_per_currency_unit
    assert payment_info.exchange_fees == receiver_fees_msats
    verify_pay_req_response_signature(
        sender_address="$alice@vasp1.com",
        receiver_address="$bob@vasp2.com",
        response=response,
        other_vasp_pubkeys=receiver_pubkey_response,
        nonce_cache=nonce_cache,
    )


def test_sign_and_verify_payreq_response_backing_signatures() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    backing_vasp_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )
    currency_code = "USD"
    payer_identifier = "$alice@vasp1.com"
    payee_identifier = "$bob@vasp2.com"
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=1000,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name=None,
        payer_email=None,
        payer_compliance=create_compliance_payer_data(
            signing_private_key=sender_private_key.secret,
            receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
            payer_identifier=payer_identifier,
            travel_rule_info="some TR info for VASP2",
            payer_kyc_status=KycStatus.VERIFIED,
            payer_utxos=["abcdef12345"],
            payer_node_pubkey="dummy_node_key",
            utxo_callback="/api/lnurl/utxocallback?txid=1234",
        ),
    )
    response = create_pay_req_response(
        request=pay_request,
        invoice_creator=DummyUmaInvoiceCreator(),
        metadata=_create_metadata(),
        receiving_currency_code=currency_code,
        receiving_currency_decimals=2,
        msats_per_currency_unit=24_150,
        receiver_fees_msats=2_000,
        receiver_utxos=["abcdef12345"],
        receiver_node_pubkey="dummy_pub_key",
        utxo_callback="/api/lnurl/utxocallback?txid=1234",
        payee_identifier=payee_identifier,
        signing_private_key=receiver_private_key.secret,
    )
    response_without_backing_signature = parse_pay_req_response(response.to_json())

    # append backing signature
    backing_domain = "backingvasp.com"
    response_without_backing_signature.append_backing_signature(
        backing_vasp_private_key.secret,
        backing_domain,
        payer_identifier,
        payee_identifier,
    )
    response_with_backing_signature = parse_pay_req_response(
        response_without_backing_signature.to_json()
    )

    # verify backing signatures
    compliance = response_with_backing_signature.get_compliance()
    assert compliance is not None
    assert compliance.backing_signatures is not None
    assert len(compliance.backing_signatures) == 1
    public_key_cache = InMemoryPublicKeyCache()
    backing_vasp_pubkey_response = _create_pubkey_response(
        backing_vasp_private_key, backing_vasp_private_key
    )
    public_key_cache.add_public_key_for_vasp(
        backing_domain, backing_vasp_pubkey_response
    )
    verify_pay_req_response_backing_signatures(
        response_with_backing_signature,
        public_key_cache,
        payer_identifier,
        payee_identifier,
    )


def _create_metadata() -> str:
    metadata = [
        ["text/plain", "Pay to vasp2.com user $bob"],
        ["text/identifier", "bob@vasp2.com"],
    ]
    return json.dumps(metadata)


def _create_metadata_with_invoice_uuid() -> str:
    metadata = [
        ["text/plain", "Pay to vasp2.com user $bob"],
        ["text/identifier", "bob@vasp2.com"],
        ["text/uma-invoice", "c7c07fec-cf00-431c-916f-6c13fc4b69f9"],
    ]
    return json.dumps(metadata)


def test_lnurlp_response_create_and_parse() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )

    receiver_address = "bob@vasp2.com"
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=sender_private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    metadata = _create_metadata()
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    callback = "https://vasp2.com/api/lnurl/payreq/$bob"
    min_sendable_sats = 1
    max_sendable_sats = 10_000_000
    # compliance and identifier should be added automatically.
    payer_data_options = create_counterparty_data_options(
        {
            CounterpartyDataKeys.NAME.value: False,
            CounterpartyDataKeys.EMAIL.value: False,
        }
    )
    expected_payer_data_options = create_counterparty_data_options(
        {
            CounterpartyDataKeys.NAME.value: False,
            CounterpartyDataKeys.EMAIL.value: False,
            CounterpartyDataKeys.COMPLIANCE.value: True,
            CounterpartyDataKeys.IDENTIFIER.value: True,
        }
    )
    currencies = [
        Currency(
            code="USD",
            name="US Dollar",
            symbol="$",
            millisatoshi_per_unit=34_150,
            max_sendable=max_sendable_sats,
            min_sendable=min_sendable_sats,
            decimals=2,
        )
    ]
    is_subject_to_travel_rule = True
    receiver_kyc_status = KycStatus.VERIFIED
    response = create_uma_lnurlp_response(
        request=lnurlp_request,
        signing_private_key=receiver_private_key.secret,
        requires_travel_rule_info=is_subject_to_travel_rule,
        callback=callback,
        encoded_metadata=metadata,
        min_sendable_sats=min_sendable_sats,
        max_sendable_sats=max_sendable_sats,
        payer_data_options=payer_data_options,
        currency_options=currencies,
        receiver_kyc_status=receiver_kyc_status,
    )

    result_response = parse_lnurlp_response(response.to_json())
    assert response == result_response
    assert result_response.tag == "payRequest"
    assert result_response.callback == callback
    assert result_response.max_sendable == max_sendable_sats * 1000
    assert result_response.min_sendable == min_sendable_sats * 1000
    assert result_response.encoded_metadata == metadata
    assert result_response.currencies == currencies
    assert result_response.currencies == currencies
    assert result_response.required_payer_data == expected_payer_data_options
    compliance = result_response.compliance
    assert compliance is not None
    assert compliance.kyc_status == receiver_kyc_status
    assert compliance.is_subject_to_travel_rule == is_subject_to_travel_rule
    assert compliance.receiver_identifier == receiver_address

    verify_uma_lnurlp_response_signature(
        result_response, receiver_pubkey_response, nonce_cache
    )

    # test invalid signature
    compliance.signature_nonce = "new_nonce"
    compliance.signature = secrets.token_hex()
    with pytest.raises(InvalidSignatureException):
        verify_uma_lnurlp_response_signature(
            result_response, receiver_pubkey_response, nonce_cache
        )


def test_direct_lnurlp_response_v1_parse() -> None:
    response_json = """{"allowsNostr":false,"callback":"https://umav1.jeremykle.in/api/uma/payreq/1","compliance":{"isSubjectToTravelRule":true,"kycStatus":"VERIFIED","receiverIdentifier":"$jeremy@umav1.jeremykle.in","signature":"30450221009054c39a4c2ef4905e750ca064cb9d05fe28c377019021b723751bc058bea1de02203f35c24d434a9599efd6d616c06154749ccf3f960da8bcb278404b329fc4aaf7","signatureNonce":"551781159","signatureTimestamp":1710524382},"currencies":[{"code":"SAT","convertible":{"max":10000000,"min":1},"decimals":0,"multiplier":1000.0,"name":"Satoshi","symbol":""},{"code":"USD","convertible":{"max":10000000,"min":1},"decimals":2,"multiplier":22883.56,"name":"US Dollar","symbol":"$"}],"maxSendable":10000000000,"metadata":"[[\\"text/plain\\", \\"Pay to umav1.jeremykle.in user Jeremy LastName\\"], [\\"text/identifier\\", \\"$jeremy@umav1.jeremykle.in\\"]]","minSendable":1000,"payerData":{"compliance":{"mandatory":true},"email":{"mandatory":false},"identifier":{"mandatory":true},"name":{"mandatory":false}},"tag":"payRequest","umaVersion":"1.0"}"""
    result_response = parse_lnurlp_response(response_json)
    assert result_response.tag == "payRequest"
    assert result_response.callback == "https://umav1.jeremykle.in/api/uma/payreq/1"
    assert result_response.max_sendable == 10000000000
    assert result_response.min_sendable == 1000
    assert none_throws(result_response.currencies)[0].uma_major_version == 1


def test_direct_lnurlp_response_v0_parse() -> None:
    response_json = """{"allowsNostr":false,"callback":"https://umav1.jeremykle.in/api/uma/payreq/1","compliance":{"isSubjectToTravelRule":true,"kycStatus":"VERIFIED","receiverIdentifier":"$jeremy@umav1.jeremykle.in","signature":"30450221009054c39a4c2ef4905e750ca064cb9d05fe28c377019021b723751bc058bea1de02203f35c24d434a9599efd6d616c06154749ccf3f960da8bcb278404b329fc4aaf7","signatureNonce":"551781159","signatureTimestamp":1710524382},"currencies":[{"code":"SAT","maxSendable":10000000,"minSendable":1,"decimals":0,"multiplier":1000.0,"name":"Satoshi","symbol":""},{"code":"USD","maxSendable":10000000,"minSendable":1,"decimals":2,"multiplier":22883.56,"name":"US Dollar","symbol":"$"}],"maxSendable":10000000000,"metadata":"[[\\"text/plain\\", \\"Pay to umav1.jeremykle.in user Jeremy LastName\\"], [\\"text/identifier\\", \\"$jeremy@umav1.jeremykle.in\\"]]","minSendable":1000,"payerData":{"compliance":{"mandatory":true},"email":{"mandatory":false},"identifier":{"mandatory":true},"name":{"mandatory":false}},"tag":"payRequest","umaVersion":"1.0"}"""
    result_response = parse_lnurlp_response(response_json)
    assert result_response.tag == "payRequest"
    assert result_response.callback == "https://umav1.jeremykle.in/api/uma/payreq/1"
    assert result_response.max_sendable == 10000000000
    assert result_response.min_sendable == 1000
    assert none_throws(result_response.currencies)[0].uma_major_version == 0


def test_parse_v0_lnurlp_response() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )

    receiver_address = "bob@vasp2.com"
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=sender_private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
        uma_version_override="0.3",
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    metadata = _create_metadata()
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    callback = "https://vasp2.com/api/lnurl/payreq/$bob"
    min_sendable_sats = 1
    max_sendable_sats = 10_000_000
    payer_data_options = create_counterparty_data_options(
        {
            CounterpartyDataKeys.NAME.value: False,
            CounterpartyDataKeys.EMAIL.value: False,
            CounterpartyDataKeys.COMPLIANCE.value: True,
            CounterpartyDataKeys.IDENTIFIER.value: True,
        }
    )
    currencies = [
        Currency(
            code="USD",
            name="US Dollar",
            symbol="$",
            millisatoshi_per_unit=34_150,
            max_sendable=max_sendable_sats,
            min_sendable=min_sendable_sats,
            decimals=2,
        )
    ]
    is_subject_to_travel_rule = True
    receiver_kyc_status = KycStatus.VERIFIED
    response = create_uma_lnurlp_response(
        request=lnurlp_request,
        signing_private_key=receiver_private_key.secret,
        requires_travel_rule_info=is_subject_to_travel_rule,
        callback=callback,
        encoded_metadata=metadata,
        min_sendable_sats=min_sendable_sats,
        max_sendable_sats=max_sendable_sats,
        payer_data_options=payer_data_options,
        currency_options=currencies,
        receiver_kyc_status=receiver_kyc_status,
    )

    result_response = parse_lnurlp_response(response.to_json())
    assert response == result_response
    assert result_response.tag == "payRequest"
    assert result_response.callback == callback
    assert result_response.max_sendable == max_sendable_sats * 1000
    assert result_response.min_sendable == min_sendable_sats * 1000
    assert result_response.encoded_metadata == metadata
    assert result_response.currencies == [
        Currency(
            code=c.code,
            name=c.name,
            symbol=c.symbol,
            millisatoshi_per_unit=c.millisatoshi_per_unit,
            max_sendable=c.max_sendable,
            min_sendable=c.min_sendable,
            decimals=c.decimals,
            uma_major_version=0,
        )
        for c in currencies
    ]
    assert none_throws(result_response.currencies)[0].uma_major_version == 0
    assert result_response.uma_version == "0.3"
    assert result_response.required_payer_data == payer_data_options
    compliance = result_response.compliance
    assert compliance is not None
    assert compliance.kyc_status == receiver_kyc_status
    assert compliance.is_subject_to_travel_rule == is_subject_to_travel_rule
    assert compliance.receiver_identifier == receiver_address

    verify_uma_lnurlp_response_signature(
        result_response, receiver_pubkey_response, nonce_cache
    )

    # test invalid signature
    compliance.signature_nonce = "new_nonce"
    compliance.signature = secrets.token_hex()
    with pytest.raises(InvalidSignatureException):
        verify_uma_lnurlp_response_signature(
            result_response, receiver_pubkey_response, nonce_cache
        )


def test_sign_and_verify_lnurlp_response_with_backing_signature() -> None:
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    backing_vasp_private_key = generate_key()
    payer_data_options = create_counterparty_data_options(
        {
            CounterpartyDataKeys.NAME.value: False,
            CounterpartyDataKeys.EMAIL.value: False,
            CounterpartyDataKeys.COMPLIANCE.value: True,
            CounterpartyDataKeys.IDENTIFIER.value: True,
        }
    )
    currencies = [
        Currency(
            code="USD",
            name="US Dollar",
            symbol="$",
            millisatoshi_per_unit=34_150,
            min_sendable=1,
            max_sendable=10_000_000,
            decimals=2,
            uma_major_version=0,
        )
    ]
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=sender_private_key.secret,
        receiver_address="$bob@vasp2.com",
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    response = create_uma_lnurlp_response(
        request=lnurlp_request,
        signing_private_key=receiver_private_key.secret,
        requires_travel_rule_info=True,
        callback="https://vasp2.com/api/lnurl/payreq/$bob",
        encoded_metadata='["text/plain","Pay to Bob"]',
        min_sendable_sats=1,
        max_sendable_sats=10_000_000,
        payer_data_options=payer_data_options,
        currency_options=currencies,
        receiver_kyc_status=KycStatus.VERIFIED,
    )

    # append backing signature
    response_without_backing_signature = parse_lnurlp_response(response.to_json())
    backing_domain = "backingvasp.com"
    response_without_backing_signature.append_backing_signature(
        backing_vasp_private_key.secret,
        backing_domain,
    )

    # verify backing signature
    result_response = parse_lnurlp_response(
        response_without_backing_signature.to_json()
    )
    assert result_response.compliance is not None
    assert result_response.compliance.backing_signatures is not None
    assert len(result_response.compliance.backing_signatures) == 1
    public_key_cache = InMemoryPublicKeyCache()
    backing_vasp_pubkey_response = _create_pubkey_response(
        backing_vasp_private_key, backing_vasp_private_key
    )
    public_key_cache.add_public_key_for_vasp(
        backing_domain, backing_vasp_pubkey_response
    )
    verify_uma_lnurlp_response_backing_signatures(result_response, public_key_cache)


def test_invalid_lnurlp_signature() -> None:
    private_key = generate_key()
    pubkey_response = _create_pubkey_response(private_key, private_key)
    different_private_key = generate_key()
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))

    receiver_address = "bob@vasp2.com"
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=different_private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)

    # test invalid signature
    lnurlp_request.nonce = "new_nonce"
    with pytest.raises(InvalidSignatureException):
        verify_uma_lnurlp_query_signature(lnurlp_request, pubkey_response, nonce_cache)


def test_lnurlp_duplicate_nonce() -> None:
    private_key = generate_key()
    pubkey_response = _create_pubkey_response(private_key, private_key)
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))

    receiver_address = "bob@vasp2.com"
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    verify_uma_lnurlp_query_signature(lnurlp_request, pubkey_response, nonce_cache)

    # test duplicate nonce
    with pytest.raises(InvalidNonceException, match="Nonce has already been used."):
        verify_uma_lnurlp_query_signature(lnurlp_request, pubkey_response, nonce_cache)


def test_lnurlp_signature_too_old() -> None:
    private_key = generate_key()
    pubkey_response = _create_pubkey_response(private_key, private_key)
    nonce_cache = InMemoryNonceCache(datetime.now(timezone.utc) + timedelta(seconds=5))

    receiver_address = "bob@vasp2.com"
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)

    # test signature too old
    with pytest.raises(InvalidNonceException, match="Timestamp is too old."):
        verify_uma_lnurlp_query_signature(lnurlp_request, pubkey_response, nonce_cache)


def test_sign_and_verify_lnurlp_request_with_backing_signature() -> None:
    sender_private_key = generate_key()
    backing_vasp_private_key = generate_key()
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=sender_private_key.secret,
        receiver_address="$bob@vasp2.com",
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )

    # append backing signature
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    backing_domain = "backingvasp.com"
    lnurlp_request.append_backing_signature(
        backing_vasp_private_key.secret,
        backing_domain,
    )
    lnurlp_request_url = lnurlp_request.encode_to_url()

    # verify backing signature
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    public_key_cache = InMemoryPublicKeyCache()
    backing_vasp_pubkey_response = _create_pubkey_response(
        backing_vasp_private_key, backing_vasp_private_key
    )
    public_key_cache.add_public_key_for_vasp(
        backing_domain, backing_vasp_pubkey_response
    )
    assert lnurlp_request.backing_signatures is not None
    assert len(lnurlp_request.backing_signatures) == 1
    verify_uma_lnurlp_query_backing_signatures(lnurlp_request, public_key_cache)


def test_high_signature_normalization() -> None:
    pub_key_bytes = bytes.fromhex(
        "047d37ce263a855ff49eb2a537a77a369a861507687bfde1df40062c8774488d644455a44baeb5062b79907d2e6f9692dd5b7bd7c37a3721ba21378d3594672063"
    )
    pubkey_response = PubkeyResponse(None, None, pub_key_bytes, pub_key_bytes, None)
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))
    lnurlp_request_url = "https://uma.jeremykle.in/.well-known/lnurlp/$jeremy?isSubjectToTravelRule=true&nonce=2734010273&signature=30450220694fce49a32c81a58ddb0090ebdd4c7ff3a1e277d28570c61bf2b8274b5d8286022100fe6f0318579e12726531c8a63aea6a94f59f46b7679f970df33f7750a0d88f36&timestamp=1701461443&umaVersion=1.0&vaspDomain=api.ltng.bakkt.com"
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    verify_uma_lnurlp_query_signature(lnurlp_request, pubkey_response, nonce_cache)


def test_currency_serialization() -> None:
    currency = Currency(
        code="USD",
        name="US Dollar",
        symbol="$",
        millisatoshi_per_unit=34_150,
        max_sendable=10_000_000,
        min_sendable=1,
        decimals=2,
    )
    currency_json = currency.to_json()
    currency_dict = json.loads(currency_json)
    assert currency_dict["convertible"]["max"] == currency.max_sendable
    assert currency_dict["convertible"]["min"] == currency.min_sendable
    assert currency == Currency.from_json(currency_json)


def test_payreq_serialization_in_receiving_currency() -> None:
    currency_code = "USD"
    amount = 100
    payer_identifier = "$alice@vasp.com"
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=amount,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name="Alice",
        payer_email=None,
        payer_compliance=None,
    )
    payreq_json = json.loads(pay_request.to_json())
    assert payreq_json["amount"] == "100.USD"
    assert payreq_json["convert"] == "USD"
    deserialized_payreq = parse_pay_request(json.dumps(payreq_json))
    assert deserialized_payreq.amount == amount


def test_payreq_serialization_in_msats() -> None:
    currency_code = "USD"
    amount_msats = 100_000_000
    payer_identifier = "$alice@vasp.com"
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=False,
        amount=amount_msats,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name="Alice",
        payer_email=None,
        payer_compliance=None,
    )
    assert pay_request.amount == amount_msats
    assert pay_request.sending_amount_currency_code is None
    payreq_json = json.loads(pay_request.to_json())
    assert payreq_json["amount"] == str(amount_msats)
    assert payreq_json["convert"] == "USD"


def test_post_transaction_callback_create_and_parse() -> None:
    private_key = generate_key()
    pubkey_response = _create_pubkey_response(private_key, private_key)
    nonce_cache = InMemoryNonceCache(datetime.fromtimestamp(1, timezone.utc))

    callback = create_post_transaction_callback(
        utxos=[UtxoWithAmount(utxo="abcdef12345", amount_msats=100)],
        vasp_domain="myvasp.com",
        signing_private_key=private_key.secret,
        transaction_status=TransactionStatus.FAILED,
        error_code=ErrorCode.INTERNAL_ERROR.value.code,
        error_reason="Internal error while executing quote",
    )

    parsed_callback = parse_post_transaction_callback(callback.to_json())
    assert parsed_callback == callback
    verify_post_transaction_callback_signature(callback, pubkey_response, nonce_cache)

    # test invalid signature
    callback.signature_nonce = "new_nonce"
    callback.signature = secrets.token_hex()
    with pytest.raises(InvalidSignatureException):
        verify_post_transaction_callback_signature(
            callback, pubkey_response, nonce_cache
        )


def test_pubkey_response_create_and_serialize() -> None:
    pem_string = """-----BEGIN CERTIFICATE-----
        MIIB1zCCAXygAwIBAgIUGN3ihBj1RnKoeTM/auDFnNoThR4wCgYIKoZIzj0EAwIw
        QjELMAkGA1UEBhMCVVMxEzARBgNVBAgMCmNhbGlmb3JuaWExDjAMBgNVBAcMBWxv
        cyBhMQ4wDAYDVQQKDAVsaWdodDAeFw0yNDAzMDUyMTAzMTJaFw0yNDAzMTkyMTAz
        MTJaMEIxCzAJBgNVBAYTAlVTMRMwEQYDVQQIDApjYWxpZm9ybmlhMQ4wDAYDVQQH
        DAVsb3MgYTEOMAwGA1UECgwFbGlnaHQwVjAQBgcqhkjOPQIBBgUrgQQACgNCAARB
        nFRn6lY/ABD9YU+F6IWsmcIbjo1BYkEXX91e/SJE/pB+Lm+j3WYxsbF80oeY2o2I
        KjTEd21EzECQeBx6reobo1MwUTAdBgNVHQ4EFgQUU87LnQdiP6XIE6LoKU1PZnbt
        bMwwHwYDVR0jBBgwFoAUU87LnQdiP6XIE6LoKU1PZnbtbMwwDwYDVR0TAQH/BAUw
        AwEB/zAKBggqhkjOPQQDAgNJADBGAiEAvsrvoeo3rbgZdTHxEUIgP0ArLyiO34oz
        NlwL4gk5GpgCIQCvRx4PAyXNV9T6RRE+3wFlqwluOc/pPOjgdRw/wpoNPQ==
        -----END CERTIFICATE-----
        -----BEGIN CERTIFICATE-----
        MIICdjCCAV6gAwIBAgIUAekCcU1Qhjo2Y6L2Down9BLdfdUwDQYJKoZIhvcNAQEL
        BQAwNDELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAmNhMQwwCgYDVQQHDANsb3MxCjAI
        BgNVBAoMAWEwHhcNMjQwMzA4MDEwNTU3WhcNMjUwMzA4MDEwNTU3WjBAMQswCQYD
        VQQGEwJVUzELMAkGA1UECAwCY2ExDDAKBgNVBAcMA2xvczEKMAgGA1UECgwBYTEK
        MAgGA1UECwwBYTBWMBAGByqGSM49AgEGBSuBBAAKA0IABJ11ZAQKylgIzZmuI5NE
        +DyZ9BUDZhxUPSxTxl+s1am+Lxzr9D7wlwOiiqCYHFWpL6lkCmJcCC06P3RyzXIT
        KmyjQjBAMB0GA1UdDgQWBBRXgW6xGB3+mTSSUKlhSiu3LS+TKTAfBgNVHSMEGDAW
        gBTFmyv7+YDpK0WAOHJYAzjynmWsMDANBgkqhkiG9w0BAQsFAAOCAQEAFVAA3wo+
        Hi/k+OWO/1CFqIRV/0cA8F05sBMiKVA11xB6I1y54aUV4R0jN76fOiN1jnZqTRnM
        G8rZUfQgE/LPVbb1ERHQfd8yaeI+TerKdPkMseu/jnvI+dDJfQdsY7iaa7NPO0dm
        t8Nz75cYW8kYuDaq0Hb6uGsywf9LGO/VjrDhyiRxmZ1Oq4JxQmLuh5SDcPfqHTR3
        VbMC1b7eVXaA9O2qYS36zv8cCUSUl5sOSwM6moaFN+xLtVNJ6ZhKPNS2Gd8znhzZ
        AQZcDDpXBO6ORNbhVk5A3X6eQX4Ek1HBTa3pcSUQomYAA9TIuVzL6DSot5GWS8Ek
        usLY8crt6ys3KQ==
        -----END CERTIFICATE-----"""
    pubkey_response = create_pubkey_response(pem_string, pem_string)
    assert pubkey_response is not None
    assert 2 == len(none_throws(pubkey_response.signing_cert_chain))
    assert 2 == len(none_throws(pubkey_response.encryption_cert_chain))

    pubkey = "04419c5467ea563f0010fd614f85e885ac99c21b8e8d416241175fdd5efd2244fe907e2e6fa3dd6631b1b17cd28798da8d882a34c4776d44cc4090781c7aadea1b"
    assert bytes.fromhex(pubkey) == pubkey_response.get_signing_pubkey()
    assert bytes.fromhex(pubkey) == pubkey_response.get_encryption_pubkey()

    json_response = pubkey_response.to_json()
    result_pubkey_response = parse_pubkey_response(json_response)
    assert pubkey_response == result_pubkey_response

    keys_only_response = PubkeyResponse(
        None, None, bytes.fromhex(pubkey), bytes.fromhex(pubkey), None
    )
    json_response = keys_only_response.to_json()
    result_pubkey_response = parse_pubkey_response(json_response)
    assert keys_only_response == result_pubkey_response

    certs_only_response = PubkeyResponse(
        pubkey_response.signing_cert_chain,
        pubkey_response.encryption_cert_chain,
        None,
        None,
        None,
    )
    json_response = certs_only_response.to_json()
    result_pubkey_response = parse_pubkey_response(json_response)
    assert result_pubkey_response.signing_pubkey is not None
    assert result_pubkey_response.encryption_pubkey is not None
    assert bytes.fromhex(pubkey) == result_pubkey_response.signing_pubkey
    assert bytes.fromhex(pubkey) == result_pubkey_response.encryption_pubkey
    assert bytes.fromhex(pubkey) == pubkey_response.get_signing_pubkey()
    assert bytes.fromhex(pubkey) == pubkey_response.get_encryption_pubkey()


def test_uma_invoice_signature() -> None:
    private_key = generate_key()
    pubkey_response = _create_pubkey_response(private_key, private_key)

    invoice = create_uma_invoice(
        receiver_uma="$alice@vasp.com",
        receiving_currency_amount=1000,
        receiving_currency=InvoiceCurrency(
            code="USD",
            name="US Dollar",
            symbol="$",
            decimals=2,
        ),
        expiration=datetime.fromtimestamp(1, timezone.utc),
        callback="https://vasp.com/api/lnurl/invoice",
        is_subject_to_travel_rule=True,
        signing_private_key=private_key.secret,
    )

    assert verify_uma_invoice_signature(invoice, pubkey_response) is None
    assert invoice.signature is not None


def test_settlement_options_in_lnurlp_response() -> None:
    from uma.protocol.settlement import SettlementAsset, SettlementOption

    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_address = "bob@vasp2.com"
    lnurlp_request_url = create_uma_lnurlp_request_url(
        signing_private_key=sender_private_key.secret,
        receiver_address=receiver_address,
        sender_vasp_domain="vasp1.com",
        is_subject_to_travel_rule=True,
    )
    lnurlp_request = parse_lnurlp_request(lnurlp_request_url)
    settlement_options = [
        SettlementOption(
            settlement_layer="ln",
            assets=[
                SettlementAsset(
                    identifier="BTC",
                    multipliers={
                        "USD": 34150.0,
                        "PHP": 5678.0,
                    },
                )
            ],
        ),
        SettlementOption(
            settlement_layer="spark",
            assets=[
                SettlementAsset(
                    identifier="btkn1...",
                    multipliers={
                        "USD": 100.0,
                    },
                )
            ],
        ),
    ]
    metadata = _create_metadata()
    callback = "https://vasp2.com/api/lnurl/payreq/$bob"
    min_sendable_sats = 1
    max_sendable_sats = 10_000_000
    payer_data_options = create_counterparty_data_options(
        {"name": False, "email": False}
    )
    currencies = [
        Currency(
            code="USD",
            name="US Dollar",
            symbol="$",
            millisatoshi_per_unit=34_150,
            max_sendable=max_sendable_sats,
            min_sendable=min_sendable_sats,
            decimals=2,
        ),
        Currency(
            code="PHP",
            name="Philippine Peso",
            symbol="₱",
            millisatoshi_per_unit=5678,
            max_sendable=max_sendable_sats,
            min_sendable=min_sendable_sats,
            decimals=2,
        ),
    ]

    response = create_uma_lnurlp_response(
        request=lnurlp_request,
        signing_private_key=receiver_private_key.secret,
        requires_travel_rule_info=True,
        callback=callback,
        encoded_metadata=metadata,
        min_sendable_sats=min_sendable_sats,
        max_sendable_sats=max_sendable_sats,
        payer_data_options=payer_data_options,
        currency_options=currencies,
        receiver_kyc_status=KycStatus.VERIFIED,
        settlement_options=settlement_options,
    )

    assert response.settlement_options is not None
    settlement_options = response.settlement_options
    assert len(settlement_options) == 2
    assert settlement_options[0].settlement_layer == "ln"
    assert settlement_options[0].assets[0].identifier == "BTC"
    assert settlement_options[0].assets[0].multipliers["USD"] == 34150.0
    assert settlement_options[0].assets[0].multipliers["PHP"] == 5678.0
    assert settlement_options[1].settlement_layer == "spark"
    assert settlement_options[1].assets[0].identifier == "btkn1..."
    assert settlement_options[1].assets[0].multipliers["USD"] == 100.0

    response_json = response.to_json()
    parsed_response = parse_lnurlp_response(response_json)
    assert parsed_response == response


def test_settlement_fields_in_pay_request() -> None:
    currency_code = "USD"
    amount = 100
    payer_identifier = "$alice@vasp.com"

    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=amount,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name="Alice",
        payer_email=None,
        payer_compliance=None,
        settlement_info=SettlementInfo(
            layer="ln",
            asset_identifier="BTC",
        ),
    )

    assert pay_request.settlement_info is not None
    settlement_info = pay_request.settlement_info
    assert settlement_info.layer == "ln"
    assert settlement_info.asset_identifier == "BTC"

    payreq_json = json.loads(pay_request.to_json())
    assert payreq_json.get("settlement") is not None
    assert payreq_json["settlement"]["layer"] == "ln"
    assert payreq_json["settlement"]["assetIdentifier"] == "BTC"

    deserialized_payreq = parse_pay_request(json.dumps(payreq_json))
    assert deserialized_payreq.settlement_info is not None
    settlement_info = deserialized_payreq.settlement_info
    assert settlement_info.layer == "ln"
    assert settlement_info.asset_identifier == "BTC"


def test_create_pay_req_response_for_settlement_layer() -> None:
    """Test the settlement-layer-agnostic pay req response function"""
    currency_code = "USD"
    payer_identifier = "$alice@vasp.com"
    payee_identifier = "$bob@vasp.com"
    sender_private_key = generate_key()
    receiver_private_key = generate_key()
    receiver_pubkey_response = _create_pubkey_response(
        receiver_private_key, receiver_private_key
    )
    payer_kyc_status = KycStatus.VERIFIED
    sender_utxo_callback = "/sender_api/lnurl/utxocallback?txid=1234"
    pay_request = create_pay_request(
        receiving_currency_code=currency_code,
        is_amount_in_receiving_currency=True,
        amount=100,
        payer_identifier=payer_identifier,
        uma_major_version=1,
        payer_name="Alice",
        payer_email=None,
        payer_compliance=create_compliance_payer_data(
            signing_private_key=sender_private_key.secret,
            receiver_encryption_pubkey=receiver_pubkey_response.get_encryption_pubkey(),
            payer_identifier=payer_identifier,
            travel_rule_info=None,
            payer_node_pubkey="dummy_node_key",
            payer_kyc_status=payer_kyc_status,
            payer_utxos=["abcdef12345"],
            utxo_callback=sender_utxo_callback,
        ),
        settlement_info=SettlementInfo(
            layer="spark",
            asset_identifier="btkn1...",
        ),
    )

    response = create_pay_req_response_for_settlement_layer(
        request=pay_request,
        invoice_creator=DummyUmaInvoiceCreator(),
        metadata='[{"text/plain":"Pay to Bob"}]',
        receiving_currency_code=currency_code,
        receiving_currency_decimals=2,
        multiplier=100.0,
        receiver_fee=10,
        callback_url="https://vasp.com/callback",
        payee_identifier=payee_identifier,
        signing_private_key=receiver_private_key.secret,
    )

    assert response is not None
    assert response.encoded_invoice is not None
    assert response.payment_info is not None
    payment_info = response.payment_info
    assert payment_info.currency_code == currency_code
    assert payment_info.decimals == 2
    assert payment_info.multiplier == 100.0
    assert payment_info.exchange_fees == 10
    assert response.payee_data is not None
    assert (
        response.payee_data.get(CounterpartyDataKeys.IDENTIFIER.value)
        == payee_identifier
    )


class TestAsyncPublicKeyCache(IAsyncPublicKeyCache):
    def __init__(self) -> None:
        self._cache = InMemoryPublicKeyCache()

    async def gen_fetch_public_key_for_vasp(
        self, vasp_domain: str
    ) -> Optional[PubkeyResponse]:
        return self._cache.fetch_public_key_for_vasp(vasp_domain)

    async def gen_add_public_key_for_vasp(
        self, vasp_domain: str, public_key: PubkeyResponse
    ) -> None:
        self._cache.add_public_key_for_vasp(vasp_domain, public_key)

    async def gen_remove_public_key_for_vasp(self, vasp_domain: str) -> None:
        self._cache.remove_public_key_for_vasp(vasp_domain)

    async def gen_clear(self) -> None:
        self._cache.clear()


def _uma_payreq_json(**compliance_overrides: object) -> str:
    compliance = {
        "utxos": [],
        "kycStatus": "VERIFIED",
        "signature": "sig",
        "signatureNonce": "1",
        "signatureTimestamp": 1700000000,
        "utxoCallback": "https://example.com/utxo",
        **compliance_overrides,
    }
    return json.dumps(
        {
            "amount": "1000.USD",
            "convert": "USD",
            "payerData": {"identifier": "$alice@vasp1.com", "compliance": compliance},
        }
    )


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        json.dumps({"amount": "abc.USD", "convert": "USD"}),
        json.dumps({"amount": "1.2.3", "convert": "USD"}),
        _uma_payreq_json(kycStatus="TRUSTMETOTALLY"),
        _uma_payreq_json(kycStatus=5),
        _uma_payreq_json(kycStatus=["VERIFIED"]),
        _uma_payreq_json(signatureTimestamp="abc"),
        _uma_payreq_json(signatureTimestamp=1.5),
        _uma_payreq_json(signatureTimestamp=True),
    ],
)
def test_parse_pay_request_rejects_malformed_payload(payload: str) -> None:
    with pytest.raises(InvalidRequestException) as ex:
        parse_pay_request(payload)
    assert ex.value.error_code == ErrorCode.PARSE_PAYREQ_REQUEST_ERROR


def test_parse_pay_request_accepts_valid_compliance() -> None:
    pay_request = parse_pay_request(_uma_payreq_json())
    compliance = compliance_from_payer_data(none_throws(pay_request.payer_data))
    assert none_throws(compliance).kyc_status == KycStatus.VERIFIED


def test_parse_pay_request_reason_does_not_leak_exception_text() -> None:
    with pytest.raises(InvalidRequestException) as ex:
        parse_pay_request(_uma_payreq_json(signatureNonce=["1"]))
    assert ex.value.reason == "Error parsing pay request."


def test_parse_pay_request_leaves_missing_timestamp_to_caller() -> None:
    payload = json.loads(_uma_payreq_json())
    del payload["payerData"]["compliance"]["signatureTimestamp"]
    pay_request = parse_pay_request(json.dumps(payload))
    compliance = compliance_from_payer_data(none_throws(pay_request.payer_data))
    assert none_throws(compliance).signature_timestamp is None
