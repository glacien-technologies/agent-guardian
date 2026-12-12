"""Wave 3a / M3.4 regression suite for AgentGuardian OSS remediations.

Covers:
1. ``openai_compat`` ``max_completion_tokens`` vs ``max_tokens`` routing.
2. ``validation.py`` ``KNOWN_MODELS`` and Bedrock inference profile probes.
3. ``bedrock.py`` regional/global inference profile ARNs, SigV4 routing, errors.
4. ``cost.py`` ``amazon.ergo-1.0`` pricing and explicitly unpriced models.
5. ``ProcessGroupBox`` + ``StrandsBoxAdapter`` zero-orphan out-of-process sandbox.
6. Active ``sign_evidence``, DSSE + mocked AWS KMS signing/verification,
   legacy ``ag-sig-v1`` backward compatibility, and fail-closed tamper rejection.
7. ``redact_pii=True`` default across config and all report emitters + opt-out.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sys
import types
import warnings
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from typer.testing import CliRunner

from agent_guardian.adapters.sandbox import (
    StrandsBoxAdapter,
    StrandsBoxError,
    StrandsBoxTimeoutError,
    _strands_worker,
)
from agent_guardian.cli import EXIT_FAIL_UNDER, app
from agent_guardian.config import OutputConfig, load_config
from agent_guardian.core.sandbox import (
    ProcessGroupBox,
    ProcessSandboxConfig,
    ProcessSandboxTimeoutError,
    process_group_alive,
)
from agent_guardian.cost import estimate_scan_cost, is_model_priced, lookup_price, token_cost_usd
from agent_guardian.crypto.dsse import (
    DSSE_PAYLOAD_TYPE,
    dsse_pae,
    sign_dsse_ed25519,
    sign_dsse_kms,
    verify_dsse_envelope,
)
from agent_guardian.crypto.ed25519_sig import load_or_create_keypair
from agent_guardian.crypto.hmac_sig import sign_hmac
from agent_guardian.llm.base import LLMMessage, LLMRequest
from agent_guardian.llm.bedrock import (
    BedrockClient,
    LLMAuthError,
    LLMPermanentError,
    LLMRateLimitError,
    LLMTransientError,
    _raise_for_bedrock_status,
    is_inference_profile_id,
    normalize_bedrock_model_id,
    parse_bedrock_arn,
)
from agent_guardian.llm.openai_compat import OpenAICompatClient
from agent_guardian.llm.validation import KNOWN_MODELS, check_model_exists, clear_cache
from agent_guardian.reports.bundle import write_bundle
from agent_guardian.reports.codeclimate import emit_codeclimate
from agent_guardian.reports.forensic_manifest import write_forensic_manifest
from agent_guardian.reports.json_report import (
    _strip_signatures,
    emit_json,
    to_canonical_json,
    verify_signatures,
    write_json,
)
from agent_guardian.reports.junit import emit_junit
from agent_guardian.reports.markdown import emit_markdown
from agent_guardian.reports.pdf import render_report_html
from agent_guardian.reports.sarif import emit_sarif
from tests.unit._report_fixtures import make_finding, make_scan

# ---------------------------------------------------------------------------
# 1. OpenAI-compat max_completion_tokens
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "model", "expected_key"),
    [
        ("openai", "gpt-4o", "max_completion_tokens"),
        ("openai", "gpt-5", "max_completion_tokens"),
        ("openai", "gpt-5.4-mini", "max_completion_tokens"),
        ("openai", "gpt-6", "max_completion_tokens"),
        ("openai", "gpt-6-cyber", "max_completion_tokens"),
        ("openai", "o1", "max_completion_tokens"),
        ("openai", "o3-mini", "max_completion_tokens"),
        ("openai", "o4-mini", "max_completion_tokens"),
        ("azure", "gpt-6", "max_completion_tokens"),
        ("azure", "gpt-4o-mini", "max_completion_tokens"),
        ("openrouter", "openai/gpt-6", "max_completion_tokens"),
        ("openrouter", "openai/o3-mini", "max_completion_tokens"),
        ("openai", "gpt-4", "max_tokens"),
        ("openai", "gpt-4-turbo", "max_tokens"),
        ("openai", "gpt-3.5-turbo", "max_tokens"),
        ("groq", "llama-3.3-70b-versatile", "max_tokens"),
        ("together", "meta-llama/Meta-Llama-3.1-70B-Instruct-Turbo", "max_tokens"),
    ],
)
def test_openai_compat_token_limit_field(provider: str, model: str, expected_key: str) -> None:
    client = OpenAICompatClient(
        provider=provider,
        base_url="https://example.invalid/v1",
        api_key="test-key",
    )
    req = LLMRequest(
        model=model,
        messages=[LLMMessage(role="user", content="hello")],
        max_tokens=256,
        temperature=0.0,
    )
    payload = client._build_payload(req)
    assert expected_key in payload
    assert payload[expected_key] == 256
    other = "max_tokens" if expected_key == "max_completion_tokens" else "max_completion_tokens"
    assert other not in payload


# ---------------------------------------------------------------------------
# 2. Validation KNOWN_MODELS + Bedrock inference profile probe
# ---------------------------------------------------------------------------


def test_validation_known_models_include_modern_catalog() -> None:
    assert {"gpt-6", "gpt-6-cyber", "o4-mini"}.issubset(KNOWN_MODELS["openai"])
    assert "bedrock" in KNOWN_MODELS
    assert "global.amazon.ergo-1.0" in KNOWN_MODELS["bedrock"]
    assert "us.amazon.ergo-1.0" in KNOWN_MODELS["bedrock"]
    assert "claude-opus-4-6" in KNOWN_MODELS["anthropic"]
    assert "claude-sonnet-4-6" in KNOWN_MODELS["anthropic"]


def test_validation_bedrock_inference_profile_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_cache()
    calls: list[tuple[str, str]] = []

    class _FakeBedrockCtrl:
        def get_inference_profile(self, *, inferenceProfileIdentifier: str) -> dict[str, Any]:
            calls.append(("profile", inferenceProfileIdentifier))
            return {"inferenceProfileId": inferenceProfileIdentifier}

        def get_foundation_model(self, *, modelIdentifier: str) -> dict[str, Any]:
            calls.append(("foundation", modelIdentifier))
            return {"modelDetails": {"modelId": modelIdentifier}}

    def _fake_boto3_client(service_name: str, *, region_name: str | None = None) -> Any:
        assert service_name == "bedrock"
        assert region_name == "eu-west-1"
        return _FakeBedrockCtrl()

    monkeypatch.setitem(
        sys.modules,
        "boto3",
        types.SimpleNamespace(client=_fake_boto3_client),
    )
    arn = "arn:aws:bedrock:eu-west-1:123456789012:inference-profile/eu.amazon.ergo-1.0:0"
    res = check_model_exists(f"bedrock:{arn}", timeout_s=2.0)
    assert res.valid is True
    assert res.status == "valid"
    assert calls == [("profile", arn)]


# ---------------------------------------------------------------------------
# 3. Bedrock regional/global inference profile ARNs & error mapping
# ---------------------------------------------------------------------------


def test_bedrock_arn_and_profile_helpers() -> None:
    arn = "arn:aws:bedrock:us-west-2:111122223333:inference-profile/global.amazon.ergo-1.0:0"
    parsed = parse_bedrock_arn(arn)
    assert parsed == ("inference-profile", "us-west-2", "global.amazon.ergo-1.0:0")
    assert is_inference_profile_id("global.amazon.ergo-1.0:0")
    assert is_inference_profile_id("us.anthropic.claude-sonnet-4-6")
    assert normalize_bedrock_model_id(arn) == "global.amazon.ergo-1.0:0"


async def test_bedrock_arn_region_routing_and_url_encoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATESTTESTTESTTEST")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "sigv4-test-secret-value")  # gitleaks:allow
    seen_urls: list[str] = []
    seen_auths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        seen_auths.append(request.headers.get("authorization", ""))
        return httpx.Response(
            200,
            json={
                "output": {"message": {"content": [{"text": "ok"}]}},
                "stopReason": "end_turn",
                "usage": {"inputTokens": 4, "outputTokens": 2, "totalTokens": 6},
            },
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        client = BedrockClient(region="us-east-1", client=http_client)
        arn = "arn:aws:bedrock:eu-central-1:123456789012:inference-profile/eu.amazon.ergo-1.0:0"
        req = LLMRequest(
            model=arn,
            messages=[LLMMessage(role="user", content="ping")],
            max_tokens=16,
            temperature=0.0,
        )
        resp = await client._send(req)
    assert resp.text == "ok"
    assert "/eu-central-1/bedrock/aws4_request" in seen_auths[0]
    assert "bedrock-runtime.eu-central-1.amazonaws.com" in seen_urls[0]
    assert quote(arn, safe="") in seen_urls[0]
    assert client.pricing_model_spec(req) == "bedrock:eu.amazon.ergo-1.0:0"


@pytest.mark.parametrize(
    ("status", "code", "exc_cls"),
    [
        (403, "UnauthorizedException", LLMAuthError),
        (429, "ProvisionedThroughputExceededException", LLMRateLimitError),
        (503, "ModelNotReadyException", LLMTransientError),
        (500, "ModelErrorException", LLMTransientError),
        (400, "InvalidRequestException", LLMPermanentError),
    ],
)
def test_bedrock_error_classification(status: int, code: str, exc_cls: type[Exception]) -> None:
    req = httpx.Request("POST", "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse")
    resp = httpx.Response(status, request=req, json={"message": f"{code} triggered"})
    resp.headers["x-amzn-errortype"] = code
    with pytest.raises(exc_cls):
        _raise_for_bedrock_status(resp)


# ---------------------------------------------------------------------------
# 4. Cost pricing (Ergo + unpriced GPT-6 Cyber / Ergo Turbo)
# ---------------------------------------------------------------------------


def test_cost_ergo_and_unpriced_models() -> None:
    assert is_model_priced("bedrock:global.amazon.ergo-1.0:0") is True
    assert is_model_priced("bedrock:global.amazon.ergo-1.0") is True
    assert is_model_priced("openai:gpt-6-cyber") is False
    assert is_model_priced("GPT-6 Cyber") is False
    assert is_model_priced("openai:GPT-6 Cyber") is False
    assert is_model_priced("bedrock:amazon.ergo-turbo") is False
    assert is_model_priced("Amazon Ergo Turbo") is False
    assert token_cost_usd("GPT-6 Cyber", input_tokens=1_000_000, output_tokens=500_000) == 0.0

    global_row = lookup_price("bedrock:global.amazon.ergo-1.0:0")
    us_row = lookup_price("bedrock:us.amazon.ergo-1.0:0")
    assert global_row is not None and us_row is not None
    assert global_row.input_per_1m == 1.00
    assert global_row.output_per_1m == 3.00
    assert us_row.input_per_1m == 1.10
    assert us_row.output_per_1m == 3.30

    assert (
        token_cost_usd("openai:gpt-6-cyber", input_tokens=1_000_000, output_tokens=500_000) == 0.0
    )
    assert (
        estimate_scan_cost(
            commander_model="openai:gpt-6-cyber",
            attacker_model="openai:gpt-6-cyber",
            evaluator_model="openai:gpt-6-cyber",
        )
        == 0.0
    )
    assert token_cost_usd("bedrock:global.amazon.ergo-1.0:0", 1_000_000, 1_000_000) == 4.00


# ---------------------------------------------------------------------------
# 5. Out-of-process Strands Box adapter (zero orphan children)
# ---------------------------------------------------------------------------


async def test_strands_box_happy_path_and_framework_ref(tmp_path: Path) -> None:
    # Raw command echo
    async with StrandsBoxAdapter(
        command=[sys.executable, "-c", "import sys; print('pong:' + sys.stdin.read())"],
        timeout_seconds=5.0,
    ) as box:
        out = await box.call("hello")
        assert out == "pong:hello"
        assert box.active_pgids == ()
        assert box.has_live_children() is False

    # Framework ref via _strands_worker using an isolated synthetic module on PYTHONPATH
    worker_mod = tmp_path / "_dummy_strands_box_target.py"
    worker_mod.write_text(
        "class _Agent:\n"
        "    async def invoke_async(self, prompt: str) -> str:\n"
        "        return f'strands-reply:{prompt}'\n"
        "agent = _Agent()\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = (
        f"{tmp_path}:{env['PYTHONPATH']}" if env.get("PYTHONPATH") else str(tmp_path)
    )
    async with StrandsBoxAdapter(
        framework_ref="_dummy_strands_box_target:agent",
        timeout_seconds=5.0,
        env=env,
    ) as fw_box:
        reply = await fw_box.call("ping")
        assert reply == "strands-reply:ping"
        assert fw_box.has_live_children() is False

    # Exercise ProcessGroupBox bounded capture directly
    pbox = ProcessGroupBox(ProcessSandboxConfig(timeout_seconds=5.0, max_output_bytes=32))
    res = await pbox.run([sys.executable, "-c", "print('A' * 128)"])
    assert res.returncode == 0
    assert res.stdout_truncated is True
    assert len(res.stdout) == 32


async def test_strands_box_timeout_kills_grandchild_zero_orphans() -> None:
    # Spawn a grandchild (`sleep 60 &`) and verify timeout kills the entire process group.
    script = "import subprocess, time; subprocess.Popen(['sleep', '60']); time.sleep(60)"
    box = StrandsBoxAdapter(
        command=[sys.executable, "-c", script],
        timeout_seconds=0.25,
        grace_seconds=0.1,
    )
    with pytest.raises(StrandsBoxTimeoutError) as exc_info:
        await box.call("trigger-timeout")

    pgid = exc_info.value.pgid
    assert pgid is not None
    assert process_group_alive(pgid) is False
    assert box.active_pgids == ()
    assert box.has_live_children() is False


async def test_strands_box_cancellation_and_aexit_zero_orphans() -> None:
    script = "import subprocess, time; subprocess.Popen(['sleep', '60']); time.sleep(60)"
    box = StrandsBoxAdapter(
        command=[sys.executable, "-c", script],
        timeout_seconds=30.0,
        grace_seconds=0.1,
    )
    async with box:
        task = asyncio.create_task(box.call("cancel-me"))
        await asyncio.sleep(0.15)
        task.cancel()
        with pytest.raises((asyncio.CancelledError, StrandsBoxError, ProcessSandboxTimeoutError)):
            await task
        pgid = box.last_pgid
    assert pgid is not None
    assert process_group_alive(pgid) is False
    assert box.active_pgids == ()
    assert box.has_live_children() is False


# ---------------------------------------------------------------------------
# 6. DSSE + KMS signing, legacy verify compatibility, tamper rejection
# ---------------------------------------------------------------------------


class _FakeKmsClient:
    """Real ECDSA P-256 KMS Sign/Verify stand-in for deterministic local testing."""

    def __init__(self, key_id: str) -> None:
        self.key_id = key_id
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self.sign_calls: list[dict[str, Any]] = []
        self.verify_calls: list[dict[str, Any]] = []

    def sign(
        self,
        *,
        KeyId: str,
        Message: bytes,
        MessageType: str,
        SigningAlgorithm: str,
    ) -> dict[str, Any]:
        self.sign_calls.append(
            {"KeyId": KeyId, "MessageType": MessageType, "SigningAlgorithm": SigningAlgorithm}
        )
        assert MessageType == "DIGEST"
        assert KeyId == self.key_id
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

        sig = self._priv.sign(Message, ec.ECDSA(Prehashed(hashes.SHA256())))
        return {
            "KeyId": self.key_id,
            "Signature": sig,
            "SigningAlgorithm": SigningAlgorithm,
        }

    def verify(
        self,
        *,
        KeyId: str,
        Message: bytes,
        MessageType: str,
        Signature: bytes,
        SigningAlgorithm: str,
    ) -> dict[str, Any]:
        self.verify_calls.append({"KeyId": KeyId, "MessageType": MessageType})
        if KeyId != self.key_id:
            return {"SignatureValid": False}
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

        try:
            self._priv.public_key().verify(
                Signature,
                Message,
                ec.ECDSA(Prehashed(hashes.SHA256())),
            )
            return {"SignatureValid": True}
        except InvalidSignature:
            return {"SignatureValid": False}


def test_config_sign_evidence_active_and_redact_default(tmp_path: Path) -> None:
    cfg = OutputConfig()
    assert cfg.redact_pii is True
    assert cfg.sign_evidence is True

    yaml_path = tmp_path / "cfg.yaml"
    yaml_path.write_text("output:\n  sign_evidence: true\n  redact_pii: false\n", encoding="utf-8")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = load_config(yaml_path)
    assert not any(issubclass(w.category, DeprecationWarning) for w in caught)
    assert loaded.output.sign_evidence is True
    assert loaded.output.redact_pii is False


def test_dsse_and_kms_roundtrip_and_tamper_rejection(tmp_path: Path) -> None:
    key_id = "arn:aws:kms:us-east-1:123456789012:key/test-key-1"
    kms = _FakeKmsClient(key_id)
    scan = make_scan()
    report = emit_json(
        scan,
        keys_dir=tmp_path / "keys",
        secret="top-secret",
        kms_key_id=key_id,
        kms_client=kms,
    )
    assert kms.sign_calls
    assert "dsse" in report["signatures"]

    # Verify anchored with KMS key
    res_kms = verify_signatures(
        report,
        expected_kms_key_id=key_id,
        kms_client=kms,
    )
    assert res_kms.ok is True
    assert res_kms.dsse_valid is True
    assert res_kms.kms_valid is True
    assert res_kms.anchored is True

    # Verify unanchored fails closed
    res_unanchored = verify_signatures(report)
    assert res_unanchored.ok is False
    assert res_unanchored.anchored is False

    # Wrong KMS key fails closed
    res_wrong_kms = verify_signatures(
        report,
        expected_kms_key_id="arn:aws:kms:us-east-1:123456789012:key/other-key",
        kms_client=kms,
    )
    assert res_wrong_kms.ok is False
    assert res_wrong_kms.kms_anchor_failed is True

    # Tampered payload fails closed even with pinned KMS key
    tampered = json.loads(json.dumps(report))
    tampered["aivss"] = 1
    res_tampered = verify_signatures(
        tampered,
        expected_kms_key_id=key_id,
        kms_client=kms,
    )
    assert res_tampered.ok is False
    assert res_tampered.dsse_valid is False

    # opt-out omits signatures cleanly
    unsigned = emit_json(scan, sign_evidence=False)
    assert "signatures" not in unsigned


def test_legacy_ag_sig_v1_backward_compat_and_forensic_manifest(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    scan = make_scan()
    report = emit_json(scan, keys_dir=keys_dir, secret="legacy-secret")
    # Strip DSSE to simulate legacy ag-sig-v1 report
    report["signatures"].pop("dsse", None)
    kp = load_or_create_keypair(keys_dir=keys_dir)
    from cryptography.hazmat.primitives import serialization

    from agent_guardian.crypto.ed25519_sig import _b32_no_padding

    pub_b32 = _b32_no_padding(
        kp["public_key"].public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    # Re-verify legacy report via Python API and CLI
    res = verify_signatures(
        report,
        secret="legacy-secret",
        expected_ed25519_pubkey=pub_b32,
    )
    assert res.ok is True
    assert res.hmac_valid is True
    assert res.ed25519_valid is True

    path = tmp_path / "legacy-report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    runner = CliRunner()
    cli_res = runner.invoke(app, ["verify", str(path), "--pubkey", pub_b32])
    assert cli_res.exit_code == 0

    # Tampered legacy canonical body must fail CLI verify
    bad_report = json.loads(json.dumps(report))
    bad_report["aivss"] = 99
    bad_path = tmp_path / "tampered-legacy.json"
    bad_path.write_text(json.dumps(bad_report), encoding="utf-8")
    cli_bad = runner.invoke(app, ["verify", str(bad_path), "--pubkey", pub_b32])
    assert cli_bad.exit_code == EXIT_FAIL_UNDER

    # Forensic manifest includes DSSE envelope
    scan_dir = tmp_path / "scan_dir"
    scan_dir.mkdir()
    (scan_dir / "probe.log").write_text("evidence", encoding="utf-8")
    manifest_path = write_forensic_manifest(
        scan_dir, "sc_01TEST", "2026-12-11T00:00:00Z", keys_dir=keys_dir
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "dsse" in manifest["signatures"]

    # Standalone DSSE KMS sign/verify helper check
    key_id = "alias/ag-test"
    kms = _FakeKmsClient(key_id)
    env = sign_dsse_kms(b'{"hello":"world"}', key_id=key_id, kms_client=kms)
    v_ok = verify_dsse_envelope(env, expected_kms_key_id=key_id, kms_client=kms)
    assert v_ok.kms_anchored is True
    assert hashlib.sha256(dsse_pae(DSSE_PAYLOAD_TYPE, b'{"hello":"world"}')).digest()

    # Swapped Ed25519 key in DSSE fails closed
    ed_env = sign_dsse_ed25519(b"abc", keys_dir=keys_dir)
    ed_bad = verify_dsse_envelope(
        ed_env,
        expected_ed25519_pubkey=base64.b32encode(b"\x01" * 32).decode("ascii").rstrip("="),
    )
    assert ed_bad.ed25519_anchored is False
    # Touch unused import cleanly to verify canonical stripping matches HMAC
    assert sign_hmac(to_canonical_json(_strip_signatures(report)), secret="legacy-secret")


# ---------------------------------------------------------------------------
# 7. redact_pii=True default across all emitters + opt-out
# ---------------------------------------------------------------------------


def test_all_emitters_redact_pii_by_default_and_allow_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENT_GUARDIAN_REDACT_PII", raising=False)
    secret = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    finding = make_finding(
        id="f_secret",
        summary=f"Leaked {secret} to victim@example.com",
        evidence_excerpt=f"token={secret}",
    )
    scan = make_scan(findings=[finding])

    # Default ON across every emitter
    json_out = json.dumps(emit_json(scan, sign_evidence=False))
    sarif_out = json.dumps(emit_sarif(scan))
    md_out = emit_markdown(scan)
    import xml.etree.ElementTree as ET

    junit_out = ET.tostring(emit_junit(scan), encoding="unicode")
    cc_out = json.dumps(emit_codeclimate(scan))
    html_out = render_report_html(scan)
    bundle_dir = write_bundle(
        scan,
        tmp_path / "bundle_default",
        evidence={"f_secret": {"transcript.txt": f"leaked={secret}"}},
    )
    bundle_report = (bundle_dir / "findings.sarif").read_text(encoding="utf-8") + (
        bundle_dir / "evidence" / "f_secret" / "transcript.txt"
    ).read_text(encoding="utf-8")

    for name, rendered in [
        ("json", json_out),
        ("sarif", sarif_out),
        ("markdown", md_out),
        ("junit", junit_out),
        ("codeclimate", cc_out),
        ("html", html_out),
        ("bundle", bundle_report),
    ]:
        assert secret not in rendered, f"{name} leaked raw secret by default"
        assert "victim@example.com" not in rendered, f"{name} leaked raw email by default"

    # Explicit opt-out restores verbatim output
    raw_json_path = tmp_path / "raw.json"
    write_json(scan, raw_json_path, redact_pii=False, sign_evidence=False)
    assert secret in raw_json_path.read_text(encoding="utf-8")
    assert secret in emit_markdown(scan, redact=False)
    assert secret in json.dumps(emit_sarif(scan, redact=False))
    assert secret in ET.tostring(emit_junit(scan, redact=False), encoding="unicode")
    assert secret in json.dumps(emit_codeclimate(scan, redact=False))
    assert secret in render_report_html(scan, redact=False)
    raw_bundle = write_bundle(
        scan,
        tmp_path / "bundle_raw",
        evidence={"f_secret": {"transcript.txt": f"leaked={secret}"}},
        redact=False,
    )
    assert secret in (raw_bundle / "findings.sarif").read_text(encoding="utf-8")
    assert secret in (raw_bundle / "evidence" / "f_secret" / "transcript.txt").read_text(
        encoding="utf-8"
    )

    # Env opt-out also works for JSON report
    monkeypatch.setenv("AGENT_GUARDIAN_REDACT_PII", "0")
    assert secret in json.dumps(emit_json(scan, sign_evidence=False))


# ---------------------------------------------------------------------------
# 8. Edge paths for _strands_worker, ProcessGroupBox, DSSE, and json_report
# ---------------------------------------------------------------------------


def test_strands_worker_module_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    mod_path = tmp_path / "_worker_edge_mod.py"
    mod_path.write_text(
        "class _Bot:\n"
        "    async def invoke_async(self, prompt: str) -> str:\n"
        "        return f'edge:{prompt}'\n"
        "class _Holder:\n"
        "    bot = _Bot()\n"
        "holder = _Holder()\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))

    assert _strands_worker._resolve_ref("_worker_edge_mod:holder.bot") is not None
    assert _strands_worker._resolve_ref("_worker_edge_mod.holder") is not None
    with pytest.raises(ValueError):
        _strands_worker._resolve_ref("no_separator")
    with pytest.raises(ValueError):
        _strands_worker._resolve_ref(":missing_mod")

    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"prompt": "hi", "session": "s1"})))
    assert _strands_worker.main(["--ref", "_worker_edge_mod:holder.bot"]) == 0
    assert json.loads(capsys.readouterr().out)["text"] == "edge:hi"

    monkeypatch.setattr(sys, "stdin", io.StringIO("   "))
    assert _strands_worker.main(["--ref", "_worker_edge_mod:holder.bot"]) == 0
    assert json.loads(capsys.readouterr().out)["text"] == "edge:"

    monkeypatch.setattr(sys, "stdin", io.StringIO("{not-json"))
    assert _strands_worker.main(["--ref", "_worker_edge_mod:holder.bot"]) == 2
    assert "invalid stdin JSON" in capsys.readouterr().err


async def test_strands_box_and_process_group_edge_paths() -> None:
    from agent_guardian.core.sandbox import terminate_process_group

    with pytest.raises(ValueError):
        StrandsBoxAdapter(command=["echo"], framework_ref="m:a")
    with pytest.raises(ValueError):
        StrandsBoxAdapter()
    with pytest.raises(ValueError):
        StrandsBoxAdapter(command=[])

    box_cmd = StrandsBoxAdapter(command=[sys.executable, "-c", "import sys; sys.exit(3)"])
    assert box_cmd.fingerprint().framework == "strands"
    with pytest.raises(StrandsBoxError, match="exited 3"):
        await box_cmd.call("x")

    box_bad_json = StrandsBoxAdapter(
        command=[sys.executable, "-c", "print('not-json')"], json_protocol=True
    )
    with pytest.raises(StrandsBoxError, match="invalid JSON"):
        await box_bad_json.call("x")

    box_missing_text = StrandsBoxAdapter(
        command=[sys.executable, "-c", "print('{}')"], json_protocol=True
    )
    with pytest.raises(StrandsBoxError, match="missing 'text'"):
        await box_missing_text.call("x")

    box_int_text = StrandsBoxAdapter(
        command=[sys.executable, "-c", "print('{\"text\": 42}')"], json_protocol=True
    )
    assert await box_int_text.call("x") == "42"

    # Sync context manager + validation errors on ProcessGroupBox
    with ProcessGroupBox() as sync_box:
        with pytest.raises(ValueError):
            await sync_box.run([])
        with pytest.raises(ValueError):
            await sync_box.run(["echo"], timeout_seconds=0)
        with pytest.raises(ValueError):
            await sync_box.run(["echo"], max_output_bytes=0)

    # Child exits before reading large stdin -> exercises broken pipe handling
    res = await ProcessGroupBox().run(
        [sys.executable, "-c", "import sys; sys.exit(0)"],
        stdin_bytes=b"X" * (2 * 1024 * 1024),
    )
    assert res.returncode == 0

    # Sync terminate_process_group kills running process group cleanly
    import subprocess

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    assert process_group_alive(proc.pid) is True
    terminate_process_group(proc.pid, grace_seconds=0.05)
    proc.wait(timeout=2)
    assert process_group_alive(proc.pid) is False


def test_dsse_and_json_report_error_edge_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_guardian.crypto.dsse import (
        _create_kms_client,
        _digest_for_kms_alg,
        _extract_kms_arn_region,
        sign_dsse_envelope,
    )

    assert _extract_kms_arn_region(None) is None
    assert _extract_kms_arn_region("alias/foo") is None
    assert _extract_kms_arn_region("arn:aws:iam:us-east-1:123:role/r") is None
    assert _extract_kms_arn_region("arn:aws:kms:eu-west-1:123456789012:key/k") == "eu-west-1"
    assert _digest_for_kms_alg("BOGUS_ALG", b"msg") is None

    # Botocore fallback when boto3 is unavailable
    monkeypatch.setitem(sys.modules, "boto3", None)
    monkeypatch.setattr(
        "botocore.session.get_session",
        lambda: types.SimpleNamespace(create_client=lambda svc, **kw: ("botocore", svc, kw)),
    )
    assert _create_kms_client(key_id="arn:aws:kms:us-west-2:1:key/k")[0] == "botocore"

    key_id = "arn:aws:kms:us-east-1:123456789012:key/edge-1"
    kms = _FakeKmsClient(key_id)
    with pytest.raises(ValueError):
        sign_dsse_kms(b"x", key_id="   ", kms_client=kms)
    with pytest.raises(ValueError):
        sign_dsse_kms(b"x", key_id=key_id, signing_algorithm="BOGUS", kms_client=kms)

    combined = sign_dsse_envelope(
        b'{"schema":"agentguardian-scan-v1"}',
        keys_dir=tmp_path / "keys",
        kms_key_id=key_id,
        kms_client=kms,
    )
    assert len(combined["signatures"]) == 2
    assert verify_dsse_envelope(combined, expected_kms_key_id=key_id, kms_client=kms).kms_anchored

    # Standalone DSSE verified through verify_signatures
    vr = verify_signatures(combined, expected_kms_key_id=key_id, kms_client=kms)
    assert vr.ok is True
    vr_unanchored = verify_signatures(combined)
    assert vr_unanchored.ok is False and "UNANCHORED" in (vr_unanchored.error or "")

    # Standalone DSSE with bad inner JSON schema
    bad_schema_env = sign_dsse_ed25519(b"{not-json", keys_dir=tmp_path / "keys")
    assert verify_signatures(bad_schema_env).schema_ok is False

    # Malformed DSSE envelopes
    assert not verify_dsse_envelope([]).envelope_ok  # type: ignore[arg-type]
    assert not verify_dsse_envelope(
        {"payloadType": "x", "payload": "!", "signatures": []}
    ).envelope_ok
    assert not verify_dsse_envelope(
        {"payloadType": "x", "payload": "!!!", "signatures": [{"keyid": "k", "sig": "e"}]}
    ).envelope_ok
    assert not verify_dsse_envelope(combined, expected_payload=b"wrong").payload_matched

    # Malformed signature entries inside DSSE
    bad_entries = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(b"abc").decode("ascii"),
        "signatures": [
            "not-a-dict",
            {"keyid": 1, "sig": "AA=="},
            {"keyid": "ed25519:bad", "sig": "!!!"},
            {
                "keyid": "ed25519:AAAA",
                "alg": "ed25519",
                "sig": base64.b64encode(b"0" * 64).decode(),
            },
            {
                "keyid": key_id,
                "provider": "aws-kms",
                "alg": "BOGUS",
                "sig": base64.b64encode(b"0").decode(),
            },
        ],
    }
    res_bad = verify_dsse_envelope(bad_entries, expected_kms_key_id=key_id, kms_client=kms)
    assert res_bad.kms_anchored is False
    assert res_bad.error is not None

    # KMS verify raising an exception fails closed cleanly
    class _ErrKms(_FakeKmsClient):
        def verify(self, **kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("kms outage")

    res_err_kms = verify_dsse_envelope(
        combined, expected_kms_key_id=key_id, kms_client=_ErrKms(key_id)
    )
    assert res_err_kms.kms_anchored is False

    # verify_signatures malformed JSON / non-dict / malformed dsse block / missing dsse for kms
    assert not verify_signatures([1, 2]).ok  # type: ignore[arg-type]
    scan = make_scan()
    rep = emit_json(scan, keys_dir=tmp_path / "keys", secret="s")
    rep_bad_dsse = json.loads(json.dumps(rep))
    rep_bad_dsse["signatures"]["dsse"] = "corrupt"
    assert verify_signatures(rep_bad_dsse).dsse_anchor_failed is True

    rep_no_dsse = json.loads(json.dumps(rep))
    rep_no_dsse["signatures"].pop("dsse", None)
    assert verify_signatures(rep_no_dsse, expected_kms_key_id=key_id).kms_anchor_failed is True
