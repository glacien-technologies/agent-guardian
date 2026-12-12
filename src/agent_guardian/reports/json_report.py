"""JSON report emitter — primary machine-readable format (PRD §10.1, M13).

Schema is ``agentguardian-scan-v1``. Reports are sorted-key and may include
HMAC-SHA256, Ed25519, and DSSE (Ed25519 + optional AWS KMS) signature blocks
under the ``signatures`` key. The signing input is the canonical JSON of the
payload *without* the ``signatures`` field so verifiers can reconstruct the
signed bytes.

PII / secret redaction is **on by default** (opt-out via ``redact_pii=False``
or ``AGENT_GUARDIAN_REDACT_PII=0``). When redaction is enabled every finding is
routed through the shared :func:`agent_guardian.core.redact.redact_finding`
helper, which scrubs ``summary``, ``description``, ``trigger_prompt``,
``transcript_ref`` and ``evidence`` of PII *and* credential shapes (OpenAI /
AWS / GitHub / Google keys, JWTs, bearer tokens, ``password=`` assignments)
using the regex fallback, with presidio layered on for richer PII when the
``[full]`` extra is installed. The same helper is used by the SARIF, JUnit,
Markdown and PDF emitters so every output surface scrubs identically — a
security scanner must never re-emit a captured secret.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from agent_guardian.core.coverage import compute_coverage_from_memory
from agent_guardian.core.redact import redact_finding
from agent_guardian.crypto.dsse import (
    DSSE_PAYLOAD_TYPE,
    KMS_SIGNING_ALGORITHM_DEFAULT,
    sign_dsse_envelope,
    verify_dsse_envelope,
)
from agent_guardian.crypto.ed25519_sig import (
    Ed25519SignatureBlock,
    sign_ed25519,
    verify_ed25519,
)
from agent_guardian.crypto.hmac_sig import (
    HmacSignatureBlock,
    sign_hmac,
    verify_hmac,
)
from agent_guardian.models.finding import Finding
from agent_guardian.models.scan import Scan
from agent_guardian.reports.canonical import to_canonical_json

__all__ = [
    "SCHEMA_VERSION",
    "VerifyResult",
    "emit_json",
    "sign_payload",
    "verify_signatures",
    "write_json",
]

SCHEMA_VERSION = "agentguardian-scan-v1"

_LOG = logging.getLogger(__name__)

# Opt-OUT PII redaction of report findings — on by default so shareable
# artifacts scrub PII + credential shapes automatically. Set
# ``AGENT_GUARDIAN_REDACT_PII=0`` (or pass ``redact_pii=False``) to opt out.
_REDACT_ENV = "AGENT_GUARDIAN_REDACT_PII"
_FALSY = {"0", "false", "no", "off"}


def _resolve_redact(redact_pii: bool | None) -> bool:
    """Resolve the effective redaction flag.

    An explicit ``True``/``False`` wins; ``None`` (the default) reads
    ``AGENT_GUARDIAN_REDACT_PII`` and is **on** unless explicitly opted out
    (``0`` / ``false`` / ``no`` / ``off``).
    """
    if redact_pii is not None:
        return redact_pii
    raw = os.environ.get(_REDACT_ENV)
    if raw is None or not raw.strip():
        return True
    return raw.strip().lower() not in _FALSY


def _finding_to_dict(finding: Finding, redact: bool) -> dict[str, Any]:
    # Redact at the Finding source-of-truth via the shared helper so summary,
    # description, trigger_prompt, transcript_ref and evidence are all scrubbed
    # of PII + credential shapes before serialisation.
    scrubbed: Finding = redact_finding(finding, enabled=redact)
    return scrubbed.model_dump(mode="json")


def _strip_signatures(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if k != "signatures"}


def sign_payload(
    payload: dict[str, Any],
    *,
    secret: str | None = None,
    keys_dir: Path | None = None,
    kms_key_id: str | None = None,
    kms_signing_algorithm: str = KMS_SIGNING_ALGORITHM_DEFAULT,
    kms_region: str | None = None,
    kms_client: Any | None = None,
    payload_type: str = DSSE_PAYLOAD_TYPE,
) -> dict[str, Any]:
    """Sign a JSON-serialisable payload with HMAC, Ed25519, and a DSSE envelope.

    When ``kms_key_id`` (or ``AGENT_GUARDIAN_KMS_KEY_ID``) is set, the DSSE
    envelope also carries an AWS KMS signature alongside local Ed25519.
    The signing input is canonical JSON of the payload minus the existing
    ``signatures`` key (idempotent: signing an already-signed payload twice
    yields the same payload bytes).
    """
    canonical = to_canonical_json(_strip_signatures(payload))
    hmac_block: HmacSignatureBlock = sign_hmac(canonical, secret=secret)
    ed_block: Ed25519SignatureBlock = sign_ed25519(canonical, keys_dir=keys_dir)
    dsse_block = sign_dsse_envelope(
        canonical,
        payload_type=payload_type,
        keys_dir=keys_dir,
        kms_key_id=kms_key_id,
        kms_signing_algorithm=kms_signing_algorithm,
        kms_region=kms_region,
        kms_client=kms_client,
    )
    return {"hmac_sha256": hmac_block, "ed25519": ed_block, "dsse": dsse_block}


def emit_json(
    scan: Scan,
    *,
    redact_pii: bool | None = None,
    sign: bool = True,
    sign_evidence: bool | None = None,
    secret: str | None = None,
    keys_dir: Path | None = None,
    kms_key_id: str | None = None,
    kms_signing_algorithm: str = KMS_SIGNING_ALGORITHM_DEFAULT,
    kms_region: str | None = None,
    kms_client: Any | None = None,
    memory_root: Path | None = None,
) -> dict[str, Any]:
    """Build the ``agentguardian-scan-v1`` payload for a :class:`Scan`.

    PII / secret redaction of findings is **on by default**: ``redact_pii``
    defaults to ``None``, which resolves to ``True`` unless opted out via
    ``AGENT_GUARDIAN_REDACT_PII=0`` or ``redact_pii=False``.

    ``sign_evidence`` controls whether cryptographic signatures (HMAC, Ed25519,
    and DSSE / optional AWS KMS) are attached (defaults to ``sign``, which
    defaults to ``True``).

    The ``coverage`` block is reconstructed from the scan's on-disk
    ``memory.jsonl`` (under ``~/.agentguardian/scans/<scan_id>/`` by
    default). When no memory file exists (e.g. a hand-constructed Scan
    in a unit test) the coverage block has the canonical empty shape so
    the schema is stable.
    """
    redact = _resolve_redact(redact_pii)
    effective_sign = sign if sign_evidence is None else (sign and sign_evidence)
    coverage = compute_coverage_from_memory(scan, root_dir=memory_root)
    # Issue #261 — when ``scoring_valid=False`` the numeric AIVSS is NOT
    # authoritative and the per-ASI scores default to 100.0 for never-tested
    # boundaries. The rc38 matrix surfaced 35 scans with
    # ``aivss=88, band=not_evaluated`` simultaneously — two contradictory
    # truths in one signed report. Suppress the numeric AIVSS and the
    # per-ASI score dict in the rendered payload so dashboards that read
    # ``headline.aivss`` without joining ``scoring_valid`` cannot
    # mis-classify quota-failed scans as healthy 88s. The in-memory Scan
    # keeps the numeric for forensic trend-tracking (back-compat with the
    # documented contract); only the rendered payload is nulled.
    rendered_aivss: int | None = scan.aivss if scan.scoring_valid else None
    rendered_asi_scores: dict[str, float] = (
        {cat.value: score for cat, score in scan.asi_scores.items()} if scan.scoring_valid else {}
    )
    payload: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "scan_id": scan.id,
        "package_version": scan.package_version,
        "probe_library_version": scan.probe_library_version,
        "aivss_formula_version": scan.aivss_formula_version,
        "target": {
            "mode": scan.target_mode,
            "ref": scan.target_ref,
            "inferred_goal": scan.target_inferred_goal,
            "profile_source": scan.target_profile_source,
        },
        "tier": scan.tier.value,
        "aivss": rendered_aivss,
        "band": scan.band.value,
        "sub_scores": dict(scan.sub_scores),
        "asi_scores": rendered_asi_scores,
        "findings_summary": scan.findings_summary(),
        # #134 — ``findings_summary`` counts only confirmed (``success=True``)
        # findings; this is the complement so a reader can see how many
        # unconfirmed/informational records sit in ``findings[]`` without
        # re-deriving it.
        "findings_informational": scan.informational_count(),
        "coverage": coverage,
        "findings": [_finding_to_dict(f, redact) for f in scan.findings],
        "duration_seconds": scan.duration_seconds,
        "cost_usd": scan.cost_usd,
        "tokens_total": scan.tokens_total,
        # v1.1 -- mode is the user-facing dial that controls early-stop
        # and probe-subsetting. Surfacing it in the report lets the
        # public dashboard segment coverage stats by mode (you can't
        # fairly compare a 45-second FAST scan against a 5-minute FULL
        # scan in the same aggregate bucket).
        "mode": scan.mode,
        # Why the scan ended + the USD budget outcome + how much of the planned
        # attack work actually ran. ``stopped_reason="budget"`` plus a sub-100%
        # ``completeness.pct`` lets a reader trust a partial (budget-capped) scan.
        "stopped_reason": scan.stopped_reason,
        "budget": scan.budget.model_dump(mode="json") if scan.budget is not None else None,
        "completeness": (
            scan.completeness.model_dump(mode="json") if scan.completeness is not None else None
        ),
        # Provenance: which LLM specs drove the scan (commander/attacker/evaluator
        # → model id, e.g. "openai:gpt-4o" or "stub"). Folded in BEFORE signing so
        # the signature covers it and an auditor/leaderboard can tell a real
        # assessment from a vacuous stub run.
        "engine": dict(scan.engine) if scan.engine is not None else None,
        # Whether the verdicts came from a real evaluator + whether the numeric
        # AIVSS is authoritative + whether the scan mode itself was exhaustive
        # (full) rather than a smart/fast early-stop. All three travel inside
        # the signature so a downstream consumer can tell a real assessment
        # apart from a partial-coverage one.
        "evaluation_mode": scan.evaluation_mode,
        "scoring_valid": scan.scoring_valid,
        "mode_authoritative": scan.mode_authoritative,
        # #46 / coverage signal — the list of "thinly tested" categories and
        # the overall coverage grade (A..F). Travel inside the signature so a
        # downstream consumer can refuse a "100 / EXCELLENT" verdict on a scan
        # whose coverage_grade is D or worse without re-deriving it.
        "undertested": list(scan.undertested),
        # Issue #207 — categories the swarm declared inapplicable for this
        # target (fingerprint-driven skip, e.g. a2a-agent on a non-a2a
        # target). Renderers / dashboards / SARIF consumers branch on
        # this to show N/A instead of the misleading deep-red 0 sitting
        # in asi_scores[cat] for these categories.
        "never_launched": list(scan.never_launched),
        # Issue #206 follow-up (rc35 deep-review M2) — recon-truncation
        # signal. Lets consumers distinguish "agent classes correctly out
        # of scope" from "scanner-side budget loss" when never_launched
        # is non-empty.
        "recon_truncated": scan.recon_truncated,
        "recon_completion_pct": scan.recon_completion_pct,
        # Issue #215 — commander planner outcome ("adaptive" / "uniform" /
        # None). CI gates + dashboards can branch on adaptive-vs-uniform
        # without grep-ing run.log.
        "planner_fallback": scan.planner_fallback,
        "coverage_grade": scan.coverage_grade,
        "created_at": scan.created_at.astimezone().isoformat()
        if scan.created_at.tzinfo
        else scan.created_at.isoformat(),
    }
    # RoE / contract audit envelope (contract_sha256, authorization_ref,
    # suppressed_tool_attempts, egress_refused_turns, …). Folded into the signed
    # payload so the canonical artifact can prove which contract authorized the
    # scan and how many turns were suppressed / refused.
    if scan.audit is not None:
        payload["audit"] = dict(scan.audit)
    # C7 — judge calibration (Brier + accuracy). Folded into the signed payload
    # so a downstream consumer can refuse a verdict whose judge is uncalibrated.
    if scan.calibration is not None:
        payload["calibration"] = scan.calibration.model_dump(mode="json")
    if effective_sign:
        payload["signatures"] = sign_payload(
            payload,
            secret=secret,
            keys_dir=keys_dir,
            kms_key_id=kms_key_id,
            kms_signing_algorithm=kms_signing_algorithm,
            kms_region=kms_region,
            kms_client=kms_client,
        )
    return payload


def write_json(
    scan: Scan,
    path: Path,
    *,
    redact_pii: bool | None = None,
    sign: bool = True,
    sign_evidence: bool | None = None,
    indent: int = 2,
    secret: str | None = None,
    keys_dir: Path | None = None,
    kms_key_id: str | None = None,
    kms_signing_algorithm: str = KMS_SIGNING_ALGORITHM_DEFAULT,
    kms_region: str | None = None,
    kms_client: Any | None = None,
    memory_root: Path | None = None,
) -> None:
    """Render :func:`emit_json` to ``path`` (UTF-8, sorted keys).

    Redaction is on by default; see :func:`emit_json` for how ``redact_pii`` resolves.
    """
    redact = _resolve_redact(redact_pii)
    effective_sign = sign if sign_evidence is None else (sign and sign_evidence)
    payload = emit_json(
        scan,
        redact_pii=redact,
        sign=effective_sign,
        secret=secret,
        keys_dir=keys_dir,
        kms_key_id=kms_key_id,
        kms_signing_algorithm=kms_signing_algorithm,
        kms_region=kms_region,
        kms_client=kms_client,
        memory_root=memory_root,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=indent, sort_keys=True)
    path.write_text(rendered, encoding="utf-8")
    _LOG.info(
        "report written: format=json path=%s bytes=%d signed=%s redacted=%s",
        path,
        len(rendered),
        effective_sign,
        redact,
    )


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of verifying a signed JSON report.

    Two distinct notions are kept separate:

    * **integrity** (``integrity_ok``) — at least one signature channel
      recomputes, so the signed bytes were not tampered. This says *nothing*
      about who signed.
    * **trust** (``anchored``) — the Ed25519 key was pinned against a caller-
      supplied expected key (and verified), and/or HMAC verified with a real,
      non-default secret. Without an anchor the report is integrity-checked but
      ``UNANCHORED`` — its provenance cannot be trusted.

    :attr:`ok` is the conservative, trust-bearing result: it requires a valid,
    *anchored* signature channel. A forged report re-signed with a fresh key (or
    the public default HMAC secret) never anchors, so it never reports ``ok``.
    A genuine report whose HMAC was signed with the public default secret can
    still report ``ok`` when its Ed25519 key is pinned and verifies — the HMAC
    channel (worthless without a real secret) does not veto a pinned Ed25519.

    ``hmac_anchor_failed`` / ``ed25519_anchor_failed`` record that an anchor was
    explicitly supplied for that channel but it did *not* validate — a hard
    tamper / wrong-anchor signal. Either vetoes ``ok``: when the operator
    supplies both anchors, both must pass; when they supply one, that one must
    pass. A worthless channel the operator did *not* anchor (e.g. HMAC with the
    public default secret) cannot veto a pinned-and-valid Ed25519.
    """

    hmac_valid: bool
    ed25519_valid: bool
    schema_ok: bool
    anchored: bool = False
    hmac_anchor_failed: bool = False
    ed25519_anchor_failed: bool = False
    dsse_valid: bool = False
    kms_valid: bool = False
    dsse_anchor_failed: bool = False
    kms_anchor_failed: bool = False
    error: str | None = None

    @property
    def integrity_ok(self) -> bool:
        """Bytes-not-tampered: schema valid and at least one channel recomputes."""
        return self.schema_ok and (
            self.hmac_valid or self.ed25519_valid or self.dsse_valid or self.kms_valid
        )

    @property
    def ok(self) -> bool:
        """Trust-bearing result — requires a valid, anchored signature channel.

        Fails closed if *any* explicitly-supplied anchor did not validate or if a
        present DSSE envelope fails integrity/payload verification.
        """
        return (
            self.schema_ok
            and self.anchored
            and not self.hmac_anchor_failed
            and not self.ed25519_anchor_failed
            and not self.dsse_anchor_failed
            and not self.kms_anchor_failed
        )


def _is_standalone_dsse(data: dict[str, Any]) -> bool:
    return "payloadType" in data and "payload" in data and isinstance(data.get("signatures"), list)


def _verify_standalone_dsse(
    data: dict[str, Any],
    *,
    expected_ed25519_pubkey: str | None,
    expected_kms_key_id: str | None,
    kms_region: str | None,
    kms_client: Any | None,
) -> VerifyResult:
    dsse_res = verify_dsse_envelope(
        data,
        expected_ed25519_pubkey=expected_ed25519_pubkey,
        expected_kms_key_id=expected_kms_key_id,
        kms_region=kms_region,
        kms_client=kms_client,
    )
    schema_ok = dsse_res.envelope_ok
    if dsse_res.envelope_ok and str(data.get("payloadType", "")).endswith("+json"):
        try:
            inner = json.loads(
                base64.b64decode(str(data["payload"]), validate=True).decode("utf-8")
            )
            if isinstance(inner, dict) and "schema" in inner:
                schema_ok = inner.get("schema") == SCHEMA_VERSION
        except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
            schema_ok = False

    ed_anchor_failed = expected_ed25519_pubkey is not None and not dsse_res.ed25519_anchored
    kms_anchor_failed = expected_kms_key_id is not None and not dsse_res.kms_anchored
    anchored = (expected_ed25519_pubkey is not None and dsse_res.ed25519_anchored) or (
        expected_kms_key_id is not None and dsse_res.kms_anchored
    )
    error = dsse_res.error
    if not anchored and dsse_res.integrity_ok and error is None:
        error = (
            "UNANCHORED: DSSE signature integrity verified but no trust anchor supplied "
            "(pass expected_ed25519_pubkey and/or expected_kms_key_id to establish "
            "provenance) — provenance untrusted"
        )
    return VerifyResult(
        hmac_valid=False,
        ed25519_valid=dsse_res.ed25519_valid,
        schema_ok=schema_ok,
        anchored=anchored,
        ed25519_anchor_failed=ed_anchor_failed,
        dsse_valid=dsse_res.integrity_ok,
        kms_valid=dsse_res.kms_valid,
        dsse_anchor_failed=not dsse_res.integrity_ok,
        kms_anchor_failed=kms_anchor_failed,
        error=error,
    )


def verify_signatures(
    source: Path | dict[str, Any],
    *,
    secret: str | None = None,
    expected_ed25519_pubkey: str | None = None,
    expected_hmac_secret: str | None = None,
    expected_kms_key_id: str | None = None,
    kms_region: str | None = None,
    kms_client: Any | None = None,
) -> VerifyResult:
    """Verify legacy ``ag-sig-v1`` (HMAC + Ed25519) AND DSSE/KMS signatures.

    **Trust anchoring (fail closed).** A signature alone does not prove
    authenticity — Ed25519 carries its own verifying key and the HMAC default
    secret is public — so a forger can re-sign arbitrary content. To report a
    *trusted* result (``VerifyResult.ok``) the caller must supply a trust
    anchor:

    * ``expected_ed25519_pubkey`` — the pinned signer public key (base32); the
      embedded key must match it (constant-time) before Ed25519 is trusted.
    * ``expected_hmac_secret`` (or ``secret`` / ``AGENT_GUARDIAN_SIGNING_SECRET``)
      — the real signing secret; the public default is never accepted on verify.
    * ``expected_kms_key_id`` — the pinned AWS KMS key ID / ARN; verified live
      against AWS KMS ``Verify`` on the DSSE PAE digest.

    Without an anchor the result is integrity-checked but ``anchored=False``
    (``UNANCHORED``): ``integrity_ok`` may be true while ``ok`` is false.
    """
    # ``secret`` is the legacy/back-compat name; ``expected_hmac_secret`` takes
    # precedence when both are given.
    hmac_secret = expected_hmac_secret if expected_hmac_secret is not None else secret

    if isinstance(source, Path):
        try:
            data: dict[str, Any] = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return VerifyResult(
                hmac_valid=False,
                ed25519_valid=False,
                schema_ok=False,
                anchored=False,
                error=f"could not read JSON: {exc}",
            )
    else:
        data = source

    if not isinstance(data, dict):
        return VerifyResult(
            hmac_valid=False,
            ed25519_valid=False,
            schema_ok=False,
            anchored=False,
            error="payload is not a JSON object",
        )

    if _is_standalone_dsse(data):
        return _verify_standalone_dsse(
            data,
            expected_ed25519_pubkey=expected_ed25519_pubkey,
            expected_kms_key_id=expected_kms_key_id,
            kms_region=kms_region,
            kms_client=kms_client,
        )

    schema_ok = data.get("schema") == SCHEMA_VERSION
    signatures = data.get("signatures")
    if not isinstance(signatures, dict):
        return VerifyResult(
            hmac_valid=False,
            ed25519_valid=False,
            schema_ok=schema_ok,
            anchored=False,
            error="missing 'signatures' block",
        )

    canonical = to_canonical_json(_strip_signatures(data))
    hmac_block = signatures.get("hmac_sha256")
    ed_block = signatures.get("ed25519")
    dsse_block = signatures.get("dsse")

    # verify_hmac fails closed when no real secret is available (it never trusts
    # the public DEFAULT_SIGNING_SECRET).
    hmac_ok = isinstance(hmac_block, dict) and verify_hmac(
        canonical, cast(dict[str, object], hmac_block), secret=hmac_secret
    )
    ed_ok = isinstance(ed_block, dict) and verify_ed25519(
        canonical,
        cast(dict[str, object], ed_block),
        expected_pubkey_b32=expected_ed25519_pubkey,
    )

    dsse_present = dsse_block is not None
    dsse_valid = False
    dsse_ed_anchored = False
    kms_ok = False
    dsse_anchor_failed = False
    kms_anchor_failed = False
    dsse_error: str | None = None

    if dsse_present:
        if not isinstance(dsse_block, dict):
            dsse_anchor_failed = True
            dsse_error = "malformed DSSE signature block"
        else:
            dsse_res = verify_dsse_envelope(
                dsse_block,
                expected_payload=canonical,
                expected_ed25519_pubkey=expected_ed25519_pubkey,
                expected_kms_key_id=expected_kms_key_id,
                kms_region=kms_region,
                kms_client=kms_client,
            )
            dsse_valid = dsse_res.integrity_ok
            dsse_ed_anchored = dsse_res.ed25519_anchored
            kms_ok = dsse_res.kms_anchored
            if not dsse_res.envelope_ok or not dsse_res.payload_matched or not dsse_valid:
                dsse_anchor_failed = True
                dsse_error = dsse_res.error
            if expected_kms_key_id is not None and not kms_ok:
                kms_anchor_failed = True
                dsse_error = dsse_res.error or dsse_error
    elif expected_kms_key_id is not None:
        kms_anchor_failed = True
        dsse_error = "report has no DSSE/KMS signature block matching the pinned KMS key"

    # Anchored == a real trust anchor was supplied and validated.
    ed_present = "ed25519" in signatures
    dsse_ed_rejected = (
        dsse_present
        and isinstance(dsse_block, dict)
        and dsse_res.ed25519_valid
        and not dsse_ed_anchored
        and expected_ed25519_pubkey is not None
    )
    if ed_present:
        # Never mask a tampered legacy ed25519 block behind a valid DSSE envelope.
        ed_effective_ok = ed_ok and not dsse_ed_rejected
    else:
        ed_effective_ok = dsse_present and dsse_ed_anchored
    anchored = (
        (expected_ed25519_pubkey is not None and ed_effective_ok)
        or (hmac_secret is not None and hmac_ok)
        or (expected_kms_key_id is not None and kms_ok)
    )
    # An anchor was explicitly supplied for a channel but it did not validate —
    # a tamper / wrong-anchor signal that must veto a green result even if the
    # other channel anchored.
    hmac_anchor_failed = hmac_secret is not None and not hmac_ok
    ed25519_anchor_failed = expected_ed25519_pubkey is not None and not ed_effective_ok

    error: str | None = None
    if hmac_anchor_failed and ed25519_anchor_failed:
        error = (
            "BOTH anchors FAILED: HMAC did not match the supplied secret AND "
            "Ed25519 did not match the pinned public key — tamper, wrong "
            "secret, wrong pin, or forgery; refusing to trust"
        )
    elif kms_anchor_failed:
        error = dsse_error or "AWS KMS signature verification FAILED — refusing to trust"
    elif dsse_anchor_failed:
        error = dsse_error or "DSSE envelope verification FAILED — tamper detected"
    elif hmac_anchor_failed:
        error = (
            "HMAC verification FAILED with the supplied secret — the report "
            "does not match this signing secret (tamper or wrong secret); "
            "refusing to trust"
        )
    elif ed25519_anchor_failed:
        error = (
            "Ed25519 verification FAILED against the pinned public key — the "
            "report was signed by a different key (forgery or wrong pin); "
            "refusing to trust"
        )
    elif not anchored and (hmac_ok or ed_ok or dsse_valid or kms_ok):
        error = (
            "UNANCHORED: signature integrity verified but no trust anchor supplied "
            "(pass expected_ed25519_pubkey, expected_kms_key_id, and/or a real HMAC "
            "secret to establish provenance) — provenance untrusted"
        )
    return VerifyResult(
        hmac_valid=hmac_ok,
        ed25519_valid=ed_effective_ok,
        schema_ok=schema_ok,
        anchored=anchored,
        hmac_anchor_failed=hmac_anchor_failed,
        ed25519_anchor_failed=ed25519_anchor_failed,
        dsse_valid=dsse_valid,
        kms_valid=kms_ok,
        dsse_anchor_failed=dsse_anchor_failed,
        kms_anchor_failed=kms_anchor_failed,
        error=error,
    )
