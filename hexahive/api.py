"""HTTP API for the local HexaHive prototype."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from typing import Any, Callable

import rfc8785
from fastapi import FastAPI, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .core import IntakeUnit, RoutingUnit, verify_payload_hash
from .security import EnvelopeError, LocalKeyRegistry, verify_envelope
from .store import HexagonStore

MAX_PAYLOAD_BYTES = 256 * 1024


class TransactionRequest(BaseModel):
    payload: dict[str, Any] = Field(..., description="JSON transaction payload")
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)


class SignedTransactionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(strict=True)
    network_id: str = Field(..., min_length=1, max_length=128)
    sender_key_id: str = Field(..., min_length=64, max_length=64)
    nonce: str = Field(..., min_length=43, max_length=43)
    issued_at: int = Field(strict=True)
    expires_at: int = Field(strict=True)
    payload: dict[str, Any]
    signature: str = Field(..., min_length=86, max_length=86)


def create_app(
    *,
    key_registry: LocalKeyRegistry | None = None,
    network_id: str | None = None,
    clock: Callable[[], int] | None = None,
) -> FastAPI:
    app = FastAPI(
        title="HexaHive Prototype API",
        version="0.3.0",
        description=(
            "Local intake and hexagon-storage prototype. Signed envelopes use an explicit "
            "local trust registry; this is not distributed consensus."
        ),
    )
    store = HexagonStore(os.getenv("HEXA_DB_PATH", "./hexahive.db"))
    intake = IntakeUnit()
    router = RoutingUnit(int(os.getenv("HEXA_COUNT", "16")))
    registry = key_registry if key_registry is not None else LocalKeyRegistry()
    active_network = network_id or os.getenv("HEXA_NETWORK_ID", "hexahive-dev")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "component": "hexahive-prototype"}

    @app.post("/transactions", status_code=201)
    def submit_transaction(request: TransactionRequest, response: Response) -> dict[str, Any]:
        try:
            result = intake.process(request.payload)
        except (ValueError, RecursionError) as exc:
            raise HTTPException(status_code=422, detail="Payload is not valid canonical JSON") from exc
        if len(result.payload_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"Payload exceeds {MAX_PAYLOAD_BYTES} byte limit")
        key = request.idempotency_key
        if key:
            previous = store.get_by_idempotency_key(key)
            if previous is not None:
                if not verify_payload_hash(previous["payload_json"], previous["payload_hash"]):
                    raise HTTPException(status_code=500, detail="Stored transaction integrity check failed")
                if previous["payload_hash"] != result.payload_hash:
                    raise HTTPException(status_code=409, detail="Idempotency key was already used with a different payload")
                response.status_code = 200
                return previous
        hexagon_id = router.route(result.payload_hash)
        try:
            return store.save(str(uuid.uuid4()), result.payload_json, result.payload_hash, hexagon_id, key)
        except sqlite3.IntegrityError:
            if key:
                previous = store.get_by_idempotency_key(key)
                if previous is not None and verify_payload_hash(previous["payload_json"], previous["payload_hash"]):
                    if previous["payload_hash"] == result.payload_hash:
                        response.status_code = 200
                        return previous
                    raise HTTPException(status_code=409, detail="Idempotency key was already used with a different payload")
            raise HTTPException(status_code=409, detail="Transaction conflicts with stored data")

    @app.post("/signed-transactions", status_code=201)
    async def submit_signed_transaction(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        if len(raw_body) > MAX_PAYLOAD_BYTES + 16 * 1024:
            raise HTTPException(status_code=413, detail="Signed envelope exceeds request size limit")

        def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            parsed: dict[str, Any] = {}
            for key, value in pairs:
                if key in parsed:
                    raise ValueError("Duplicate JSON object key")
                parsed[key] = value
            return parsed

        def reject_non_finite(value: str) -> None:
            raise ValueError(f"Non-standard JSON numeric constant: {value}")

        try:
            parsed_body = json.loads(
                raw_body,
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_non_finite,
            )
            validated = SignedTransactionRequest.model_validate(parsed_body)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, ValidationError) as exc:
            raise HTTPException(status_code=422, detail="Malformed or ambiguous signed envelope JSON") from exc
        envelope = validated.model_dump()
        try:
            trusted = verify_envelope(
                envelope, registry, network_id=active_network,
                now=clock() if clock else None,
            )
        except EnvelopeError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        try:
            payload_bytes = rfc8785.dumps(envelope["payload"])
        except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="Payload cannot be canonicalized") from exc
        if len(payload_bytes) > MAX_PAYLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"Payload exceeds {MAX_PAYLOAD_BYTES} byte limit")

        try:
            claimed = store.claim_nonce(
                active_network, envelope["sender_key_id"], envelope["nonce"], envelope["expires_at"]
            )
        except sqlite3.Error as exc:
            raise HTTPException(status_code=503, detail="Replay protection storage unavailable") from exc
        if not claimed:
            raise HTTPException(status_code=409, detail="Transaction nonce has already been used")

        payload_json = payload_bytes.decode("utf-8")
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        hexagon_id = router.route(payload_hash)
        try:
            record = store.save(
                str(uuid.uuid4()), payload_json, payload_hash, hexagon_id,
                sender_key_id=envelope["sender_key_id"], network_id=active_network,
                nonce=envelope["nonce"],
                envelope_json=json.dumps(envelope, sort_keys=True, separators=(",", ":")),
            )
        except sqlite3.Error as exc:
            # The nonce remains consumed: retrying the same signed envelope must never
            # become a second accepted transaction after an ambiguous storage failure.
            raise HTTPException(status_code=503, detail="Transaction storage failed; nonce remains consumed") from exc
        return {key: value for key, value in record.items() if key != "envelope_json"}

    @app.get("/transactions/{transaction_id}")
    def get_transaction(transaction_id: str) -> dict[str, Any]:
        record = store.get(transaction_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Transaction not found")
        if not verify_payload_hash(record["payload_json"], record["payload_hash"]):
            raise HTTPException(status_code=500, detail="Stored transaction integrity check failed")
        record.pop("envelope_json", None)
        return record

    @app.get("/audit")
    def audit(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, Any]]:
        return store.audit(limit)

    return app


app = create_app()
