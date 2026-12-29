"""HTTP API for the local HexaHive prototype."""
from __future__ import annotations

import os
import sqlite3
import uuid
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Response
from pydantic import BaseModel, Field

from .core import IntakeUnit, RoutingUnit, verify_payload_hash
from .store import HexagonStore

MAX_PAYLOAD_BYTES = 256 * 1024


class TransactionRequest(BaseModel):
    payload: dict[str, Any] = Field(..., description="JSON transaction payload")
    idempotency_key: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Optional client key to make retries safe",
    )


def create_app() -> FastAPI:
    app = FastAPI(
        title="HexaHive Prototype API",
        version="0.2.0",
        description=(
            "Local intake and hexagon-storage prototype; no distributed consensus. "
            "Optional idempotency keys make client retries safe."
        ),
    )
    store = HexagonStore(os.getenv("HEXA_DB_PATH", "./hexahive.db"))
    intake = IntakeUnit()
    router = RoutingUnit(int(os.getenv("HEXA_COUNT", "16")))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "component": "hexahive-prototype"}

    @app.post("/transactions", status_code=201)
    def submit_transaction(
        request: TransactionRequest, response: Response
    ) -> dict[str, Any]:
        try:
            result = intake.process(request.payload)
        except (ValueError, RecursionError) as exc:
            raise HTTPException(
                status_code=422, detail="Payload is not valid canonical JSON"
            ) from exc

        if len(result.payload_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds {MAX_PAYLOAD_BYTES} byte limit",
            )

        key = request.idempotency_key
        if key:
            previous = store.get_by_idempotency_key(key)
            if previous is not None:
                if not verify_payload_hash(previous["payload_json"], previous["payload_hash"]):
                    raise HTTPException(
                        status_code=500, detail="Stored transaction integrity check failed"
                    )
                if previous["payload_hash"] != result.payload_hash:
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency key was already used with a different payload",
                    )
                response.status_code = 200
                return previous

        hexagon_id = router.route(result.payload_hash)
        transaction_id = str(uuid.uuid4())
        try:
            return store.save(
                transaction_id,
                result.payload_json,
                result.payload_hash,
                hexagon_id,
                key,
            )
        except sqlite3.IntegrityError:
            # A concurrent request may have won the unique-key race after our lookup.
            if key:
                previous = store.get_by_idempotency_key(key)
                if previous is not None:
                    if not verify_payload_hash(
                        previous["payload_json"], previous["payload_hash"]
                    ):
                        raise HTTPException(
                            status_code=500,
                            detail="Stored transaction integrity check failed",
                        )
                    if previous["payload_hash"] == result.payload_hash:
                        response.status_code = 200
                        return previous
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency key was already used with a different payload",
                    )
            raise HTTPException(status_code=409, detail="Transaction conflicts with stored data")
        except Exception as exc:
            raise HTTPException(status_code=500, detail="Could not store transaction") from exc

    @app.get("/transactions/{transaction_id}")
    def get_transaction(transaction_id: str) -> dict[str, Any]:
        record = store.get(transaction_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Transaction not found")
        if not verify_payload_hash(record["payload_json"], record["payload_hash"]):
            raise HTTPException(
                status_code=500,
                detail="Stored transaction integrity check failed",
            )
        return record

    @app.get("/audit")
    def audit(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, Any]]:
        return store.audit(limit)

    return app


app = create_app()
