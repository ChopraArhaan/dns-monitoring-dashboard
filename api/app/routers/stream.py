"""Server-Sent Events (SSE) live DNS query stream endpoint."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse

from app.services.stream import StreamBroadcaster, StreamFilter

router = APIRouter(prefix="/api/v1/stream", tags=["stream"])


def get_broadcaster(request: Request) -> StreamBroadcaster:
    """Retrieve the app-level StreamBroadcaster."""
    return request.app.state.stream_broadcaster  # type: ignore[no-any-return]


@router.get("/events")
async def stream_events(
    request: Request,
    client_ip: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    qtype: str | None = Query(default=None),
    rcode: str | None = Query(default=None),
    heartbeat_s: float = Query(default=15.0, ge=1.0, le=60.0),
    last_event_id_header: str | None = Header(default=None, alias="Last-Event-ID"),
    broadcaster: StreamBroadcaster = Depends(get_broadcaster),
) -> StreamingResponse:
    """Stream live DNS events over SSE with server-side filters and Last-Event-ID resume."""
    resume_id: int | None = None
    if last_event_id_header and last_event_id_header.isdigit():
        resume_id = int(last_event_id_header)

    sub = broadcaster.subscribe(
        filters=StreamFilter(client_ip=client_ip, domain=domain, qtype=qtype, rcode=rcode),
        last_event_id=resume_id,
    )

    async def event_generator() -> AsyncGenerator[str, None]:
        last_reported_dropped = 0
        try:
            while True:
                if await request.is_disconnected():
                    break

                if sub.dropped > last_reported_dropped:
                    last_reported_dropped = sub.dropped
                    overflow_payload = json.dumps({"dropped": sub.dropped})
                    yield f"event: buffer_overflow\ndata: {overflow_payload}\n\n"

                try:
                    ev = await asyncio.wait_for(sub.queue.get(), timeout=heartbeat_s)
                    sse_id = ev.get("sse_id", 0)
                    ev_type = ev.get("_sse_type", "dns_event")
                    yield f"id: {sse_id}\nevent: {ev_type}\ndata: {json.dumps(ev)}\n\n"
                except TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            broadcaster.unsubscribe(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
