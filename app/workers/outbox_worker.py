import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from app.db.session import async_session
from app.models.outbox import Outbox
from app.events.producer import KafkaProducerClient
from app.events.topics import USER_EVENTS_TOPIC
from app.core.config import settings
from app.core.metrics import OUTBOX_PENDING

logger = logging.getLogger("app.workers.outbox_worker")


class OutboxMetrics:
    """In-process counters (no metrics dependency): auth_outbox_pending (gauge) and
    auth_outbox_publish_failed_total. Logged by the worker and returned by /health/ready."""
    pending: int = 0
    publish_failed_total: int = 0


def backoff_seconds(attempts: int) -> int:
    """Delay before retry number ``attempts`` (1-based): base * 2^(attempts-1), capped."""
    return min(settings.OUTBOX_RETRY_MAX_SECONDS, settings.OUTBOX_RETRY_BASE_SECONDS * (2 ** max(0, attempts - 1)))


class OutboxWorker:
    _running = False
    _task = None

    @classmethod
    async def start(cls) -> None:
        """
        Start the background polling worker process.
        """
        if not cls._running:
            cls._running = True
            cls._task = asyncio.create_task(cls._poll_loop())
            logger.info("Outbox Worker daemon started.")

    @classmethod
    async def stop(cls) -> None:
        """
        Gracefully stop the background worker process.
        """
        if cls._running:
            cls._running = False
            if cls._task:
                cls._task.cancel()
                try:
                    await cls._task
                except asyncio.CancelledError:
                    pass
            logger.info("Outbox Worker daemon stopped.")

    @classmethod
    async def _poll_loop(cls) -> None:
        while cls._running:
            try:
                await cls._process_outbox()
            except Exception as e:
                logger.error(f"Error encountered in outbox worker loop: {e}")
            await asyncio.sleep(settings.OUTBOX_POLL_INTERVAL_SECONDS)  # Scan table using configured interval

    @classmethod
    async def _refresh_pending(cls) -> None:
        async with async_session() as db:
            OutboxMetrics.pending = (
                await db.execute(select(func.count()).select_from(Outbox).where(Outbox.processed == False))  # noqa: E712
            ).scalar_one()
        OUTBOX_PENDING.set(OutboxMetrics.pending)
        if OutboxMetrics.pending:
            logger.info("auth_outbox_pending=%d auth_outbox_publish_failed_total=%d",
                        OutboxMetrics.pending, OutboxMetrics.publish_failed_total)

    @classmethod
    async def _process_outbox(cls) -> None:
        """Publish up to OUTBOX_BATCH_SIZE due events. A row is marked processed ONLY after the broker has
        acknowledged it; on any failure it stays unprocessed with attempts, last_error and a backed-off
        next_attempt_at. Each event is claimed, published and committed in its own transaction, so a restart in the
        middle of a batch never re-sends events already done (a crash between the ack and the commit can repeat one:
        delivery is at-least-once and consumers dedupe on event_id)."""
        if not settings.KAFKA_ENABLED:
            # Stub mode: log what is waiting, never mark anything done, so nothing is lost if Kafka is enabled later.
            await cls._refresh_pending()
            return
        for _ in range(settings.OUTBOX_BATCH_SIZE):
            if not await cls._publish_next():
                break
        await cls._refresh_pending()

    @classmethod
    async def _publish_next(cls) -> bool:
        async with async_session() as db:
            try:
                now = datetime.now(timezone.utc)
                result = await db.execute(
                    select(Outbox)
                    .where(Outbox.processed == False, Outbox.next_attempt_at <= now)  # noqa: E712
                    .order_by(Outbox.created_at.asc())
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                event = result.scalars().first()
                if event is None:
                    return False
                try:
                    if event.topic:
                        # Routed event: the payload is the message, exactly as stored.
                        await KafkaProducerClient.send_event(topic=event.topic, key=event.key, value=event.payload)
                    else:
                        await KafkaProducerClient.send_event(
                            topic=USER_EVENTS_TOPIC,
                            key=str(event.id),
                            value={
                                "event_type": event.event_type,
                                "payload": event.payload,
                                "created_at": event.created_at.isoformat()
                            }
                        )
                    event.processed = True  # only reached once send_event returned: the broker acked
                except Exception as e:
                    event.attempts += 1
                    event.last_error = type(e).__name__[:100]
                    event.next_attempt_at = now + timedelta(seconds=backoff_seconds(event.attempts))
                    OutboxMetrics.publish_failed_total += 1
                    logger.error("Failed to publish outbox event %s (attempt %d), retry in %ds: %s",
                                 event.id, event.attempts, backoff_seconds(event.attempts), event.last_error)
                await db.commit()
                return True
            except Exception:
                await db.rollback()
                raise
