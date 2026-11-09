import asyncio
import logging
from sqlalchemy import select
from app.db.session import async_session
from app.models.outbox import Outbox
from app.events.producer import KafkaProducerClient
from app.events.topics import USER_EVENTS_TOPIC
from app.core.config import settings

logger = logging.getLogger("app.workers.outbox_worker")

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
    async def _process_outbox(cls) -> None:
        """Publish up to OUTBOX_BATCH_SIZE unprocessed events. Each event is claimed, published and marked processed
        in its own transaction, so a restart in the middle of a batch never re-sends the events already done (only
        an event whose send succeeded but whose commit did not can repeat: delivery is at-least-once, and consumers
        dedupe on event_id)."""
        failed: list = []
        for _ in range(settings.OUTBOX_BATCH_SIZE):
            if not await cls._publish_next(failed):
                return

    @classmethod
    async def _publish_next(cls, failed: list) -> bool:
        async with async_session() as db:
            try:
                query = select(Outbox).where(Outbox.processed == False)  # noqa: E712
                if failed:
                    query = query.where(Outbox.id.notin_(failed))
                result = await db.execute(
                    query.order_by(Outbox.created_at.asc()).limit(1).with_for_update(skip_locked=True)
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
                    event.processed = True
                except Exception as e:
                    logger.error(f"Failed to publish outbox event {event.id} to Kafka: {e}")
                    failed.append(event.id)
                await db.commit()
                return True
            except Exception:
                await db.rollback()
                raise
