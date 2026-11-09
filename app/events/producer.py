import asyncio
import json
import logging
import time

from aiokafka import AIOKafkaProducer
from app.core.config import settings

logger = logging.getLogger("app.events.producer")

READY_AFTER_DISCONNECT_SECONDS = 60


class KafkaUnavailable(RuntimeError):
    """Nothing was published: Kafka is disabled or not connected."""


class KafkaProducerClient:
    """Kafka producer with NO silent fallback. When KAFKA_ENABLED (the default) and the broker is unreachable, the
    connection is retried in the background with backoff and send_event raises, so callers (the outbox worker) keep
    their rows. KAFKA_ENABLED=false is the only stub mode; the production guard refuses it."""

    _producer: AIOKafkaProducer | None = None
    _reconnect_task: asyncio.Task | None = None
    _disconnected_since: float | None = None

    @classmethod
    def _make_producer(cls) -> AIOKafkaProducer:
        return AIOKafkaProducer(
            bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
            value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
            acks="all",
            enable_idempotence=True,
            compression_type="gzip",
            linger_ms=settings.KAFKA_LINGER_MS
        )

    @classmethod
    async def _connect_once(cls) -> bool:
        producer = cls._make_producer()
        try:
            await producer.start()
        except Exception as e:
            logger.error("Could not connect to Kafka (%s): %s", settings.KAFKA_BOOTSTRAP_SERVERS, e)
            try:
                await producer.stop()
            except Exception:
                pass
            return False
        cls._producer = producer
        cls._disconnected_since = None
        logger.info("Kafka Producer started and connected successfully.")
        return True

    @classmethod
    async def initialize(cls) -> None:
        """Start the producer. If Kafka is unreachable the service still starts (rows wait in the outbox) and the
        connection is retried in the background."""
        if not settings.KAFKA_ENABLED:
            logger.warning("KAFKA_ENABLED=false: stub mode. Nothing is published and outbox rows stay unprocessed.")
            return
        if cls._producer is not None:
            return
        cls._disconnected_since = time.monotonic()
        if not await cls._connect_once():
            cls._reconnect_task = asyncio.create_task(cls._reconnect_loop())

    @classmethod
    async def _reconnect_loop(cls) -> None:
        delay = settings.KAFKA_RECONNECT_BASE_SECONDS
        while cls._producer is None:
            await asyncio.sleep(delay)
            if await cls._connect_once():
                return
            delay = min(delay * 2, settings.KAFKA_RECONNECT_MAX_SECONDS)

    @classmethod
    def ready(cls) -> bool:
        """False only when Kafka is enabled and the producer has been disconnected for over 60 s."""
        if not settings.KAFKA_ENABLED or cls._producer is not None:
            return True
        since = cls._disconnected_since
        return since is None or time.monotonic() - since <= READY_AFTER_DISCONNECT_SECONDS

    @classmethod
    async def send_event(cls, topic: str, key: str | None, value: dict) -> None:
        """Publish and wait for the broker's acknowledgement (acks=all). Raises when the message was not acked;
        a return means the broker has it."""
        if not settings.KAFKA_ENABLED:
            raise KafkaUnavailable("KAFKA_ENABLED=false")
        if cls._producer is None:
            raise KafkaUnavailable("Kafka is not connected")
        try:
            kafka_key = key.encode("utf-8") if key else None
            await cls._producer.send_and_wait(topic, value=value, key=kafka_key)
        except Exception as e:
            logger.error(f"Error publishing message to Kafka topic '{topic}': {e}")
            raise

    @classmethod
    async def close(cls) -> None:
        """
        Gracefully stop the Kafka connection.
        """
        if cls._reconnect_task is not None:
            cls._reconnect_task.cancel()
            try:
                await cls._reconnect_task
            except asyncio.CancelledError:
                pass
            cls._reconnect_task = None
        if cls._producer is not None:
            logger.info("Closing Kafka Producer...")
            await cls._producer.stop()
            cls._producer = None
            logger.info("Kafka connection closed.")
