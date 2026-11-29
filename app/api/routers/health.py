from fastapi import APIRouter, Depends, status, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.cache.redis import RedisClient
from app.core.config import settings
from app.core.metrics import render_all
from app.events.producer import KafkaProducerClient
from app.workers.outbox_worker import OutboxMetrics

router = APIRouter(prefix="/health", tags=["health"])

@router.get("", status_code=status.HTTP_200_OK)
async def check_health(
    response: Response,
    db: AsyncSession = Depends(get_db)
) -> dict:
    """
    Health check endpoint verifying database, Redis cache, and Kafka producer connectivity.
    Returns HTTP 503 Service Unavailable if any critical system (DB or Redis) fails.
    """
    is_healthy = True
    
    # 1. Verify PostgreSQL Database
    try:
        await db.execute(text("SELECT 1"))
        db_status = "healthy"
    except Exception as e:
        db_status = f"unhealthy: {e}"
        is_healthy = False
        
    # 2. Verify Redis Cache
    redis_client = await RedisClient.get_client()
    if redis_client:
        try:
            await redis_client.ping()
            redis_status = "healthy"
        except Exception as e:
            redis_status = f"unhealthy: {e}"
            is_healthy = False
    else:
        redis_status = "unhealthy: pool connection offline"
        is_healthy = False
        
    # 3. Verify Kafka Producer
    if not settings.KAFKA_ENABLED:
        kafka_status = "disabled (KAFKA_ENABLED=false): outbox rows stay unprocessed"
    elif KafkaProducerClient._producer is not None:
        kafka_status = "healthy"
    else:
        kafka_status = "unhealthy: not connected (outbox rows wait and are retried)"

    # Handle unhealthy dependencies
    if not is_healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        
    return {
        "status": "healthy" if is_healthy else "unhealthy",
        "services": {
            "database": db_status,
            "redis": redis_status,
            "kafka": kafka_status
        }
    }


@router.get("/ready")
async def readiness(response: Response) -> dict:
    """Not ready (503) when Kafka is enabled and the producer has been disconnected for more than 60 s: events
    (user.deleted among them) are not leaving the service. Also reports the outbox counters."""
    ready = KafkaProducerClient.ready()
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {
        "status": "ready" if ready else "not_ready",
        "kafka_enabled": settings.KAFKA_ENABLED,
        "kafka_connected": KafkaProducerClient._producer is not None,
        "auth_outbox_pending": OutboxMetrics.pending,
        "auth_outbox_publish_failed_total": OutboxMetrics.publish_failed_total,
    }

metrics_router = APIRouter()


@metrics_router.get("/metrics", include_in_schema=False)
async def metrics() -> Response:
    """Prometheus metrics. Internal service: reachable on the cluster network only; the gateway does not route /metrics."""
    body, content_type = render_all()
    return Response(content=body, media_type=content_type)
