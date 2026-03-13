"""
Celery application configuration for PeriScope.
All async task execution flows through this Celery instance.
"""

from celery import Celery
from config import settings

celery_app = Celery(
    "periscope",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=settings.SCAN_GLOBAL_TIMEOUT,
    task_time_limit=settings.SCAN_GLOBAL_TIMEOUT + 60,
)

# Explicitly import task modules so Celery registers them
import tasks.recon_tasks  # noqa: F401
