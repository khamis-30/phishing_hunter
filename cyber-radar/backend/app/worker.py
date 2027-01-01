"""Celery application. Beat asks every 15 seconds which datasets are due. Workers collect them."""

from celery import Celery
from celery.signals import worker_ready

from . import pipeline
from .cache import get_redis
from .config import get_settings
from .logs import setup_logging

setup_logging()
app = Celery("cyber_radar", broker=get_settings().redis_url)
app.conf.update(
    task_ignore_result=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=pipeline.LOCK_SECONDS,
    task_soft_time_limit=pipeline.LOCK_SECONDS - 60,
    broker_transport_options={"visibility_timeout": pipeline.LOCK_SECONDS * 2},
    broker_connection_retry_on_startup=True,
    worker_hijack_root_logger=False,
    timezone="UTC",
    beat_schedule={
        "schedule-due": {"task": "radar.schedule_due", "schedule": 15.0, "options": {"expires": 15}},
        "enrich": {"task": "radar.enrich", "schedule": 3600.0, "options": {"expires": 3600}},
        "cleanup": {"task": "radar.cleanup", "schedule": 21600.0, "options": {"expires": 21600}},
    },
)


@worker_ready.connect
def _forget_old_queue_marks(**_: object) -> None:
    for key in get_redis().scan_iter("queued:*"):
        get_redis().delete(key)


@app.task(name="radar.schedule_due")
def schedule_due() -> None:
    for provider, dataset in pipeline.due():
        # The mark stops a slow queue from filling up with copies of the same job.
        if get_redis().set(f"queued:{provider}:{dataset}", "1", nx=True, ex=pipeline.LOCK_SECONDS):
            collect.delay(provider, dataset)


@app.task(name="radar.collect")
def collect(provider: str, dataset: str) -> None:
    try:
        pipeline.collect(provider, dataset)
    finally:
        get_redis().delete(f"queued:{provider}:{dataset}")


@app.task(name="radar.enrich")
def enrich() -> None:
    pipeline.enrich_indicators()
    pipeline.name_networks()


@app.task(name="radar.cleanup")
def cleanup() -> None:
    pipeline.cleanup()
