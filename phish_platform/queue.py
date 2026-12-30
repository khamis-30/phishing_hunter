"""Putting scans in the queue. Used by the API and by the scheduler."""
from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from .models import Brand, Scan


def enqueue(db: Session, brand: Brand, *, trigger: str = "manual", user_id: uuid.UUID | None = None,
            retry_of: uuid.UUID | None = None, overrides: dict | None = None) -> Scan:
    """Add a scan with a copy of the brand's settings, so later edits do not change it.

    Raises IntegrityError if this brand already has a scan waiting or running.
    """
    scan = Scan(id=uuid.uuid4(), org_id=brand.org_id, brand_id=brand.id, trigger=trigger, requested_by=user_id,
                retry_of=retry_of, status="queued", options={
                    "use_ct": brand.use_ct, "fetch_pages": brand.fetch_pages, "techniques": brand.techniques,
                    "tlds": brand.tlds, "keywords": brand.keywords, **(overrides or {})})
    db.add(scan)
    db.flush()
    return scan
