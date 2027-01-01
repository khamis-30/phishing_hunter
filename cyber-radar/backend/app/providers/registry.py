from . import abuseipdb, cisa, cloudflare, otx, ripe
from .base import Dataset, ProviderSpec

PROVIDERS: dict[str, ProviderSpec] = {
    s.id: s for s in (cloudflare.SPEC, ripe.SPEC, ripe.LIVE_SPEC, cisa.SPEC, otx.SPEC, abuseipdb.SPEC)
}
# Findings made by this platform are stored like any other source, under their own name.
PLATFORM_ID = "platform"


def find(provider_id: str, dataset_id: str) -> tuple[ProviderSpec, Dataset]:
    spec = PROVIDERS[provider_id]
    return spec, next(d for d in spec.datasets if d.id == dataset_id)


def readiness(spec: ProviderSpec) -> str | None:
    """Why a provider cannot run right now, or None when it can."""
    if not spec.enabled():
        return "disabled"
    return None if spec.configured() else "not_configured"
