"""The worker role. It reads the sources; polling them arrives in later changes."""

import structlog

from threat_feed_aggregator.settings import Settings
from threat_feed_aggregator.sources import load_sources

log = structlog.stdlib.get_logger()


def run(settings: Settings) -> None:
    sources = load_sources(settings.config_dir)
    log.info(
        "sources loaded",
        total=len(sources),
        enabled=sum(source.enabled for source in sources),
    )
    log.warning("not implemented yet")
