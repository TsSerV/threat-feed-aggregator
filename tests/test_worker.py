from pathlib import Path

import pytest
import structlog

from threat_feed_aggregator import worker
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import SourcesError

SOURCE = (
    "- {{id: {id}, adapter: rss, url: 'https://example.com/{id}', category: news, enabled: {on}}}\n"
)


def test_it_reports_how_many_sources_it_has(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TFA_CONFIG_DIR", str(tmp_path))
    (tmp_path / "sources.yaml").write_text(
        SOURCE.format(id="a", on="true")
        + SOURCE.format(id="b", on="false")
        + SOURCE.format(id="c", on="true")
    )

    with structlog.testing.capture_logs() as logs:
        worker.run(load_settings())

    assert logs[0] == {"event": "sources loaded", "log_level": "info", "total": 3, "enabled": 2}


def test_it_does_not_start_with_a_rejected_sources_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TFA_CONFIG_DIR", str(tmp_path))

    with pytest.raises(SourcesError):
        worker.run(load_settings())
