from __future__ import annotations

import pytest
from servers import CA, Site, make_ca


@pytest.fixture(scope="session")
def ca(tmp_path_factory) -> CA:
    return make_ca(tmp_path_factory.mktemp("ca"))


@pytest.fixture
def serve(ca):
    """serve(routes, days=90, tls=True) -> running Site; stopped after the test."""
    started: list[Site] = []

    def _serve(routes=None, *, days: int = 90, tls: bool = True, default=None) -> Site:
        site = Site(routes=dict(routes or {}))
        if default is not None:
            site.default = default
        cert = ca.leaf(f"leaf{len(started)}-{id(site)}", days) if tls else None
        started.append(site.start(cert))
        return site

    yield _serve
    for site in started:
        site.stop()
