import ipaddress
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.config import Settings  # noqa: E402
from tests.fixtures import lab_server  # noqa: E402

H = {"X-CyberX-PT": "1"}


@pytest.fixture(scope="session")
def lab():
    srv, port = lab_server.start(0)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


@pytest.fixture
def lab_log():
    lab_server.LabHandler.log.clear()
    lab_server.LabHandler.slow_delay = 0.0
    return lab_server.LabHandler.log


def make_settings(tmp_path, mock_tools=True, lab=True) -> Settings:
    s = Settings()
    s.db_path = str(tmp_path / "ws.db")
    s.port = 1  # never equal to the lab port
    s.api_token = ""
    s.mock_tools = mock_tools
    s.lab_networks = [ipaddress.ip_network("127.0.0.1/32")] if lab else []
    s.target_allowlist = []
    s.tool_dirs = []
    return s


@pytest.fixture
def client(tmp_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(tmp_path))
    app.state.registry.refresh(force=True)
    with TestClient(app) as c:
        c.app_state = app.state
        yield c
