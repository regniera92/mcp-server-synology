"""A network error must not carry a live session id back to the caller.

Every DSM request carries `_sid=<live session id>` in its query string, and
requests/urllib3 embed the full request URL in the exception text they raise
("Max retries exceeded with url: ...&_sid=..."). Handlers pass that message
straight into a tool result, so an unreachable NAS -- the most ordinary failure
there is -- would otherwise write a live session credential into the MCP
client's conversation transcript.
"""

import pytest
import requests

from utils.synology_api import SynologyAPIClient, scrub_secrets

LIVE_SID = "LIVE_SID_abc123DEF456"


def _connection_error(url_with_sid):
    """The exact shape requests raises when the host is unreachable."""
    return requests.ConnectionError(
        f"HTTPConnectionPool(host='nas.example.com', port=5000): Max retries "
        f"exceeded with url: {url_with_sid} (Caused by NewConnectionError(...))"
    )


@pytest.mark.parametrize(
    "url",
    [
        "/webapi/entry.cgi?api=SYNO.Core.System&version=1&method=info&_sid=LIVE_SID_abc123DEF456",
        "/webapi/auth.cgi?api=SYNO.API.Auth&method=login&account=alice&passwd=hunter2",
        "/webapi/entry.cgi?_sid=LIVE_SID_abc123DEF456&sid=LIVE_SID_abc123DEF456",
        "/webapi/entry.cgi?otp_code=123456&session_id=LIVE_SID_abc123DEF456",
    ],
)
def test_scrub_secrets_masks_credentials_in_url_text(url):
    scrubbed = scrub_secrets(_connection_error(url))

    assert "LIVE_SID_abc123DEF456" not in scrubbed
    assert "hunter2" not in scrubbed
    assert "123456" not in scrubbed


def test_scrub_secrets_keeps_the_diagnosis():
    """Masking must not turn a useful error into a useless one."""
    scrubbed = scrub_secrets(
        _connection_error("/webapi/entry.cgi?method=info&_sid=LIVE_SID_abc123DEF456")
    )

    assert "_sid=***" in scrubbed
    assert "nas.example.com" in scrubbed
    assert "port=5000" in scrubbed
    assert "Max retries exceeded" in scrubbed


def test_network_failure_does_not_leak_the_sid_into_the_result():
    """The end-to-end path: a real call to a dead port, through the handler."""
    client = SynologyAPIClient("http://127.0.0.1:9", LIVE_SID, syno_token="TOK")

    # Port 9 (discard) refuses immediately -- a deterministic connection error.
    result = client.get("SYNO.Core.System", "info")

    assert result["success"] is False
    assert result["error"]["code"] == "network_error"
    rendered = repr(result)
    assert LIVE_SID not in rendered


def test_auth_logout_error_message_is_scrubbed(monkeypatch):
    """auth.synology_auth builds its own messages; they must be scrubbed too.

    It does not go through SynologyAPIClient, so the scrubbing there never saw
    it. With a GET-era URL the message carries a live `_sid`, and
    _handle_logout writes both `error.message` and the whole error dict into
    the tool result -- i.e. into the client's transcript.
    """
    import requests

    from auth.synology_auth import SynologyAuth

    leaky = requests.ConnectionError(
        "HTTPConnectionPool(host='nas.example.com', port=5000): Max retries "
        "exceeded with url: /webapi/auth.cgi?api=SYNO.API.Auth&method=logout"
        f"&_sid={LIVE_SID} (Caused by NewConnectionError(...))"
    )

    def _boom(*args, **kwargs):
        raise leaky

    import auth.synology_auth as mod

    monkeypatch.setattr(mod.requests, "post", _boom)
    monkeypatch.setattr(mod.requests, "get", _boom)

    auth = SynologyAuth("http://nas.example.com:5000")
    auth.current_session_id = LIVE_SID
    result = auth.logout()

    rendered = repr(result)
    assert result["success"] is False
    assert LIVE_SID not in rendered, "live SID reached the logout error message"
    assert "_sid=***" in result["error"]["message"]


# ---------------------------------------------------------------------------
# SECURITY_REVIEW S-03: the File Station and Download Station domains have
# their own request stacks that bypass SynologyAPIClient's scrubbing, and the
# generic dispatch sinks rendered exception text verbatim. Each of those paths
# is pinned here against a leaky connection error of the exact shape requests
# raises.
# ---------------------------------------------------------------------------


def _dead(mod, monkeypatch, leaky):
    """Make every requests verb of `mod` raise the leaky connection error."""

    def _boom(*args, **kwargs):
        raise leaky

    monkeypatch.setattr(mod.requests, "post", _boom)
    monkeypatch.setattr(mod.requests, "get", _boom)


def test_filestation_network_error_is_scrubbed(monkeypatch):
    import filestation.synology_filestation as mod
    from filestation import SynologyFileStation

    leaky = _connection_error(
        f"/webapi/entry.cgi?api=SYNO.FileStation.List&version=2&method=list_share&_sid={LIVE_SID}"
    )
    _dead(mod, monkeypatch, leaky)

    fs = SynologyFileStation("http://nas.example.com:5000", LIVE_SID)
    with pytest.raises(Exception) as excinfo:
        fs.list_shares()

    rendered = str(excinfo.value)
    assert LIVE_SID not in rendered, "live SID reached the File Station error message"
    assert "_sid=***" in rendered
    assert "network_error" in rendered


def test_filestation_upload_network_error_is_scrubbed(monkeypatch):
    import filestation.synology_filestation as mod
    from filestation import SynologyFileStation

    leaky = _connection_error(
        f"/webapi/entry.cgi?api=SYNO.FileStation.Upload&version=2&method=upload&_sid={LIVE_SID}"
    )

    class _DeadSession:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, *args, **kwargs):
            raise leaky

    monkeypatch.setattr(mod.requests, "Session", lambda: _DeadSession())

    fs = SynologyFileStation("http://nas.example.com:5000", LIVE_SID)
    with pytest.raises(Exception) as excinfo:
        fs.create_file("/tmp/scratch.txt", "hello")

    rendered = str(excinfo.value)
    assert LIVE_SID not in rendered, "live SID reached the upload error message"
    assert "_sid=***" in rendered


def test_filestation_download_network_error_is_scrubbed(monkeypatch):
    import filestation.synology_filestation as mod
    from filestation import SynologyFileStation

    leaky = _connection_error(
        f"/webapi/entry.cgi?api=SYNO.FileStation.Download&version=2&method=download&_sid={LIVE_SID}"
    )

    fs = SynologyFileStation("http://nas.example.com:5000", LIVE_SID)
    # The size probe succeeds; the streaming download call itself is dead.
    monkeypatch.setattr(fs, "get_file_info", lambda path: {"type": "file", "size": 10})
    _dead(mod, monkeypatch, leaky)

    with pytest.raises(Exception) as excinfo:
        fs.get_file_content("/tmp/scratch.txt")

    rendered = str(excinfo.value)
    assert LIVE_SID not in rendered, "live SID reached the download error message"
    assert "_sid=***" in rendered


def test_download_station_network_error_is_scrubbed(monkeypatch):
    import downloadstation.synology_downloadstation as mod
    from downloadstation import SynologyDownloadStation

    leaky = _connection_error(
        f"/webapi/entry.cgi?api=SYNO.DownloadStation.Info&version=2&method=getinfo&_sid={LIVE_SID}"
    )
    _dead(mod, monkeypatch, leaky)

    ds = SynologyDownloadStation("http://nas.example.com:5000", LIVE_SID)
    # get_info() does not raise: it catches the failure and embeds str(e) in a
    # "Limited info" note that flows straight into the tool result. The
    # scrubbing at _make_request must cover that embedding path too.
    result = ds.get_info()

    rendered = repr(result)
    assert LIVE_SID not in rendered, "live SID reached the Download Station fallback note"
    assert "_sid=***" in rendered


def test_download_station_listing_error_is_scrubbed(monkeypatch):
    import downloadstation.synology_downloadstation as mod
    from downloadstation import SynologyDownloadStation

    leaky = _connection_error(
        f"/webapi/entry.cgi?api=SYNO.FileStation.List&version=2&method=list&_sid={LIVE_SID}"
    )
    _dead(mod, monkeypatch, leaky)

    ds = SynologyDownloadStation("http://nas.example.com:5000", LIVE_SID)
    with pytest.raises(Exception) as excinfo:
        ds.list_downloaded_files("downloads")

    rendered = str(excinfo.value)
    assert LIVE_SID not in rendered, "live SID reached the listing error message"
    assert "_sid=***" in rendered


@pytest.mark.asyncio
async def test_dispatch_sinks_scrub_the_leaky_exception(tmp_path):
    """Both generic sinks: the tool result rendered by on_call_tool and the
    error field of the audit record."""
    import json

    from mcp.types import CallToolRequestParams

    from audit import AuditLog
    from mcp_server import SynologyMCPServer
    from tools import READ_ONLY, ToolSpec

    leaky = _connection_error(f"/webapi/entry.cgi?method=info&_sid={LIVE_SID}")

    srv = SynologyMCPServer.__new__(SynologyMCPServer)
    srv._tool_registry = {}
    srv.run_id = "test"
    srv.audit = AuditLog(tmp_path / "audit.jsonl", run_id="test")

    async def boom(arguments):
        raise leaky

    srv._register_tool(ToolSpec("leaky_tool", "Raises", {"type": "object", "properties": {}}, boom, READ_ONLY))
    srv.server = srv._create_server()

    entry = srv.server._request_handlers["tools/call"]
    result = await entry.handler(None, CallToolRequestParams(name="leaky_tool", arguments={}))

    rendered = "".join(block.text for block in result.content)
    assert result.is_error is True
    assert LIVE_SID not in rendered, "live SID reached the generic tool-result sink"
    assert "_sid=***" in rendered

    audit_line = json.loads((tmp_path / "audit.jsonl").read_text().strip().splitlines()[-1])
    assert audit_line["outcome"] == "error"
    assert LIVE_SID not in audit_line["error"], "live SID reached the audit error field"
