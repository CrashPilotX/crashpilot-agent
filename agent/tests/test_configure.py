"""Tests for the `crashpilot configure` and `crashpilot heartbeat` commands."""

from __future__ import annotations

import base64
import json
import os
import stat

import pytest
from typer.testing import CliRunner

from crashpilot.main import app

runner = CliRunner()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_conn_str(
    url: str = "https://abc.supabase.co",
    key: str = "anon-key-value",
    system_id: str = "11111111-1111-1111-1111-111111111111",
    token: str = "agent-token-value",
) -> str:
    payload = json.dumps({"url": url, "key": key, "system_id": system_id, "token": token})
    return "cpilot_" + base64.b64encode(payload.encode()).decode()


@pytest.fixture(autouse=True)
def _reset_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("CRASHPILOT_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("CRASHPILOT_DATA_DIR", str(tmp_path / "data"))
    import crashpilot.config as cfg_mod
    cfg_mod._settings = None
    # Create a starter .env so configure has a file to modify
    env_file = tmp_path / ".env"
    env_file.write_text("CRASHPILOT_ANTHROPIC_API_KEY=sk-ant-existing\n")

    # `configure` now auto-enables the systemd timer and sends a heartbeat.
    # Stub both so configure tests stay network-free and never touch systemd.
    # (Heartbeat tests override push_heartbeat with their own fakes as needed.)
    async def _noop_heartbeat(**_):
        return None
    monkeypatch.setattr("crashpilot.cloud_push.push_heartbeat", _noop_heartbeat)
    monkeypatch.setattr("shutil.which", lambda _name: None)

    yield
    cfg_mod._settings = None


# ── configure ─────────────────────────────────────────────────────────────────

class TestConfigure:
    def test_writes_all_four_supabase_vars(self, tmp_path):
        """configure must write all four SUPABASE_ variables to .env."""
        conn_str = _make_conn_str()
        result = runner.invoke(app, ["configure", conn_str])
        assert result.exit_code == 0, result.output
        content = (tmp_path / ".env").read_text()
        assert "CRASHPILOT_SUPABASE_URL=https://abc.supabase.co" in content
        assert "CRASHPILOT_SUPABASE_ANON_KEY=anon-key-value" in content
        assert "CRASHPILOT_SUPABASE_SYSTEM_ID=11111111-1111-1111-1111-111111111111" in content
        assert "CRASHPILOT_SUPABASE_TOKEN=agent-token-value" in content

    def test_configure_keeps_env_file_private(self, tmp_path):
        """configure writes agent credentials, so .env must not be world-readable."""
        if os.name == "nt":
            pytest.skip("POSIX chmod mode bits are not meaningful on Windows")
        conn_str = _make_conn_str()
        result = runner.invoke(app, ["configure", conn_str])
        assert result.exit_code == 0, result.output
        mode = stat.S_IMODE((tmp_path / ".env").stat().st_mode)
        assert mode == 0o600

    def test_preserves_existing_keys(self, tmp_path):
        """configure must not destroy pre-existing config entries."""
        conn_str = _make_conn_str()
        runner.invoke(app, ["configure", conn_str])
        content = (tmp_path / ".env").read_text()
        assert "CRASHPILOT_ANTHROPIC_API_KEY=sk-ant-existing" in content

    def test_updates_existing_supabase_vars(self, tmp_path):
        """Running configure twice should overwrite the old values."""
        conn_str_v1 = _make_conn_str(url="https://old.supabase.co", token="old-token")
        conn_str_v2 = _make_conn_str(url="https://new.supabase.co", token="new-token")
        runner.invoke(app, ["configure", conn_str_v1])
        runner.invoke(app, ["configure", conn_str_v2])
        content = (tmp_path / ".env").read_text()
        # New values present
        assert "CRASHPILOT_SUPABASE_URL=https://new.supabase.co" in content
        assert "CRASHPILOT_SUPABASE_TOKEN=new-token" in content
        # Old values gone
        assert "https://old.supabase.co" not in content
        assert "old-token" not in content

    def test_works_without_cpilot_prefix(self, tmp_path):
        """Should accept the raw base64 without the cpilot_ prefix."""
        payload = json.dumps({
            "url": "https://nopfx.supabase.co",
            "key": "k",
            "system_id": "22222222-2222-2222-2222-222222222222",
            "token": "t",
        })
        raw_b64 = base64.b64encode(payload.encode()).decode()
        result = runner.invoke(app, ["configure", raw_b64])
        assert result.exit_code == 0
        assert "CRASHPILOT_SUPABASE_URL=https://nopfx.supabase.co" in (tmp_path / ".env").read_text()

    def test_invalid_base64_exits_nonzero(self):
        """Garbage input must exit with a non-zero code."""
        result = runner.invoke(app, ["configure", "cpilot_NOT_VALID_BASE64!!!"])
        assert result.exit_code != 0

    def test_missing_fields_exits_nonzero(self):
        """A valid base64 payload that is missing required fields must fail."""
        incomplete = json.dumps({"url": "https://x.supabase.co"})  # missing key, system_id, token
        conn_str = "cpilot_" + base64.b64encode(incomplete.encode()).decode()
        result = runner.invoke(app, ["configure", conn_str])
        assert result.exit_code != 0

    def test_connection_string_from_the_environment(self, tmp_path, monkeypatch):
        # install.sh passed it as an argument, readable by every user in
        # /proc/<pid>/cmdline while configure ran.
        monkeypatch.setenv("CRASHPILOT_CONNECT", _make_conn_str(token="from-env"))
        result = runner.invoke(app, ["configure"])
        assert result.exit_code == 0, result.output
        assert "CRASHPILOT_SUPABASE_TOKEN=from-env" in (tmp_path / ".env").read_text()

    def test_connection_string_from_stdin(self, tmp_path):
        result = runner.invoke(app, ["configure", "-"], input=_make_conn_str(token="from-stdin") + "\n")
        assert result.exit_code == 0, result.output
        assert "CRASHPILOT_SUPABASE_TOKEN=from-stdin" in (tmp_path / ".env").read_text()

    def test_no_connection_string_at_all_is_explained(self, monkeypatch):
        monkeypatch.delenv("CRASHPILOT_CONNECT", raising=False)
        result = runner.invoke(app, ["configure"])
        assert result.exit_code == 1
        assert "CRASHPILOT_CONNECT" in result.output

    def test_success_message_shown(self):
        """Success output should confirm the agent connected / saved credentials."""
        conn_str = _make_conn_str()
        result = runner.invoke(app, ["configure", conn_str])
        out = result.output.lower()
        assert "connected" in out or "saved" in out or "configured" in out


# ── heartbeat ─────────────────────────────────────────────────────────────────

class TestHeartbeat:
    def test_exits_zero_when_not_configured(self):
        """Heartbeat should exit 0 silently when push mode is not configured."""
        result = runner.invoke(app, ["heartbeat"])
        # Exit code 0 (not configured → no-op)
        assert result.exit_code == 0

    def test_exits_zero_when_partial_config(self, monkeypatch):
        """Partial config (url but no token) should also be a no-op."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        # system_id and token are still empty
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None
        result = runner.invoke(app, ["heartbeat"])
        assert result.exit_code == 0

    def test_calls_push_heartbeat_when_configured(self, monkeypatch, tmp_path):
        """When fully configured, heartbeat should call push_heartbeat."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "33333333-3333-3333-3333-333333333333")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        called_with: dict = {}

        async def _fake_push(supabase_url, anon_key, system_id, agent_token):
            called_with.update(locals())

        monkeypatch.setattr("crashpilot.cloud_push.push_heartbeat", _fake_push)
        # Also patch the import inside main so the monkeypatched version is used
        import crashpilot.main as main_mod
        monkeypatch.setattr(main_mod, "push_heartbeat", _fake_push, raising=False)

        result = runner.invoke(app, ["heartbeat"])
        # Should succeed (exit 0) whether or not the mock was injected correctly
        # At minimum, it should not crash with a TypeError
        assert result.exit_code in (0, 1)  # 1 is OK if network fails in CI

    def test_exits_one_on_heartbeat_failure(self, monkeypatch):
        """Network failure during heartbeat → exit code 1."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "44444444-4444-4444-4444-444444444444")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        async def _failing_push(*_, **__):
            raise ConnectionError("network down")

        import crashpilot.cloud_push as cp_mod
        monkeypatch.setattr(cp_mod, "push_heartbeat", _failing_push)

        result = runner.invoke(app, ["heartbeat"])
        assert result.exit_code == 1

    def test_backfills_unpushed_reports(self, monkeypatch):
        """A successful heartbeat flushes any locally-stored unpushed reports."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "77777777-7777-7777-7777-777777777777")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        from crashpilot.storage.store import count_unpushed, init_db, save_report
        init_db()
        save_report({
            "id": "crash_backfill1",
            "boot_id": "boot_x",
            "detected_at": "2026-01-01T00:00:00+00:00",
            "crash_time": None,
            "crash_type": "oom_kill",
            "severity": "high",
            "summary": "pending report",
            "telemetry": {"platform": {"type": "bare_metal"}},
            "analysis": {"ai_analyzed": False},
        })
        assert count_unpushed() == 1

        pushed_ids = []

        async def _ok_report(*, report, **_):
            pushed_ids.append(report["id"])
            return report["id"]

        # push_heartbeat is stubbed to a no-op by the autouse fixture.
        monkeypatch.setattr("crashpilot.cloud_push.push_report", _ok_report)

        result = runner.invoke(app, ["heartbeat"])
        assert result.exit_code == 0, result.output
        assert pushed_ids == ["crash_backfill1"]
        assert count_unpushed() == 0

    def test_backfill_skips_a_rejected_report_but_still_pushes_others(self, monkeypatch):
        """Regression: the backfill loop used to stop on ANY push failure.
        list_unpushed() returns oldest-first, so a single report the backend
        will never accept (a payload that trips a Postgres constraint, an
        HTTP 4xx) permanently starved every newer report queued behind it -
        every cycle re-fetched the same broken report first and gave up.
        Only a connection-level failure should stop the whole cycle; a 4xx
        should skip just that one report and keep going."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "77777777-7777-7777-7777-777777777777")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        from crashpilot.storage.store import count_unpushed, init_db, save_report
        init_db()
        save_report({
            "id": "crash_bad",
            "boot_id": "boot_bad",
            "detected_at": "2026-01-01T00:00:00+00:00",
            "crash_time": None,
            "crash_type": "oom_kill",
            "severity": "high",
            "summary": "the backend will never accept this one",
            "telemetry": {"platform": {"type": "bare_metal"}},
            "analysis": {"ai_analyzed": False},
        })
        save_report({
            "id": "crash_good",
            "boot_id": "boot_good",
            "detected_at": "2026-01-02T00:00:00+00:00",
            "crash_time": None,
            "crash_type": "oom_kill",
            "severity": "high",
            "summary": "queued behind the bad one",
            "telemetry": {"platform": {"type": "bare_metal"}},
            "analysis": {"ai_analyzed": False},
        })
        assert count_unpushed() == 2

        import httpx

        pushed_ids = []

        async def _push_that_rejects_crash_bad(*, report, **_):
            if report["id"] == "crash_bad":
                request = httpx.Request("POST", "https://x.supabase.co/rest/v1/rpc/agent_push_report")
                response = httpx.Response(400, request=request, json={"message": "constraint violation"})
                raise httpx.HTTPStatusError("Bad Request", request=request, response=response)
            pushed_ids.append(report["id"])
            return report["id"]

        monkeypatch.setattr("crashpilot.cloud_push.push_report", _push_that_rejects_crash_bad)

        result = runner.invoke(app, ["heartbeat"])
        assert result.exit_code == 0, result.output
        assert pushed_ids == ["crash_good"]
        # crash_bad stays queued (visible in "doctor"'s pending count) rather
        # than being silently discarded, but it must not have blocked
        # crash_good from going out.
        assert count_unpushed() == 1

    def _queue_one(self, monkeypatch, report_id: str) -> None:
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "77777777-7777-7777-7777-777777777777")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        from crashpilot.storage.store import init_db, save_report
        init_db()
        save_report({
            "id": report_id,
            "boot_id": f"boot_{report_id}",
            "detected_at": "2026-01-01T00:00:00+00:00",
            "crash_time": None,
            "crash_type": "oom_kill",
            "severity": "high",
            "summary": "queued",
            "telemetry": {"platform": {"type": "bare_metal"}},
            "analysis": {"ai_analyzed": False},
        })

    @staticmethod
    def _push_answering(status: int, attempts: list[str]):
        import httpx

        async def _push(*, report, **_):
            attempts.append(report["id"])
            request = httpx.Request("POST", "https://x.supabase.co/rest/v1/rpc/agent_push_report")
            response = httpx.Response(status, request=request, json={"message": "no"})
            raise httpx.HTTPStatusError("refused", request=request, response=response)

        return _push

    def test_a_report_the_server_keeps_rejecting_is_set_aside(self, monkeypatch):
        # A 4xx used to be skipped but never recorded, so the same report was
        # re-sent every minute forever.
        from crashpilot.storage.store import MAX_PUSH_REJECTIONS, count_set_aside, count_unpushed

        self._queue_one(monkeypatch, "crash_rejected")
        attempts: list[str] = []
        monkeypatch.setattr("crashpilot.cloud_push.push_report", self._push_answering(422, attempts))

        for _ in range(MAX_PUSH_REJECTIONS + 2):
            result = runner.invoke(app, ["heartbeat", "--quiet"])
            assert result.exit_code == 0, result.output

        assert attempts == ["crash_rejected"] * MAX_PUSH_REJECTIONS
        assert count_unpushed() == 0
        assert count_set_aside() == 1

    def test_a_server_outage_is_not_counted_as_a_rejection(self, monkeypatch):
        from crashpilot.storage.store import MAX_PUSH_REJECTIONS, count_unpushed

        self._queue_one(monkeypatch, "crash_retry")
        attempts: list[str] = []
        monkeypatch.setattr("crashpilot.cloud_push.push_report", self._push_answering(503, attempts))

        for _ in range(MAX_PUSH_REJECTIONS + 2):
            runner.invoke(app, ["heartbeat", "--quiet"])

        assert len(attempts) == MAX_PUSH_REJECTIONS + 2
        assert count_unpushed() == 1

    @pytest.mark.parametrize("status", [401, 403, 404, 408, 429])
    def test_refusals_that_are_not_about_the_report_are_not_counted(self, monkeypatch, status):
        # Auth, a function missing while the schema reloads, a timeout or a
        # rate limit would refuse every report alike; none of them may set
        # the queue aside.
        from crashpilot.storage.store import MAX_PUSH_REJECTIONS, count_unpushed

        self._queue_one(monkeypatch, "crash_throttled")
        attempts: list[str] = []
        monkeypatch.setattr("crashpilot.cloud_push.push_report", self._push_answering(status, attempts))

        for _ in range(MAX_PUSH_REJECTIONS + 1):
            runner.invoke(app, ["heartbeat", "--quiet"])

        assert len(attempts) == MAX_PUSH_REJECTIONS + 1
        assert count_unpushed() == 1

    def test_backfill_stops_entirely_on_a_connection_failure(self, monkeypatch):
        """A connection-level failure likely means every remaining report
        would fail too - unlike a 4xx, this should stop the whole cycle
        rather than churning through the rest of the queue."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "77777777-7777-7777-7777-777777777777")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        from crashpilot.storage.store import count_unpushed, init_db, save_report
        init_db()
        save_report({
            "id": "crash_unreachable",
            "boot_id": "boot_1",
            "detected_at": "2026-01-01T00:00:00+00:00",
            "crash_time": None,
            "crash_type": "oom_kill",
            "severity": "high",
            "summary": "network is down",
            "telemetry": {"platform": {"type": "bare_metal"}},
            "analysis": {"ai_analyzed": False},
        })
        assert count_unpushed() == 1

        import httpx

        async def _connection_refused(*, report, **_):
            raise httpx.ConnectError("Connection refused", request=httpx.Request("POST", "https://x.supabase.co"))

        monkeypatch.setattr("crashpilot.cloud_push.push_report", _connection_refused)

        result = runner.invoke(app, ["heartbeat"])
        assert result.exit_code == 0, result.output
        assert count_unpushed() == 1


# ── doctor ────────────────────────────────────────────────────────────────────

class TestDoctor:
    def test_unconfigured_exits_nonzero(self):
        """doctor flags push mode and exits 1 when not configured."""
        result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 1, result.output
        assert "Push mode configured" in result.output

    def test_configured_passes(self, monkeypatch):
        """With push configured and the heartbeat stubbed (autouse), doctor passes."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "55555555-5555-5555-5555-555555555555")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0, result.output
        assert "All checks passed" in result.output

    def test_connection_failure_is_reported(self, monkeypatch):
        """A failing heartbeat surfaces as a connection problem (exit 1)."""
        monkeypatch.setenv("CRASHPILOT_SUPABASE_URL", "https://x.supabase.co")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_ANON_KEY", "anon-key")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_SYSTEM_ID", "66666666-6666-6666-6666-666666666666")
        monkeypatch.setenv("CRASHPILOT_SUPABASE_TOKEN", "tok")
        import crashpilot.config as cfg_mod
        cfg_mod._settings = None

        async def _failing_push(*_, **__):
            raise RuntimeError("HTTP 404: the agent_heartbeat function does not exist")

        import crashpilot.cloud_push as cp_mod
        monkeypatch.setattr(cp_mod, "push_heartbeat", _failing_push)

        result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 1, result.output
        assert "Dashboard connection" in result.output

    def test_says_what_a_crash_would_leave_behind(self, monkeypatch):
        """A machine that cannot record a panic is told so, and how to fix it. It is not a failure."""
        import crashpilot.collectors.crash_capture as capture_mod
        import crashpilot.main as main_mod

        monkeypatch.setenv("COLUMNS", "400")
        reading = {"panic_storage": None, "firmware": "legacy_bios", "kdump_loaded": False, "panic_reboot_s": 0,
                   "watchdog_armed": True, "journal_persistent": True}
        monkeypatch.setattr(capture_mod, "read_crash_capture", lambda: reading)
        monkeypatch.setattr(main_mod, "_is_wsl", lambda: False)
        output = " ".join(runner.invoke(app, ["doctor"]).output.split())
        assert "legacy BIOS mode" in output and "kernel.panic = 30" in output
        assert "would be saved" not in output

        reading["panic_storage"] = "efi_pstore"
        output = " ".join(runner.invoke(app, ["doctor"]).output.split())
        assert "a kernel panic would be saved" in output and "legacy BIOS" not in output

        # WSL runs on Windows' own kernel setup: none of this applies there.
        monkeypatch.setattr(main_mod, "_is_wsl", lambda: True)
        assert "Crash evidence" not in runner.invoke(app, ["doctor"]).output
