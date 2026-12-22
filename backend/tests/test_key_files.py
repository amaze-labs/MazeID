"""The startup report about key and certificate files the process cannot read."""

import logging
import os

import pytest

from mazeid.key_files import file_problems, log_file_problems
from mazeid.main import create_app
from tests.factories import sample

pytestmark = pytest.mark.skipif(os.getuid() == 0, reason="root reads any file")


def _files(tmp_path):
    ok, locked = tmp_path / "ok.crt", tmp_path / "locked.key"
    ok.write_text("cert")
    locked.write_text("SECRET-KEY-BYTES")
    locked.chmod(0)
    return str(ok), str(locked), str(tmp_path / "absent.key")


def test_reports_missing_and_unreadable_files_only(tmp_path):
    ok, locked, absent = _files(tmp_path)
    s = sample(
        issuing_cert_path=ok,
        issuing_key_path=locked,
        profile_signer_key_path=absent,
        extra_issuing_cert_paths=[ok, str(tmp_path)],
        root_cert_path="",
        profile_signer_cert_path="",
    )
    assert [(p.setting, p.path, p.reason) for p in file_problems(s)] == [
        ("WIFI_ISSUING_KEY_PATH", locked, "unreadable"),
        ("WIFI_EXTRA_ISSUING_CERT_PATHS", str(tmp_path), "unreadable"),
        ("WIFI_PROFILE_SIGNER_KEY_PATH", absent, "missing"),
    ]


def test_logs_one_error_per_file_with_path_and_uid(tmp_path, caplog):
    ok, locked, _ = _files(tmp_path)
    s = sample(
        issuing_cert_path=ok,
        issuing_key_path=locked,
        root_cert_path="",
        profile_signer_cert_path="",
        profile_signer_key_path="",
    )
    with caplog.at_level(logging.ERROR, logger="mazeid.key_files"):
        log_file_problems(s)
    (record,) = caplog.records
    message = record.getMessage()
    assert record.levelno == logging.ERROR
    assert locked in message and f"uid {os.getuid()}" in message
    assert "SECRET-KEY-BYTES" not in message


async def test_startup_logs_and_does_not_fail(tmp_path, caplog, web_settings, session):
    _, locked, _ = _files(tmp_path)
    app = create_app(web_settings.model_copy(update={"issuing_key_path": locked}))
    with caplog.at_level(logging.ERROR, logger="mazeid.key_files"):
        async with app.router.lifespan_context(app):
            pass
    assert [r for r in caplog.records if locked in r.getMessage()]
