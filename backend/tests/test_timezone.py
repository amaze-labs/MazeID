"""WIFI_TIMEZONE: validated at startup, used by the shown dates and by the day boundaries."""

import datetime as dt

import pytest
from pydantic import ValidationError

from mazeid import tz
from mazeid.main import create_app
from mazeid.services import device_stats
from mazeid.web import templating
from tests.factories import sample


@pytest.fixture(autouse=True)
def _restore_zone():
    yield
    tz.configure(tz.DEFAULT_TIMEZONE)


def test_default_is_rome():
    assert sample().timezone == "Europe/Rome" == tz.local_zone().key


@pytest.mark.parametrize("name", ["", "Rome", "europe/rome", "Europe/Nowhere", "+02:00"])
def test_unknown_names_refused(name):
    with pytest.raises(ValidationError, match="WIFI_TIMEZONE"):
        sample(timezone=name)


def test_create_app_applies_the_zone_to_dates_and_days(web_settings):
    moment = dt.datetime(2026, 1, 1, 23, 30, tzinfo=dt.UTC)
    assert templating._days_until(moment, moment - dt.timedelta(hours=1)) == 1  # Rome: 2 January
    create_app(web_settings.model_copy(update={"timezone": "America/New_York"}))
    assert tz.local_zone().key == "America/New_York"
    assert templating._days_until(moment, moment - dt.timedelta(hours=1)) == 0
    assert device_stats.window_days(moment)[-1] == dt.date(2026, 1, 1)
