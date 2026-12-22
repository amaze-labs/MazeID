"""Markup hooks the rest of the suite and the pages rely on stay in the new shell."""

import pytest

from tests.factories import auth_client, make_user


@pytest.mark.parametrize(
    "path",
    ["/devices", "/devices/new", "/admin", "/admin/security"],
)
async def test_existing_hooks_render(web_settings, session, path):
    admin = await make_user(session, groups=("wifi-admin",))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get(path)
    assert r.status_code == 200
    assert f'<a href="{path}" class="nav-item" aria-current="page"' in r.text
    assert r.text.count('aria-current="page"') >= 1
    assert 'id="main"' in r.text and 'class="skip"' in r.text
