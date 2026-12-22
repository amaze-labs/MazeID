# Visual check of the portal pages

`scripts/ui_snapshots.py` renders every page with sample data and saves a screenshot of each at
1440, 834, 390 and 360 px wide, in the light and the dark theme. Use it to compare the pages with
the design mockup after a change to the templates or the stylesheet. It is not part of the test
suite and needs no network beyond the first browser download.

## What it needs

- The throwaway test Postgres the suite uses, on `localhost:55439`, for example
  `docker run -d --name mazeid-test-db -p 127.0.0.1:55439:5432 -e POSTGRES_USER=wifi
  -e POSTGRES_PASSWORD=wifi postgres:17-alpine`. The
  script **drops and recreates every table** in it, so do not run it while the tests run. It
  refuses any other database, like the suite.
- Playwright for Python and its Chromium, installed on the fly by `uv` (nothing is added to the
  project's dependencies):

  ```sh
  cd backend
  uv run --with playwright python -m playwright install chromium   # once per machine
  ```

## Run

```sh
cd backend
uv run --with playwright python scripts/ui_snapshots.py
```

Screenshots go to `mazeid-ui-shots/` in the system temporary directory, never into the
repository. Options:

- `--out DIR` another directory (must be outside the repository);
- `--only owner-devices admin-sites` some pages only (names below);
- `--widths 1440 390` and `--themes dark` fewer captures;
- `--lang en` the English interface (default: Italian, whose texts are longer);
- `--viewport-only` the first 900 px of each page instead of all of it.

The images in `docs/images/` are captures of this script with
`--lang en --widths 1440 --viewport-only`: take them again after a visible change.

File names are `<page>-<width>-<theme>.png`. Each capture is one viewport as tall as the page, so
the sticky sidebar spans it as on screen. Animations are off (reduced motion).

The script ends with one `HORIZONTAL SCROLL:` line per page that is wider than its viewport, or has
a visible element past the right edge, and exits with status 1 when there is any. At 360 px no
page may scroll sideways.

## The sample data

Dev settings with the sample installation's names (`tests/factories.py`), a throwaway PKI made in
a temporary directory, two sites (`Home`, `Office`) and four people: an admin, an owner with four
devices in different states (one to reinstall after a profile change, one revoked), a newcomer
with no devices and a guest with a 40-character device name. Some devices are connected now, one
is on an access point that sends no accounting (state unknown). Times are relative to the start of
the current hour, so two runs in the same hour give the same pictures except for random values
(serials, fingerprints, passwords, link tokens).

Pages that come after a form (certificate ready, link ready, link confirmation, the Profili and
Siti confirmation dialogs) are reached by submitting the form; what the form created is deleted
again after each capture, so every capture sees the same data. The `*-confirm` captures with a
popover open the first visible confirmation button.
