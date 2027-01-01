"""Draws static/favicon.png from static/favicon.svg.

The drawing is the icon. The picture is the same icon for a browser that takes no drawing
as one, and it is made here so that it can be made again: run this after a change to the
drawing, and `make browser` then checks that the two show the same.

    uv run python scripts/draw_favicon.py
"""

from pathlib import Path

from playwright.sync_api import sync_playwright

STATIC = Path(__file__).parent.parent / "src" / "threat_feed_aggregator" / "static"
# The size a browser asks for where a tab shows 16 points on a dense screen.
SIZE = 32


def main() -> None:
    drawing = (STATIC / "favicon.svg").read_text()
    page_of_the_icon = (
        f"<style>html, body {{ margin: 0 }} svg {{ display: block; width: {SIZE}px }}</style>"
        + drawing
    )
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": SIZE, "height": SIZE}, device_scale_factor=1)
        page.set_content(page_of_the_icon)
        # Without a background, so that the round corners show what is behind them.
        page.screenshot(path=STATIC / "favicon.png", omit_background=True)
        browser.close()


if __name__ == "__main__":
    main()
