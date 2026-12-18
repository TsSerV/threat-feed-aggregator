"""The web role: the dashboard, and the only part that accepts requests.

It is private. Until there is a login it is meant for the loopback interface only, and it
answers only requests made for a loopback host name.

Pages are rendered here from templates that escape everything. Nothing is inline and nothing
is loaded from another site, so the content security policy can refuse all of that.
"""

import re
import signal
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from http import HTTPStatus
from pathlib import Path

import structlog
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from threat_feed_aggregator.database import create_database_engine
from threat_feed_aggregator.settings import Settings

log = structlog.stdlib.get_logger()

PACKAGE = Path(__file__).parent

# docs/architecture.md, section 9. Nothing from another site, nothing inline, no framing.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    # A link in the dashboard does not tell the site it leads to where the reader came from.
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    # For browsers that do not know frame-ancestors.
    "X-Frame-Options": "DENY",
    "Permissions-Policy": (
        "camera=(), geolocation=(), microphone=(), payment=(), usb=(), browsing-topics=()"
    ),
}

# The names this machine has for itself, with an optional port.
LOOPBACK_HOST = re.compile(r"(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?", re.IGNORECASE)

ERROR_MESSAGES = {
    HTTPStatus.NOT_FOUND: "There is no page at this address.",
    HTTPStatus.METHOD_NOT_ALLOWED: "This page can only be read.",
}


class Guard:
    """Wraps every request: refuses the ones for another host name, and adds the headers.

    The dashboard listens on the loopback interface, but a page on any site can make the
    browser send a request there. It cannot read the answer, unless that site points its own
    name at 127.0.0.1: then the browser takes the dashboard for a part of the site. Such a
    request still carries the site's name in its Host header, so it is refused here.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                _add_headers(MutableHeaders(scope=message), scope["path"], message["status"])
            await send(message)

        hosts = [value for name, value in scope["headers"] if name == b"host"]
        if len(hosts) != 1 or not LOOPBACK_HOST.fullmatch(hosts[0].decode("latin-1")):
            refusal = PlainTextResponse("This address is not served here.\n", status_code=400)
            await refusal(scope, receive, send_with_headers)
            return
        await self.app(scope, receive, send_with_headers)


def _add_headers(headers: MutableHeaders, path: str, status: int) -> None:
    for name, value in SECURITY_HEADERS.items():
        headers[name] = value
    if path.startswith("/static/") and status in (HTTPStatus.OK, HTTPStatus.NOT_MODIFIED):
        # Kept, but checked with the server on every use, so an upgrade shows at once.
        headers["Cache-Control"] = "no-cache"
    else:
        # A page shows what the reader's stack is. No cache keeps a copy of it.
        headers["Cache-Control"] = "no-store"


def create_app(settings: Settings) -> FastAPI:
    engine = create_database_engine(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    # No interactive documentation and no description of an API: there is no API.
    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        # An address either has a page or it has not: no redirect to a guessed one.
        redirect_slashes=False,
        lifespan=lifespan,
    )
    app.add_middleware(Guard)
    app.state.engine = engine
    app.state.templates = templates = Jinja2Templates(
        env=Environment(
            loader=FileSystemLoader(PACKAGE / "templates"),
            # For every template, whatever its file name: all text in the database came
            # from a feed.
            autoescape=True,
            # A misspelt name in a template is an error, not an empty space on the page.
            undefined=StrictUndefined,
        )
    )
    app.mount("/static", StaticFiles(directory=PACKAGE / "static"), name="static")

    @app.get("/")
    def today(request: Request) -> Response:
        return templates.TemplateResponse(request, "today.html")

    @app.get("/health")
    def health() -> Response:
        """For the container health check: the server answers and the database is migrated."""
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1 FROM alembic_version"))
        except SQLAlchemyError:
            return PlainTextResponse("the database cannot be read\n", status_code=503)
        return PlainTextResponse("ok\n")

    def error_page(request: Request, status: int, title: str, message: str) -> Response:
        # The page never repeats the address that was asked for.
        context = {"title": title, "message": message}
        return templates.TemplateResponse(request, "error.html", context, status_code=status)

    @app.exception_handler(HTTPException)
    def http_error(request: Request, error: HTTPException) -> Response:
        status = HTTPStatus(error.status_code)
        message = ERROR_MESSAGES.get(status, "The request could not be answered.")
        return error_page(request, status, status.phrase.capitalize(), message)

    @app.exception_handler(Exception)
    def unexpected_error(request: Request, _error: Exception) -> Response:
        # The server logs the error itself. The reader is told nothing about it.
        response = error_page(
            request, 500, "Something went wrong", "The error has been logged. Try again later."
        )
        # This answer is sent from outside the Guard, so it gets its headers here.
        _add_headers(response.headers, request.url.path, 500)
        return response

    return app


def run(settings: Settings) -> None:
    # uvicorn shuts down on a signal and then sends itself the same signal again, which
    # would end the process as if it had been killed. With these handlers in place the
    # second signal does nothing, and the role ends like the others.
    for stop_signal in (signal.SIGTERM, signal.SIGINT):
        signal.signal(stop_signal, lambda _number, _frame: None)
    uvicorn.run(
        create_app(settings),
        host=settings.web_host,
        port=settings.web_port,
        # Logging is set up already, in the format of every role.
        log_config=None,
        # A line per request would put what the reader searches for into the log.
        access_log=False,
        # Not saying what the server is made of.
        server_header=False,
        # No proxy is trusted to say who the client is.
        proxy_headers=False,
    )
    log.info("web stopped")
