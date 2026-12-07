"""Downstream resources and prompts, behind the same policy, cleaning and audit as tools.

The agent sees each downstream resource under a gateway URI that names its
server::

    mcp-gateway-guard://<server>/<the server's own URI>
    mcp-gateway-guard://files/file:///home/me/notes/todo.md

and each prompt as ``<server>.<prompt>``, the way tools are named. Resource
templates are offered the same way (``mcp-gateway-guard://weather/weather://{city}``); the
client fills in the template and the gateway strips its prefix before the read
is forwarded.

Default deny, like tools. A server's resources and prompts are hidden and
refused unless ``policies.yaml`` allows them under ``servers:``::

    servers:
      files:
        resources: allow                # or {decision: allow, uris: [...], result: {...}}
        prompts: {decision: allow, names: [summarize]}

``uris`` are regular expressions that must match the whole downstream URI;
``names`` lists the prompts allowed. In ``audit-only`` mode everything is
listed and forwarded and the verdict is only logged; in ``dry-run`` mode the
verdict is reported and nothing is read.

What comes back is treated like a tool result (:mod:`mcp_gateway.results`):
terminal escapes and hidden characters removed, secrets redacted if
configured, the size limited, and text that looks like instructions to the
model flagged, stripped or withheld. Names and descriptions in the listings are
cleaned like tool descriptions, and an entry whose description looks like
instructions to the model is not listed. Every read and every prompt is a
``resource`` or ``prompt`` entry in the audit log.

There is no ``require_approval`` for resources and prompts: reading one is
either allowed or not. Change notifications and subscriptions are not
forwarded; clients list again to see changes.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal, TypeVar, cast

import anyio
import anyio.to_thread
import mcp_types
from mcp import MCPError
from mcp_types.jsonrpc import INTERNAL_ERROR, INVALID_PARAMS

from mcp_gateway.audit import AuditError
from mcp_gateway.downstream import (
    DownstreamError,
    DownstreamProtocolError,
    DownstreamServer,
    DownstreamTimeoutError,
    ServerUnavailableError,
    qualify,
)
from mcp_gateway.logging_setup import correlation_id
from mcp_gateway.policy.labels import expiries, resource_hits
from mcp_gateway.policy.models import PromptPolicy, ResourcePolicy
from mcp_gateway.principal import STDIO, Principal
from mcp_gateway.results import ResultPolicy, process_result
from mcp_gateway.safe_regex import RegexTimeoutError, fullmatch
from mcp_gateway.sanitize import clean_text, find_injection

if TYPE_CHECKING:
    from mcp_gateway.server import Gateway

log = logging.getLogger(__name__)

SCHEME = "mcp-gateway-guard://"
MAX_URI_CHARS = 2048
MAX_NAME_CHARS = 200
MAX_PROMPT_ARGUMENTS = 64
MAX_PROMPT_ARGUMENT_CHARS = 10_000
MAX_DROPS_RECORDED = 1000
URI_PATTERN_SECONDS = 0.1
"""Time limit for one ``uris`` pattern against one URI (patterns come from the policy,
URIs from the agent)."""

Kind = Literal["resources", "prompts"]
T = TypeVar("T")


class PassthroughError(Exception):
    """Refused or failed; becomes an MCP error for the client, with ``code``."""

    def __init__(self, message: str, code: int = INVALID_PARAMS) -> None:
        super().__init__(message)
        self.code = code

    def to_mcp(self) -> MCPError:
        return MCPError(code=self.code, message=str(self))


# --------------------------------------------------------------------------- #
# Gateway URIs
# --------------------------------------------------------------------------- #
def gateway_uri(server: str, uri: str) -> str:
    """``files``, ``file:///a.txt`` -> ``mcp-gateway-guard://files/file:///a.txt``."""
    return f"{SCHEME}{server}/{uri}"


def split_gateway_uri(uri: str) -> tuple[str, str] | None:
    """``mcp-gateway-guard://files/file:///a.txt`` -> ``("files", "file:///a.txt")``.

    None if the URI is not one of the gateway's."""
    if not uri.startswith(SCHEME):
        return None
    server, sep, inner = uri[len(SCHEME) :].partition("/")
    if not sep or not server or not inner:
        return None
    return server, inner


def _uri_ok(uri: object) -> bool:
    """A URI the gateway will show and forward: bounded, one line, nothing hidden."""
    return (
        isinstance(uri, str)
        and 0 < len(uri) <= MAX_URI_CHARS
        and not any(ch.isspace() for ch in uri)
        and clean_text(uri) == uri
    )


# --------------------------------------------------------------------------- #
# The passthrough
# --------------------------------------------------------------------------- #
class Passthrough:
    """Resources and prompts of the downstream servers, for :class:`Gateway`."""

    def __init__(self, gateway: Gateway) -> None:
        self._gw = gateway
        self._dropped: set[tuple[str, str]] = set()

    # -- policy ------------------------------------------------------------- #
    def _server_policy(self, server: str, kind: Kind) -> ResourcePolicy | PromptPolicy | None:
        sp = self._gw.policy.engine.config.servers.get(server)
        if sp is None:
            return None
        return sp.resources if kind == "resources" else sp.prompts

    def _verdict(self, server: str, kind: Kind, item: str) -> tuple[bool, str]:
        """``(allowed, reason)`` for one resource URI or prompt name of ``server``."""
        rule = f"servers.{server}.{kind}"
        policy = self._server_policy(server, kind)
        if policy is None or policy.decision == "deny":
            why = policy.reason if policy is not None and policy.reason else None
            return False, why or f"no policy allows {server}'s {kind} ({rule} is not 'allow')"
        if isinstance(policy, ResourcePolicy) and policy.uris is not None:
            try:
                if not any(fullmatch(p, item, URI_PATTERN_SECONDS) for p in policy.uris):
                    return False, f"the URI matches none of {rule}.uris"
            except RegexTimeoutError:
                return False, f"checking the URI against {rule}.uris took too long"
        if (
            isinstance(policy, PromptPolicy)
            and policy.names is not None
            and item not in policy.names
        ):
            return False, f"{item!r} is not in {rule}.names"
        return True, policy.reason or f"allowed by {rule}"

    def _listed(self, server: str, kind: Kind, item: str) -> bool:
        if self._gw.config.policy.mode == "audit-only":
            return True
        return self._verdict(server, kind, item)[0]

    def _kind_visible(self, server: str, kind: Kind) -> bool:
        """Whether anything of this kind could be allowed for ``server`` (listing filter)."""
        if self._gw.config.policy.mode == "audit-only":
            return True
        policy = self._server_policy(server, kind)
        return policy is not None and policy.decision == "allow"

    # -- listing ------------------------------------------------------------ #
    async def _gather(
        self,
        kind: Kind,
        fetch: Callable[[DownstreamServer], Awaitable[list[T]]],
    ) -> list[tuple[str, T]]:
        """``fetch`` from every ready server whose ``kind`` may be visible, concurrently.

        A server that fails or times out is left out of the listing (and logged);
        it does not fail the whole list.
        """
        # No waiting for startup here: clients list resources and prompts as part of
        # connecting (Claude Code counts a server ready only once these return, and
        # gives up after 5 s), so a listing shows the servers ready now. Reading one
        # resource or getting one prompt does wait (see _server).
        servers = [
            s
            for s in self._gw.manager.servers.values()
            if s.state == "ready" and s.offers(kind) and self._kind_visible(s.name, kind)
        ]
        found: dict[str, list[T]] = {}

        async def one(server: DownstreamServer) -> None:
            try:
                found[server.name] = await fetch(server)
            except DownstreamError as exc:
                log.warning("%s: listing %s failed: %s", server.name, kind, exc)

        async with anyio.create_task_group() as tg:
            for server in servers:
                tg.start_soon(one, server)
        return [(s.name, item) for s in servers for item in found.get(s.name, [])]

    def _drop(self, server: str, kind: str, name: str, reason: str) -> None:
        key = (f"{server}:{kind}:{name}", reason)
        if key in self._dropped or len(self._dropped) >= MAX_DROPS_RECORDED:
            return
        self._dropped.add(key)
        shown = clean_text(name, MAX_NAME_CHARS)
        log.warning("%s: not listing %s %r: %s", server, kind, shown, reason)
        self._gw.audit.try_write(f"{kind}.rejected", server=server, name=shown, reason=reason)

    def _prose(self, server: str, kind: str, name: str, *texts: str | None) -> bool:
        """False (and logged) if a name or description reads like instructions to the AI."""
        for text in texts:
            if text and (found := find_injection(text)):
                self._drop(server, kind, name, f"looks like prompt injection ({found!r})")
                return False
        return True

    def _clean_meta_fields(self, item: Any) -> dict[str, Any]:
        limit = self._gw.config.limits.max_description_chars
        return {
            "name": clean_text(item.name, MAX_NAME_CHARS),
            "title": clean_text(item.title, MAX_NAME_CHARS) if item.title else None,
            "description": clean_text(item.description, limit) if item.description else None,
            "icons": None,
            "meta": None,
        }

    async def list_resources(self) -> list[mcp_types.Resource]:
        out: list[mcp_types.Resource] = []
        for server, res in await self._gather("resources", lambda s: s.list_resources()):
            if not _uri_ok(res.uri):
                self._drop(server, "resource", str(res.uri)[:200], "unsafe URI")
                continue
            if not self._listed(server, "resources", res.uri):
                continue
            if not self._prose(server, "resource", res.uri, res.name, res.title, res.description):
                continue
            update = self._clean_meta_fields(res)
            update.update(uri=gateway_uri(server, res.uri), annotations=None)
            out.append(res.model_copy(update=update))
        return out

    async def list_resource_templates(self) -> list[mcp_types.ResourceTemplate]:
        out: list[mcp_types.ResourceTemplate] = []
        for server, tpl in await self._gather("resources", lambda s: s.list_resource_templates()):
            if not _uri_ok(tpl.uri_template):
                self._drop(server, "resource", str(tpl.uri_template)[:200], "unsafe URI template")
                continue
            if not self._kind_visible(server, "resources"):
                continue
            name = tpl.uri_template
            if not self._prose(server, "resource", name, tpl.name, tpl.title, tpl.description):
                continue
            update = self._clean_meta_fields(tpl)
            update.update(uri_template=gateway_uri(server, tpl.uri_template), annotations=None)
            out.append(tpl.model_copy(update=update))
        return out

    async def list_prompts(self) -> list[mcp_types.Prompt]:
        out: list[mcp_types.Prompt] = []
        for server, prompt in await self._gather("prompts", lambda s: s.list_prompts()):
            name = qualify(server, prompt.name)
            if not _uri_ok(prompt.name) or len(name) > MAX_NAME_CHARS:
                self._drop(server, "prompt", prompt.name, "unsafe name")
                continue
            if not self._listed(server, "prompts", prompt.name):
                continue
            texts = [prompt.title, prompt.description]
            for arg in prompt.arguments or []:
                texts += [arg.name, arg.description]
            if not self._prose(server, "prompt", prompt.name, *texts):
                continue
            limit = self._gw.config.limits.max_description_chars
            update = self._clean_meta_fields(prompt)
            update["name"] = name
            update["arguments"] = [
                a.model_copy(
                    update={
                        "name": clean_text(a.name, MAX_NAME_CHARS),
                        "title": clean_text(a.title, MAX_NAME_CHARS) if a.title else None,
                        "description": clean_text(a.description, limit) if a.description else None,
                    }
                )
                for a in (prompt.arguments or [])[:MAX_PROMPT_ARGUMENTS]
            ] or None
            out.append(prompt.model_copy(update=update))
        return out

    # -- reading ------------------------------------------------------------ #
    async def read_resource(
        self,
        uri: str,
        session: str,
        scope: str | None = None,
        *,
        principal: Principal | None = STDIO,
    ) -> mcp_types.ReadResourceResult:
        """``scope`` is whose information-flow labels a read adds (default: ``session``).

        ``principal=None`` (an HTTP request no authentication vouched for) is refused.
        """
        parsed = split_gateway_uri(uri)
        server_name, inner = parsed if parsed is not None else ("", "")
        record: dict[str, Any] = {"session": session, "uri": uri[:MAX_URI_CHARS]}
        if server_name:
            record["server"] = server_name
        label_scope = session if scope is None else scope

        async def run(cid: str) -> mcp_types.ReadResourceResult:
            _authenticated(principal)
            if parsed is None or not _uri_ok(inner):
                raise PassthroughError(
                    f"Unknown resource {uri[:200]!r}: gateway resource URIs look like "
                    f"{SCHEME}<server>/<uri>; list resources to see them."
                )
            server = await self._server(server_name, "resources")
            # Worked out before anything is read: a failure here means nothing is read.
            hits = resource_hits(self._gw.policy.engine.config, server_name, inner)
            labels = self._gw.policy.labels
            if hits and not labels.admits(label_scope):
                record["status"] = "denied"
                raise PassthroughError(
                    "Denied: this resource is labelled data, and the gateway cannot record "
                    "labels for another session (its label store is full)."
                )

            def add_labels() -> None:
                record["labels_added"] = labels.add(
                    label_scope,
                    hits,
                    tool=None,
                    correlation_id=cid,
                    expires=expiries(self._gw.policy.engine.config),
                )

            try:
                await self._decide(server_name, "resources", inner, record)
            except PassthroughError:
                if hits and record.get("status") == "dry_run" and record["decision"] == "allow":
                    add_labels()  # as if read, so later verdicts match enforce mode
                raise

            async def read() -> mcp_types.ReadResourceResult:
                try:
                    return await server.read_resource(inner)
                except (ServerUnavailableError, DownstreamTimeoutError):
                    raise  # nothing from the server reaches the agent
                except DownstreamError:
                    if hits:
                        add_labels()  # its error message does
                    raise

            raw = await self._downstream(read())
            if hits:
                add_labels()
            blocks: list[mcp_types.ContentBlock] = [
                mcp_types.EmbeddedResource(type="resource", resource=c) for c in raw.contents
            ]
            kept = await self._process(
                server_name, "resources", blocks, f"resource {uri[:200]}", record
            )
            contents: list[mcp_types.TextResourceContents | mcp_types.BlobResourceContents] = []
            for block in kept:
                if isinstance(block, mcp_types.EmbeddedResource):
                    item = block.resource
                    sub = item.uri if _uri_ok(item.uri) else inner
                    contents.append(item.model_copy(update={"uri": gateway_uri(server_name, sub)}))
                elif isinstance(block, mcp_types.TextContent):  # a note from the size limit
                    contents.append(
                        mcp_types.TextResourceContents(
                            uri=uri, text=block.text, mime_type="text/plain"
                        )
                    )
            return mcp_types.ReadResourceResult(contents=contents)

        return await self._audited("resource", record, run)

    async def get_prompt(
        self,
        name: str,
        arguments: Mapping[str, Any] | None,
        session: str,
        *,
        principal: Principal | None = STDIO,
    ) -> mcp_types.GetPromptResult:
        server_name, sep, prompt = name.partition(".")
        record: dict[str, Any] = {"session": session, "prompt": name[:MAX_NAME_CHARS]}
        if sep and server_name:
            record["server"] = server_name

        async def run(cid: str) -> mcp_types.GetPromptResult:
            _authenticated(principal)
            if not sep or not server_name or not prompt or len(name) > MAX_NAME_CHARS:
                raise PassthroughError(
                    f"Unknown prompt {name[:200]!r}: gateway prompt names look like "
                    "<server>.<prompt>; list prompts to see them."
                )
            args = _prompt_arguments(arguments)
            record["arguments"] = args
            server = await self._server(server_name, "prompts")
            await self._decide(server_name, "prompts", prompt, record)
            raw = await self._downstream(server.get_prompt(prompt, args))
            limits = self._gw.config.limits
            if sum(len(str(m.content)) for m in raw.messages) > 4 * limits.max_result_bytes:
                raise PassthroughError(
                    f"{name} returned more than the gateway's result limit allows",
                    INTERNAL_ERROR,
                )
            messages = []
            for message in raw.messages:
                kept = await self._process(
                    server_name, "prompts", [message.content], f"prompt {name}", record
                )
                for block in kept:
                    messages.append(mcp_types.PromptMessage(role=message.role, content=block))
            description = (
                clean_text(raw.description, limits.max_description_chars)
                if raw.description
                else None
            )
            return mcp_types.GetPromptResult(description=description, messages=messages)

        return await self._audited("prompt", record, run)

    # -- steps -------------------------------------------------------------- #
    async def _server(self, name: str, kind: Kind) -> DownstreamServer:
        await self._gw.wait_warm()
        server = self._gw.manager.servers.get(name)
        if server is None:
            record_name = clean_text(name, 64)
            raise PassthroughError(f"No downstream server named {record_name!r}.")
        if server.state != "ready":
            raise PassthroughError(
                f"Not read: server {name!r} is not available ({server.state}). Try again later.",
                INTERNAL_ERROR,
            )
        if not server.offers(kind):
            raise PassthroughError(f"Server {name!r} offers no {kind}.")
        return server

    async def _decide(self, server: str, kind: Kind, item: str, record: dict[str, Any]) -> None:
        allowed, reason = self._verdict(server, kind, item)
        mode = self._gw.config.policy.mode
        record.update(
            decision="allow" if allowed else "deny",
            rule=f"servers.{server}.{kind}",
            reason=reason,
            policy_version=self._gw.policy.version,
        )
        what = "resource" if kind == "resources" else "prompt"
        if mode == "dry-run":
            record.update(mode=mode, enforced=False, status="dry_run")
            verdict = "allowed" if allowed else "denied"
            raise PassthroughError(
                f"Dry run: the gateway is in dry-run mode, so the {what} was not read. The "
                f"policy would have {verdict} it ({reason})."
            )
        if mode == "audit-only":
            record.update(mode=mode, enforced=False)
        elif not allowed:
            record["status"] = "denied"
            raise PassthroughError(
                f"Denied by the gateway policy: {reason}. The {what} was not read. Do not "
                "retry; tell the user it was blocked."
            )
        try:
            self._gw.audit.write(
                "forward", correlation_id=record["correlation_id"], server=server, kind=kind
            )
        except AuditError:
            record["status"] = "audit_unavailable"
            raise PassthroughError(
                "Denied: the audit log cannot be written, so nothing runs.", INTERNAL_ERROR
            ) from None

    async def _downstream(self, call: Awaitable[T]) -> T:
        try:
            return await call
        except ServerUnavailableError as exc:
            raise PassthroughError(f"Not read: {exc}. Try again later.", INTERNAL_ERROR) from None
        except DownstreamTimeoutError as exc:
            raise PassthroughError(str(exc), INTERNAL_ERROR) from None
        except DownstreamProtocolError as exc:
            message = clean_text(str(exc), 500)
            raise PassthroughError(f"The downstream server failed: {message}", exc.code) from None
        except DownstreamError as exc:
            message = clean_text(str(exc), 500)
            raise PassthroughError(
                f"The downstream request failed: {message}", INTERNAL_ERROR
            ) from None

    async def _process(
        self,
        server: str,
        kind: Kind,
        blocks: list[mcp_types.ContentBlock],
        label: str,
        record: dict[str, Any],
    ) -> list[mcp_types.ContentBlock]:
        policy = self._server_policy(server, kind)
        settings = ResultPolicy.build(
            policy.result if policy is not None else None,
            self._gw.config.results,
            self._gw.config.limits.max_result_bytes,
        )
        wrapped = mcp_types.CallToolResult(content=blocks)
        step: dict[str, Any] = {}
        result, blocked = await anyio.to_thread.run_sync(
            process_result, wrapped, settings, self._gw.result_redactor, label, step
        )
        for key, value in step.items():
            if value is None:
                continue
            if key in record and isinstance(value, int) and isinstance(record[key], int):
                record[key] += value
            else:
                record[key] = value
        if blocked:
            record["status"] = "result_blocked"
            raise PassthroughError(
                f"mcp-gateway: the {label} was withheld because it contains text that looks "
                "like instructions to the AI (the audit log has the details).",
                INTERNAL_ERROR,
            )
        return list(result.content)

    async def _audited(
        self,
        event: str,
        record: dict[str, Any],
        run: Callable[[str], Awaitable[T]],
    ) -> T:
        """Run one read with a correlation id, metrics and exactly one audit entry."""
        gw = self._gw
        cid = uuid.uuid4().hex[:16]
        token = correlation_id.set(cid)
        started = time.perf_counter()
        record.setdefault("decision", "deny")
        record["correlation_id"] = cid
        try:
            if gw.draining:
                record["status"] = "shutting_down"
                raise PassthroughError(
                    "Not read: the gateway is shutting down. Try again in a moment.",
                    INTERNAL_ERROR,
                )
            result = await run(cid)
            record.setdefault("status", "ok")
            return result
        except PassthroughError as exc:
            record.setdefault("status", "denied" if exc.code == INVALID_PARAMS else "error")
            record["error"] = str(exc)
            raise
        except anyio.get_cancelled_exc_class():
            record["status"] = "cancelled"
            raise
        except Exception as exc:
            log.exception("%s request failed unexpectedly", event)
            record["status"] = "internal_error"
            record["error"] = type(exc).__name__
            raise PassthroughError(
                f"mcp-gateway: internal error; the {event} was not read", INTERNAL_ERROR
            ) from None
        finally:
            duration = (time.perf_counter() - started) * 1000
            record["duration_ms"] = round(duration, 2)
            gw.metrics.record_call(
                record["decision"],
                record["status"],
                record.get("rule"),
                duration,
                record.get("server"),
            )
            if not gw.audit.try_write(event, **record):
                log.error("audit: the %s request above (%s) could not be logged", event, cid)
            correlation_id.reset(token)


def _prompt_arguments(arguments: object) -> dict[str, str]:
    """Prompt arguments are strings (MCP spec); bounded in number and size.

    ``object``: they come off the wire, whatever the SDK's annotations say."""
    if arguments is None:
        return {}
    if not isinstance(arguments, Mapping) or len(arguments) > MAX_PROMPT_ARGUMENTS:
        raise PassthroughError(
            f"prompt arguments must be an object of at most {MAX_PROMPT_ARGUMENTS} strings"
        )
    out: dict[str, str] = {}
    for key, value in cast("Mapping[object, object]", arguments).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise PassthroughError("prompt arguments must be strings")
        if len(key) > MAX_NAME_CHARS or len(value) > MAX_PROMPT_ARGUMENT_CHARS:
            raise PassthroughError("a prompt argument is too long")
        out[key] = value
    return out


def _authenticated(principal: Principal | None) -> None:
    if principal is None:  # fail closed: only a wiring bug gets here
        raise PassthroughError("Refused: the request is not authenticated.", INTERNAL_ERROR)
