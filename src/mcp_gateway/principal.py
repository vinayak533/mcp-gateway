"""Who is calling: the principal a request was authenticated as.

Over stdio there is no authentication (the client launched the gateway), so the
principal is ``stdio``. Over HTTP with the static bearer token, everyone who
holds the token is one principal, ``token``. With OIDC (``serve.auth.oidc``,
see ``identity.py``) each verified token names its own user and groups.

The principal of the request being handled is also kept in :data:`CURRENT`, so
that every audit entry written while handling it names who asked
(``audit.py`` reads it).
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Literal

STATE_KEY = "mcp_gateway_principal"
"""Where the HTTP auth middleware puts the principal in the ASGI scope's ``state``.
Not a header: headers are client input."""


@dataclass(frozen=True)
class Principal:
    id: str
    groups: frozenset[str] = field(default_factory=frozenset)
    kind: Literal["stdio", "token", "oidc"] = "oidc"

    @property
    def label_scope(self) -> str:
        """Whose information-flow labels this principal's calls read and add."""
        if self.kind == "oidc":
            return f"user:{self.id}"
        return "http" if self.kind == "token" else "stdio"

    def audit_fields(self) -> dict[str, object]:
        fields: dict[str, object] = {"principal": self.id}
        if self.groups:
            fields["groups"] = sorted(self.groups)
        return fields


STDIO = Principal("stdio", kind="stdio")
TOKEN = Principal("token", kind="token")

CURRENT: ContextVar[Principal | None] = ContextVar("mcp_gateway_principal", default=None)
