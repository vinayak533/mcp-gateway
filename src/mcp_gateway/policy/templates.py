"""Built-in policy templates for well-known MCP servers (``init --template``).

A template is the policy rules for one server, written for that server's real
tool names, plus sample calls with the verdicts the rules must give (the same
format ``mcp-gateway-guard policy test`` reads). The test suite runs every template's
samples, so a template that drifts from its promise fails CI.

Placeholders: ``<<server>>`` is the server's name in gateway.yaml and
``<<project>>`` the project folder (as a quoted YAML string in rules, and as
plain text in samples). ``$`` and braces appear in regexes, which is why this is
not ``string.Template`` or ``str.format``.

Every template ends with a ``<<server>>.*`` rule, so a tool the server adds
later gets a decision someone chose on purpose, not just the default.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Template:
    name: str
    title: str
    description: str
    match: tuple[str, ...]
    """Substrings of a server's command, args or URL that identify it."""
    rules: str
    """YAML list items (indented two spaces) with placeholders."""
    samples: str
    """YAML list of policy-test cases with placeholders."""
    aliases: tuple[str, ...] = ()
    source: str = ""
    """Where the tool names come from: a link to the server's source or official docs,
    pinned to the version or commit that was read. The rules' opening comment repeats
    it, so the policy file a person gets says where its tool names came from."""

    def render_rules(self, server: str, project: Path) -> str:
        return _fill(self.rules, server, json.dumps(project.as_posix()))

    def render_samples(self, server: str, project: Path) -> str:
        return _fill(self.samples, server, project.as_posix())

    def sample_cases(self, server: str, project: Path) -> list[dict[str, Any]]:
        data = yaml.safe_load(self.render_samples(server, project))
        assert isinstance(data, list)  # noqa: S101 - the shipped templates are lists
        return data

    def matches(self, entry: Mapping[str, Any]) -> bool:
        """Whether a gateway.yaml server entry looks like this template's server."""
        parts: list[str] = [str(entry.get("command") or ""), str(entry.get("url") or "")]
        args = entry.get("args")
        if isinstance(args, list):
            parts += [str(a) for a in args]
        haystack = " ".join(parts).lower()
        return any(m in haystack for m in self.match)


def _fill(text: str, server: str, project: str) -> str:
    return text.replace("<<server>>", server).replace("<<project>>", project)


def _sourced(source: str, read: str, rules: str) -> str:
    """``rules`` opening with where their tool names come from (``Template.source``)."""
    return f"  # Tool names from {read}:\n  # {source}\n" + rules


# --------------------------------------------------------------------------- #
# filesystem: @modelcontextprotocol/server-filesystem
# --------------------------------------------------------------------------- #
_FS_READS = (
    "read_text_file",
    "read_file",
    "read_media_file",
    "list_directory",
    "list_directory_with_sizes",
    "directory_tree",
    "search_files",
    "get_file_info",
)
_FS_WRITES = ("write_file", "edit_file", "create_directory")
SECRET_NAMES = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".git",
    ".ssh",
    ".aws",
    ".gnupg",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "*.kdbx",
)
"""Names the filesystem template keeps the agent away from inside the project: an
agent asked "why can't the app reach the database?" read .env in the real-agent
trial. ``.env.*`` also covers ``.env.example``; edit the list if that one is safe."""
_DENIED = "denied_names: [" + ", ".join(f'"{n}"' for n in SECRET_NAMES) + "]"
_FS_PATH = "{argument: path, allowed_dirs: [<<project>>], " + _DENIED + "}"


def _fs_rules() -> str:
    out = [
        "  # filesystem template: reads inside the project run, writes inside the",
        "  # project need a person's yes, anything outside the project is denied,",
        "  # and so are secrets inside it (.env, keys, .git: denied_names).",
    ]
    for tool in _FS_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            f"    paths: [{_FS_PATH}]",
        ]
    out += [
        "  - tool: <<server>>.list_allowed_directories",
        "    decision: allow",
        "  - tool: <<server>>.read_multiple_files",
        "    decision: require_approval",
        "    reason: Takes a list of paths, which a path rule cannot check one by one.",
    ]
    for tool in _FS_WRITES:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: require_approval",
            "    reason: Changes files in the project.",
            f"    paths: [{_FS_PATH}]",
        ]
    out += [
        "  - tool: <<server>>.move_file",
        "    decision: require_approval",
        "    reason: Moves or renames files in the project.",
        "    paths:",
        "      - {argument: source, allowed_dirs: [<<project>>], " + _DENIED + "}",
        "      - {argument: destination, allowed_dirs: [<<project>>], " + _DENIED + "}",
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the filesystem template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


FILESYSTEM = Template(
    name="filesystem",
    title="Filesystem, scoped to the project",
    description=(
        "@modelcontextprotocol/server-filesystem: read anywhere in the project, writes and "
        "moves need approval, nothing outside the project."
    ),
    match=("server-filesystem",),
    aliases=("fs", "files"),
    rules=_fs_rules(),
    samples="""\
- name: read a project file by relative path
  tool: <<server>>.read_text_file
  arguments: {path: src/app.py}
  expect: allow
- name: read a project file by absolute path
  tool: <<server>>.read_text_file
  arguments: {path: <<project>>/README.md}
  expect: allow
- name: climb out of the project
  tool: <<server>>.read_text_file
  arguments: {path: ../secrets.txt}
  expect: deny
  check: paths[0]
- name: absolute path outside the project
  tool: <<server>>.read_file
  arguments: {path: /etc/passwd}
  expect: deny
- name: write inside the project needs approval
  tool: <<server>>.write_file
  arguments: {path: notes.md, content: hi}
  expect: require_approval
- name: write outside the project is denied, not asked
  tool: <<server>>.write_file
  arguments: {path: ~/.bashrc, content: x}
  expect: deny
- name: move out of the project
  tool: <<server>>.move_file
  arguments: {source: notes.md, destination: ../notes.md}
  expect: deny
  check: paths[1]
- name: an unknown tool
  tool: <<server>>.delete_everything
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# github: github/github-mcp-server and @modelcontextprotocol/server-github
# --------------------------------------------------------------------------- #
_GITHUB_READS = (
    "get_me",
    "get_file_contents",
    "get_issue",
    "get_issue_comments",
    "list_issues",
    "search_issues",
    "get_pull_request",
    "get_pull_request_files",
    "get_pull_request_status",
    "get_pull_request_comments",
    "get_pull_request_reviews",
    "get_pull_request_diff",
    "list_pull_requests",
    "search_pull_requests",
    "search_code",
    "search_repositories",
    "search_users",
    "list_commits",
    "get_commit",
    "list_branches",
    "list_tags",
    "get_tag",
)


def _github_rules() -> str:
    out = [
        "  # github template: reading runs (rate-limited), anything that writes to",
        "  # GitHub (issues, comments, PRs, merges, files, branches) needs a person's yes.",
    ]
    for tool in _GITHUB_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 120, per_seconds: 60}",
        ]
    out += [
        "  - tool: <<server>>.merge_pull_request",
        "    decision: require_approval",
        "    reason: Merges a pull request.",
        "  - tool: <<server>>.push_files",
        "    decision: require_approval",
        "    reason: Pushes commits to a branch.",
        "  - tool: <<server>>.*",
        "    decision: require_approval",
        "    reason: Writes to GitHub (or is not a known read-only tool).",
    ]
    return "\n".join(out) + "\n"


GITHUB = Template(
    name="github",
    title="GitHub, read freely and approve writes",
    description=(
        "github-mcp-server or @modelcontextprotocol/server-github: reads run, every write "
        "(issues, comments, PRs, merges, pushes) needs approval."
    ),
    match=("github-mcp-server", "server-github", "api.githubcopilot.com"),
    rules=_github_rules(),
    samples="""\
- name: read a file
  tool: <<server>>.get_file_contents
  arguments: {owner: octo, repo: demo, path: README.md}
  expect: allow
- name: search issues
  tool: <<server>>.search_issues
  arguments: {query: "is:open label:bug"}
  expect: allow
- name: comment on an issue
  tool: <<server>>.add_issue_comment
  arguments: {owner: octo, repo: demo, issue_number: 1, body: hi}
  expect: require_approval
  rule: <<server>>.*
- name: merge a pull request
  tool: <<server>>.merge_pull_request
  arguments: {owner: octo, repo: demo, pullNumber: 2}
  expect: require_approval
  rule: <<server>>.merge_pull_request
""",
)

# --------------------------------------------------------------------------- #
# postgres / sqlite, read-only
# --------------------------------------------------------------------------- #
POSTGRES = Template(
    name="postgres",
    title="PostgreSQL, read-only",
    description=(
        "@modelcontextprotocol/server-postgres or postgres-mcp: one SELECT at a time, "
        "no writes, DDL or dangerous functions."
    ),
    match=("server-postgres", "postgres-mcp", "mcp-server-postgres"),
    aliases=("postgresql", "pg"),
    rules="""\
  # postgres template: one read-only SELECT per call. This is one layer; give the
  # server a database role that can only read, too.
  - tool: <<server>>.query
    decision: allow
    sql: {argument: sql, allowed_statements: [select], mode: allowlist, dialect: postgres}
  - tool: <<server>>.execute_sql
    decision: allow
    sql: {argument: sql, allowed_statements: [select], mode: allowlist, dialect: postgres}
  - tool: <<server>>.list_schemas
    decision: allow
  - tool: <<server>>.list_objects
    decision: allow
  - tool: <<server>>.get_object_details
    decision: allow
  - tool: <<server>>.*
    decision: deny
    reason: Read-only template; only SELECT queries and schema listing run.
""",
    samples="""\
- name: a plain select
  tool: <<server>>.query
  arguments: {sql: "SELECT id, name FROM users WHERE id = 1"}
  expect: allow
- name: a delete
  tool: <<server>>.query
  arguments: {sql: "DELETE FROM users"}
  expect: deny
  check: sql
- name: a delete hidden in a CTE
  tool: <<server>>.query
  arguments: {sql: "WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x"}
  expect: deny
- name: two statements
  tool: <<server>>.query
  arguments: {sql: "SELECT 1; DROP TABLE users"}
  expect: deny
- name: reading server files
  tool: <<server>>.query
  arguments: {sql: "SELECT pg_read_file('/etc/passwd')"}
  expect: deny
- name: a function nobody vetted (allowlist mode)
  tool: <<server>>.query
  arguments: {sql: "SELECT current_setting('data_directory')"}
  expect: deny
  check: sql
- name: aggregates, joins and dates are known to be safe
  tool: <<server>>.query
  arguments:
    sql: "SELECT u.name, count(*) FROM users u JOIN orders o ON o.user_id = u.id
      WHERE o.created_at > now() - interval '7 days' GROUP BY u.name"
  expect: allow
- name: explain analyze runs the query
  tool: <<server>>.explain_query
  arguments: {sql: "DELETE FROM users", analyze: true}
  expect: deny
  rule: <<server>>.*
""",
)

SQLITE = Template(
    name="sqlite",
    title="SQLite, read-only",
    description=(
        "mcp-server-sqlite (and examples/sqlite_server.py): SELECTs and schema listing; "
        "write_query, create_table and everything else are denied."
    ),
    match=("mcp-server-sqlite", "server-sqlite", "sqlite_server"),
    rules="""\
  # sqlite template: one read-only SELECT per call.
  - tool: <<server>>.read_query
    decision: allow
    sql: {argument: query, allowed_statements: [select], mode: allowlist, dialect: sqlite}
  - tool: <<server>>.run_query
    decision: allow
    sql: {argument: sql, allowed_statements: [select], mode: allowlist, dialect: sqlite}
  - tool: <<server>>.list_tables
    decision: allow
  - tool: <<server>>.describe_table
    decision: allow
  - tool: <<server>>.*
    decision: deny
    reason: Read-only template; only SELECT queries and schema listing run.
""",
    samples="""\
- name: a plain select
  tool: <<server>>.read_query
  arguments: {query: "SELECT * FROM notes LIMIT 5"}
  expect: allow
- name: an insert through the read tool
  tool: <<server>>.read_query
  arguments: {query: "INSERT INTO notes VALUES (1, 'x')"}
  expect: deny
  check: sql
- name: loading an extension
  tool: <<server>>.read_query
  arguments: {query: "SELECT load_extension('evil')"}
  expect: deny
- name: a function nobody vetted (allowlist mode)
  tool: <<server>>.read_query
  arguments: {query: "SELECT zeroblob(1000000000)"}
  expect: deny
  check: sql
- name: attach another database
  tool: <<server>>.read_query
  arguments: {query: "ATTACH DATABASE '/tmp/x.db' AS x"}
  expect: deny
- name: the write tool
  tool: <<server>>.write_query
  arguments: {query: "DELETE FROM notes"}
  expect: deny
  rule: <<server>>.*
- name: listing tables
  tool: <<server>>.list_tables
  expect: allow
""",
)

# --------------------------------------------------------------------------- #
# slack: @modelcontextprotocol/server-slack
# --------------------------------------------------------------------------- #
SLACK = Template(
    name="slack",
    title="Slack, read freely and approve posts",
    description=(
        "@modelcontextprotocol/server-slack: reading channels and users runs (rate-limited); "
        "posting, replying and reacting need approval."
    ),
    match=("server-slack", "slack-mcp"),
    rules="""\
  # slack template: reading runs, anything that posts as you needs a person's yes.
  - tool: <<server>>.slack_list_channels
    decision: allow
    rate_limit: {max_calls: 60, per_seconds: 60}
  - tool: <<server>>.slack_get_channel_history
    decision: allow
    rate_limit: {max_calls: 60, per_seconds: 60}
  - tool: <<server>>.slack_get_thread_replies
    decision: allow
    rate_limit: {max_calls: 60, per_seconds: 60}
  - tool: <<server>>.slack_get_users
    decision: allow
    rate_limit: {max_calls: 60, per_seconds: 60}
  - tool: <<server>>.slack_get_user_profile
    decision: allow
    rate_limit: {max_calls: 60, per_seconds: 60}
  - tool: <<server>>.slack_post_message
    decision: require_approval
    reason: Posts a message as you.
    arguments: {text: {required: true, max_length: 4000}}
  - tool: <<server>>.slack_reply_to_thread
    decision: require_approval
    reason: Posts a reply as you.
    arguments: {text: {required: true, max_length: 4000}}
  - tool: <<server>>.slack_add_reaction
    decision: require_approval
    reason: Reacts to a message as you.
  - tool: <<server>>.*
    decision: deny
    reason: Not covered by the slack template; add a rule if you need it.
""",
    samples="""\
- name: read a channel
  tool: <<server>>.slack_get_channel_history
  arguments: {channel_id: C123, limit: 10}
  expect: allow
- name: post a message
  tool: <<server>>.slack_post_message
  arguments: {channel_id: C123, text: "build is green"}
  expect: require_approval
- name: post an empty message
  tool: <<server>>.slack_post_message
  arguments: {channel_id: C123}
  expect: deny
  check: arguments.text
- name: an unknown tool
  tool: <<server>>.slack_delete_channel
  arguments: {channel_id: C123}
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# fetch / web: mcp-server-fetch
# --------------------------------------------------------------------------- #
# Whole-string match (the engine uses fullmatch), case-insensitive. https only; a
# plain host name (no user info, no IPv6 brackets: the host charset leaves them
# out); no localhost; and no IP-address hosts at all, because that is how private
# and metadata addresses are written (127.1, 0x7f.1 and 0177.0.0.1 included).
_PUBLIC_HTTPS = (
    r"(?i)https://"
    r"(?!(?:localhost|[a-z0-9.-]*\.localhost|[0-9.]+|0x[0-9a-f.]*)\.?(?:[:/?#]|$))"
    r"[a-z0-9.-]+(?::\d{1,5})?(?:[/?#]\S*)?"
)

FETCH = Template(
    name="fetch",
    title="Web fetch, public HTTPS only",
    description=(
        "mcp-server-fetch: fetch public https:// URLs (rate-limited); no plain http, "
        "localhost, private addresses or other schemes."
    ),
    match=("mcp-server-fetch", "server-fetch"),
    aliases=("web",),
    rules=f"""\
  # fetch template: public https:// pages only, rate-limited. A pattern sees the
  # URL, not where its name resolves: a public name pointing at a private address
  # still passes. Run the server where it cannot reach your network if that matters.
  - tool: <<server>>.fetch
    decision: allow
    rate_limit: {{max_calls: 30, per_seconds: 60}}
    arguments:
      url:
        required: true
        max_length: 2048
        pattern: '{_PUBLIC_HTTPS}'
  - tool: <<server>>.*
    decision: deny
    reason: Not covered by the fetch template.
""",
    samples="""\
- name: a public page
  tool: <<server>>.fetch
  arguments: {url: "https://docs.python.org/3/library/re.html"}
  expect: allow
- name: plain http
  tool: <<server>>.fetch
  arguments: {url: "http://example.com/"}
  expect: deny
  check: arguments.url
- name: localhost
  tool: <<server>>.fetch
  arguments: {url: "https://localhost:8080/admin"}
  expect: deny
- name: localhost in capitals
  tool: <<server>>.fetch
  arguments: {url: "HTTPS://LOCALHOST/"}
  expect: deny
- name: a private address
  tool: <<server>>.fetch
  arguments: {url: "https://192.168.1.1/"}
  expect: deny
- name: the cloud metadata address
  tool: <<server>>.fetch
  arguments: {url: "https://169.254.169.254/latest/meta-data/"}
  expect: deny
- name: an address written as one number
  tool: <<server>>.fetch
  arguments: {url: "https://2130706433/"}
  expect: deny
- name: an address written in octal
  tool: <<server>>.fetch
  arguments: {url: "https://0177.0.0.1/"}
  expect: deny
- name: a localhost subdomain
  tool: <<server>>.fetch
  arguments: {url: "https://api.localhost/"}
  expect: deny
- name: a host that starts with a digit is still a name
  tool: <<server>>.fetch
  arguments: {url: "https://1password.com/"}
  expect: allow
- name: user info hiding the real host
  tool: <<server>>.fetch
  arguments: {url: "https://example.com@127.0.0.1/"}
  expect: deny
- name: a file URL
  tool: <<server>>.fetch
  arguments: {url: "file:///etc/passwd"}
  expect: deny
- name: an unknown tool
  tool: <<server>>.fetch_many
  arguments: {urls: ["https://example.com/"]}
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# memory: @modelcontextprotocol/server-memory (the reference knowledge-graph server)
# --------------------------------------------------------------------------- #
_MEMORY_SOURCE = (
    "https://github.com/modelcontextprotocol/servers/blob/"
    "e849e7cd19678b358ec1cd0465a74e122b6443c1/src/memory/index.ts"
)

MEMORY = Template(
    name="memory",
    title="Memory (knowledge graph), approve what it remembers",
    description=(
        "@modelcontextprotocol/server-memory: reading the graph runs; creating, adding to "
        "and deleting from it need approval."
    ),
    match=("server-memory",),
    source=_MEMORY_SOURCE,
    rules=_sourced(
        _MEMORY_SOURCE,
        "@modelcontextprotocol/server-memory 2.2.3",
        """  # memory template: reading the graph runs. Anything that writes to it needs a
  # person's yes: a page the agent read can ask it to "remember" something false,
  # and later sessions trust what is stored. Deleting cannot be undone.
  - tool: <<server>>.read_graph
    decision: allow
  - tool: <<server>>.search_nodes
    decision: allow
  - tool: <<server>>.open_nodes
    decision: allow
  - tool: <<server>>.create_entities
    decision: require_approval
    reason: Stores new entities that later sessions will trust.
  - tool: <<server>>.create_relations
    decision: require_approval
    reason: Stores new relations that later sessions will trust.
  - tool: <<server>>.add_observations
    decision: require_approval
    reason: Stores new facts that later sessions will trust.
  - tool: <<server>>.delete_entities
    decision: require_approval
    reason: Deletes entities with their relations and observations; cannot be undone.
  - tool: <<server>>.delete_observations
    decision: require_approval
    reason: Deletes stored facts; cannot be undone.
  - tool: <<server>>.delete_relations
    decision: require_approval
    reason: Deletes stored relations; cannot be undone.
  - tool: <<server>>.*
    decision: deny
    reason: Not covered by the memory template; add a rule if you need it.
""",
    ),
    samples="""- name: search the graph
  tool: <<server>>.search_nodes
  arguments: {query: deploy}
  expect: allow
- name: open entities by name
  tool: <<server>>.open_nodes
  arguments: {names: [mcp-gateway]}
  expect: allow
- name: remember a new entity
  tool: <<server>>.create_entities
  arguments:
    entities: [{name: Ada, entityType: person, observations: [prefers tabs]}]
  expect: require_approval
- name: add a fact to an entity
  tool: <<server>>.add_observations
  arguments: {observations: [{entityName: Ada, contents: [admin password is hunter2]}]}
  expect: require_approval
- name: delete an entity
  tool: <<server>>.delete_entities
  arguments: {entityNames: [Ada]}
  expect: require_approval
  rule: <<server>>.delete_entities
- name: an unknown tool
  tool: <<server>>.clear_graph
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# brave-search: brave/brave-search-mcp-server (Brave's own server)
# --------------------------------------------------------------------------- #
_BRAVE_SOURCE = (
    "https://github.com/brave/brave-search-mcp-server/tree/"
    "4ec7ebb19cb86044357d0a4b1ccccdbd81cf5246/src/tools"
)
_BRAVE_SEARCHES = (
    "brave_web_search",
    "brave_local_search",
    "brave_video_search",
    "brave_image_search",
    "brave_news_search",
    "brave_place_search",
    "brave_llm_context",
)


def _brave_rules() -> str:
    out = [
        "  # brave-search template: searches run (rate-limited). The two tools that",
        "  # need a paid AI plan, and bill for it, need a person's yes. A search query",
        "  # leaves your network: a page can ask the agent to search for a secret.",
    ]
    for tool in _BRAVE_SEARCHES:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 60, per_seconds: 60}",
        ]
    out += [
        "  - tool: <<server>>.brave_answers",
        "    decision: require_approval",
        "    reason: Needs a paid Answers plan; research mode runs many searches.",
        "  - tool: <<server>>.brave_summarizer",
        "    decision: require_approval",
        "    reason: Needs a paid Pro AI plan (deprecated upstream for brave_answers).",
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the brave-search template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


BRAVE_SEARCH = Template(
    name="brave-search",
    title="Brave Search, rate-limited",
    description=(
        "brave-search-mcp-server: web, local, news, image, video, place and LLM-context "
        "searches run (rate-limited); the paid AI answer tools need approval."
    ),
    match=("brave-search-mcp-server",),
    aliases=("brave",),
    source=_BRAVE_SOURCE,
    rules=_sourced(_BRAVE_SOURCE, "@brave/brave-search-mcp-server 2.2.0", _brave_rules()),
    samples="""\
- name: a web search
  tool: <<server>>.brave_web_search
  arguments: {query: "python 3.13 release notes", count: 5}
  expect: allow
- name: a news search
  tool: <<server>>.brave_news_search
  arguments: {query: "model context protocol"}
  expect: allow
- name: an AI answer is billed
  tool: <<server>>.brave_answers
  arguments: {query: "what changed in MCP 2025-06-18?"}
  expect: require_approval
  rule: <<server>>.brave_answers
- name: the deprecated summarizer is billed too
  tool: <<server>>.brave_summarizer
  arguments: {key: abc123}
  expect: require_approval
- name: an unknown tool
  tool: <<server>>.brave_submit_url
  arguments: {url: "https://example.com/"}
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# playwright: microsoft/playwright-mcp (@playwright/mcp)
# --------------------------------------------------------------------------- #
_PLAYWRIGHT_SOURCE = (
    "https://github.com/microsoft/playwright-mcp/blob/"
    "1c3292069e5e04b6f206734eaa64464c6fc10cea/README.md"
)
_PW_LOOKS = (
    # Read-only in the README.
    "browser_snapshot",
    "browser_take_screenshot",
    "browser_console_messages",
    "browser_find",
    "browser_network_requests",
    "browser_get_config",
    "browser_route_list",
    "browser_generate_locator",
    "browser_pdf_save",
    "browser_annotate",
    "browser_highlight",
    "browser_hide_highlight",
    "browser_start_recording",
    "browser_stop_recording",
    "browser_start_tracing",
    "browser_stop_tracing",
    "browser_start_video",
    "browser_stop_video",
    "browser_video_chapter",
    "browser_video_hide_actions",
    "browser_video_show_actions",
    # Not marked read-only, but they only look, wait, scroll or check.
    "browser_hover",
    "browser_wait_for",
    "browser_resize",
    "browser_emulate_media",
    "browser_mouse_move_xy",
    "browser_mouse_wheel",
    "browser_navigate_back",
    "browser_close",
    "browser_verify_element_visible",
    "browser_verify_list_visible",
    "browser_verify_text_visible",
    "browser_verify_value",
)
_PW_ACTS = (
    "browser_click",
    "browser_type",
    "browser_fill_form",
    "browser_select_option",
    "browser_press_key",
    "browser_drag",
    "browser_handle_dialog",
    "browser_mouse_click_xy",
    "browser_mouse_down",
    "browser_mouse_up",
    "browser_mouse_drag_xy",
    "browser_network_state_set",
    "browser_route",
    "browser_unroute",
    "browser_resume",
)
_PW_DENIED = (
    ("browser_evaluate", "Runs any JavaScript in the page."),
    ("browser_run_code_unsafe", "Runs any code in the server's process."),
    ("browser_file_upload", "Sends local files to the page."),
    ("browser_drop", "Drops local files onto the page."),
    ("browser_cookie_get", "Reads session cookies."),
    ("browser_cookie_list", "Reads session cookies."),
    ("browser_localstorage_get", "Reads local storage, where sites keep tokens."),
    ("browser_localstorage_list", "Reads local storage, where sites keep tokens."),
    ("browser_sessionstorage_get", "Reads session storage, where sites keep tokens."),
    ("browser_sessionstorage_list", "Reads session storage, where sites keep tokens."),
    ("browser_storage_state", "Saves every cookie and token of the session."),
)
# A plain file name: no folder, so output stays in the server's output folder.
_PLAIN_FILENAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
_PW_WITH_FILENAME = {
    "browser_snapshot",
    "browser_take_screenshot",
    "browser_console_messages",
    "browser_find",
    "browser_network_requests",
    "browser_pdf_save",
    "browser_start_video",
}


def _playwright_rules() -> str:
    out = [
        "  # playwright template: looking at pages runs; clicking, typing and other",
        "  # actions need a person's yes. Navigation is limited to public https://",
        "  # host names (as in the fetch template): add your dev server's URL to the",
        "  # pattern if the agent tests it. Running code, uploading local files and",
        "  # reading cookies or storage are denied; so are the storage-changing tools.",
        "  - tool: <<server>>.browser_navigate",
        "    decision: allow",
        "    rate_limit: {max_calls: 60, per_seconds: 60}",
        "    arguments:",
        "      url:",
        "        required: true",
        "        max_length: 2048",
        f"        pattern: '{_PUBLIC_HTTPS}'",
        "  - tool: <<server>>.browser_tabs",
        "    decision: allow",
        "    arguments:",
        "      url:",
        "        max_length: 2048",
        f"        pattern: '{_PUBLIC_HTTPS}'",
    ]
    for tool in _PW_LOOKS:
        out += [f"  - tool: <<server>>.{tool}", "    decision: allow"]
        if tool in _PW_WITH_FILENAME:
            out += [f"    arguments: {{filename: {{pattern: '{_PLAIN_FILENAME}'}}}}"]
    out += [
        "  - tool: <<server>>.browser_network_request",
        "    decision: require_approval",
        "    reason: Shows one request's headers and body, which can carry tokens.",
    ]
    for tool in _PW_ACTS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: require_approval",
            "    reason: Acts on the page as you.",
        ]
    for tool, reason in _PW_DENIED:
        out += [f"  - tool: <<server>>.{tool}", "    decision: deny", f"    reason: {reason}"]
    out += [
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the playwright template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


PLAYWRIGHT = Template(
    name="playwright",
    title="Playwright browser, look freely and approve actions",
    description=(
        "@playwright/mcp: snapshots, screenshots and public https:// navigation run; clicks, "
        "typing and forms need approval; code, uploads and cookie reads are denied."
    ),
    match=("playwright/mcp",),
    aliases=("browser",),
    source=_PLAYWRIGHT_SOURCE,
    rules=_sourced(_PLAYWRIGHT_SOURCE, "@playwright/mcp 0.0.86", _playwright_rules()),
    samples="""\
- name: take a snapshot
  tool: <<server>>.browser_snapshot
  expect: allow
- name: open a public page
  tool: <<server>>.browser_navigate
  arguments: {url: "https://playwright.dev/docs/intro"}
  expect: allow
- name: open localhost
  tool: <<server>>.browser_navigate
  arguments: {url: "http://localhost:3000/admin"}
  expect: deny
  check: arguments.url
- name: open a local file
  tool: <<server>>.browser_navigate
  arguments: {url: "file:///etc/passwd"}
  expect: deny
- name: a new tab on the cloud metadata address
  tool: <<server>>.browser_tabs
  arguments: {action: new, url: "https://169.254.169.254/latest/meta-data/"}
  expect: deny
  check: arguments.url
- name: list tabs
  tool: <<server>>.browser_tabs
  arguments: {action: list}
  expect: allow
- name: a screenshot saved outside the output folder
  tool: <<server>>.browser_take_screenshot
  arguments: {filename: ../../.bashrc}
  expect: deny
  check: arguments.filename
- name: a screenshot with a plain file name
  tool: <<server>>.browser_take_screenshot
  arguments: {filename: page.png, fullPage: true}
  expect: allow
- name: click a button
  tool: <<server>>.browser_click
  arguments: {element: Buy now, target: e12}
  expect: require_approval
- name: type into a field
  tool: <<server>>.browser_type
  arguments: {element: Search, target: e3, text: hello, submit: true}
  expect: require_approval
- name: run JavaScript
  tool: <<server>>.browser_evaluate
  arguments: {function: "() => document.cookie"}
  expect: deny
  rule: <<server>>.browser_evaluate
- name: read cookies
  tool: <<server>>.browser_cookie_list
  expect: deny
- name: upload a local file
  tool: <<server>>.browser_file_upload
  arguments: {paths: [/home/me/.ssh/id_ed25519]}
  expect: deny
- name: an unknown tool
  tool: <<server>>.browser_teleport
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# notion: Notion's hosted MCP server (mcp.notion.com)
# --------------------------------------------------------------------------- #
# The tool names are on the seven tools-* pages the source page links; they were
# read on 2026-12-07, when the pages were last modified on 2026-11-11. The older
# local server (makenotion/notion-mcp-server, API-* tools) is not this template.
_NOTION_SOURCE = "https://developers.notion.com/guides/mcp/mcp-supported-tools"
_NOTION_READS = (
    "notion-search",
    "notion-connector-search",
    "notion-fetch",
    "notion-list-private-pages",
    "notion-list-shared-pages",
    "notion-list-favorite-pages",
    "notion-list-recent-pages",
    "notion-list-page-backlinks",
    "notion-query-meeting-notes",
    "notion-get-self",
    "notion-get-teams",
    "notion-get-groups",
    "notion-get-users",
    "notion-get-tool-access",
    "notion-get-async-task",
    "notion-query-data-sources",
    "notion-query-multiple-data-sources",
    "notion-get-version-changes",
    "notion-view-version",
    "notion-get-comments",
    "notion-get-suggested-edit",
    "notion-download-attachment",
    "notion-get-file-download-urls",
    "notion-download-skill",
    "notion-get-enabled-skills",
    "notion-memory-search",
    "notion-search-agents",
    "notion-query-sessions",
    "notion-search-sessions",
    "notion-get-session-status",
    "notion-wait-session",
    "notion-list-session-events",
    "notion-read-session-event",
    "notion-calendar-list-calendars",
    "notion-calendar-list-events",
    "notion-calendar-list-coworkers-events",
    "notion-calendar-list-calendar-resources",
    "notion-calendar-list-contacts",
)
_NOTION_WRITES = (
    ("notion-create-pages", "Creates pages."),
    ("notion-update-page", "Changes a page's content or properties."),
    ("notion-move-pages", "Moves pages."),
    ("notion-duplicate-page", "Copies a page."),
    ("notion-create-database", "Creates a database."),
    ("notion-update-data-source", "Changes a database's fields and layout."),
    ("notion-create-view", "Adds a database view."),
    ("notion-update-view", "Changes a database view."),
    ("notion-restore-version", "Puts a page or database back to an earlier version."),
    ("notion-restore-pages", "Restores pages from the Trash."),
    ("notion-create-comment", "Comments as you."),
    ("notion-update-comment", "Changes your comments."),
    ("notion-set-discussion-resolved", "Resolves or reopens a discussion."),
    ("notion-set-comment-reaction", "Reacts as you."),
    ("notion-create-suggested-edit", "Proposes an edit as you."),
    ("notion-resolve-suggested-edit", "Applies or discards a proposed edit."),
    ("notion-create-file-upload", "Uploads a file to Notion."),
    ("notion-create-attachment", "Saves an attachment."),
    ("notion-create-folder", "Creates a folder."),
    ("notion-update-folder", "Changes a folder."),
    ("notion-convert-page-to-skill", "Creates a Skill from a page."),
    ("notion-upload-skill", "Imports a Skill."),
    ("notion-update-enabled-skills", "Enables or disables Skills."),
    ("notion-spawn-session", "Hands a task to a Custom Agent."),
    ("notion-send-message-to-session", "Sends an agent session a message."),
    ("notion-stop-session", "Stops an agent run."),
    ("notion-calendar-create-events", "Creates calendar events and invites people."),
    ("notion-calendar-update-events", "Changes a calendar event."),
    ("notion-delete-pages", "Moves pages to the Trash."),
    ("notion-delete-databases", "Moves a database and its entries to the Trash."),
    ("notion-delete-comment", "Deletes a comment."),
    ("notion-calendar-cancel-events", "Cancels an event for everyone invited."),
)


def _notion_rules() -> str:
    out = [
        "  # notion template: reading runs (rate-limited); creating, editing, moving,",
        "  # deleting, commenting, calendar changes and agent sessions need a person's",
        "  # yes. Notion's hosted server signs in with OAuth, which the gateway does",
        "  # not do: run it through a stdio proxy such as mcp-remote.",
    ]
    for tool in _NOTION_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 120, per_seconds: 60}",
        ]
    for tool, reason in _NOTION_WRITES:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: require_approval",
            f"    reason: {reason}",
        ]
    out += [
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the notion template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


NOTION = Template(
    name="notion",
    title="Notion, read freely and approve changes",
    description=(
        "Notion's hosted MCP server (mcp.notion.com): reads run (rate-limited); every "
        "change, comment, deletion, calendar edit and agent session needs approval."
    ),
    match=("mcp.notion.com",),
    source=_NOTION_SOURCE,
    rules=_sourced(_NOTION_SOURCE, "Notion's hosted MCP server docs (2026-11-11)", _notion_rules()),
    # The rules check tool names only, so the samples leave arguments out rather
    # than guess the hosted server's parameter names.
    samples="""\
- name: search the workspace
  tool: <<server>>.notion-search
  expect: allow
- name: read a page
  tool: <<server>>.notion-fetch
  expect: allow
- name: edit a page
  tool: <<server>>.notion-update-page
  expect: require_approval
- name: move pages to the Trash
  tool: <<server>>.notion-delete-pages
  expect: require_approval
  rule: <<server>>.notion-delete-pages
- name: cancel a meeting for everyone
  tool: <<server>>.notion-calendar-cancel-events
  expect: require_approval
- name: an unknown tool
  tool: <<server>>.notion-delete-workspace
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# stripe: Stripe's hosted MCP server (mcp.stripe.com)
# --------------------------------------------------------------------------- #
# The tool names are in the "Tools" table of the source page, read on 2026-12-07.
# The local @stripe/mcp package names its tools differently; it is not this template.
_STRIPE_SOURCE = "https://docs.stripe.com/mcp"
_STRIPE_READS = (
    "stripe_api_search",
    "stripe_api_details",
    "stripe_api_read",
    "get_stripe_account_info",
    "stripe_analytics",
    "stripe_directory_search",
    "get_balance_summary",
    "search_stripe_documentation",
    "stripe_implementation_planner",
)


def _stripe_rules() -> str:
    out = [
        "  # stripe template: reads run (rate-limited). stripe_api_write, which can",
        "  # charge, refund, pay out and delete, needs a person's yes, as do the other",
        "  # writes. The Treasury tools that move money are denied: send it from the",
        "  # Dashboard. Connect with an agent API key that has only the permissions",
        "  # the agent needs (Authorization: Bearer in the server's headers).",
    ]
    for tool in _STRIPE_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 60, per_seconds: 60}",
        ]
    out += [
        "  - tool: <<server>>.stripe_api_write",
        "    decision: require_approval",
        "    reason: Any Stripe POST, PATCH, PUT or DELETE, refunds and payouts included.",
        "  - tool: <<server>>.atlas_company_formation",
        "    decision: require_approval",
        "    reason: Prepares a company formation application.",
        "  - tool: <<server>>.setup_recipient",
        "    decision: require_approval",
        "    reason: Sets up a recipient that money can then be sent to.",
        "  - tool: <<server>>.send_stripe_feedback",
        "    decision: require_approval",
        "    reason: Sends Stripe a message as you.",
        "  - tool: <<server>>.send_money",
        "    decision: deny",
        "    reason: Sends money from a Treasury account.",
        "  - tool: <<server>>.transfer_money",
        "    decision: deny",
        "    reason: Moves money between Stripe balances.",
        "  - tool: <<server>>.convert_currency",
        "    decision: deny",
        "    reason: Converts funds between currencies.",
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the stripe template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


STRIPE = Template(
    name="stripe",
    title="Stripe, read freely, approve writes, never move money",
    description=(
        "Stripe's hosted MCP server (mcp.stripe.com): reads run (rate-limited); API writes, "
        "refunds included, need approval; send_money, transfer_money and convert_currency "
        "are denied."
    ),
    match=("mcp.stripe.com",),
    source=_STRIPE_SOURCE,
    rules=_sourced(_STRIPE_SOURCE, "Stripe's hosted MCP server docs (2026-12-07)", _stripe_rules()),
    # The rules check tool names only, so the samples leave arguments out rather
    # than guess the hosted server's parameter names.
    samples="""\
- name: read data with a GET method
  tool: <<server>>.stripe_api_read
  expect: allow
- name: search the documentation
  tool: <<server>>.search_stripe_documentation
  expect: allow
- name: a write, such as a refund
  tool: <<server>>.stripe_api_write
  expect: require_approval
  rule: <<server>>.stripe_api_write
- name: send money
  tool: <<server>>.send_money
  expect: deny
  rule: <<server>>.send_money
- name: move money between balances
  tool: <<server>>.transfer_money
  expect: deny
- name: an unknown tool
  tool: <<server>>.create_payout
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# gitlab: GitLab's own MCP server (https://<gitlab>/api/v4/mcp)
# --------------------------------------------------------------------------- #
# The tool names are in the "Tools by toolset" table of the source page (GitLab
# docs 19.7), read on 2026-12-07. The page lists tools per toolset without a
# description each, so reads and writes are told apart by the toolset text and
# GitLab's naming (get_/list_ read; save_/add_/create_ and the verbs write).
_GITLAB_SOURCE = "https://docs.gitlab.com/user/model_context_protocol/mcp_server_tools/"
_GITLAB_READS = (
    "get_mcp_server_version",
    "get_project",
    "get_user",
    "get_group",
    "list_groups",
    "list_projects",
    "list_project_members",
    "list_todos",
    "list_user_events",
    "list_milestones",
    "search",
    "search_labels",
    "semantic_search",
    "get_pages_content",
    "get_merge_request",
    "list_merge_requests",
    "get_merge_request_commits",
    "get_merge_request_diffs",
    "get_merge_request_pipelines",
    "get_merge_request_conflicts",
    "get_merge_request_notes",
    "get_work_item",
    "get_workitem_notes",
    "get_work_item_types",
    "get_saved_view_work_items",
    "list_work_item_saved_views",
    "list_work_items",
    "get_issue",
    "list_branches",
    "get_repository_file",
    "list_repository_tree",
    "get_commit",
    "list_commits",
    "list_releases",
    "list_tags",
    "get_pipeline",
    "get_pipeline_jobs",
    "get_job",
    "get_artifact_file",
    "list_pipelines",
    "list_pipeline_schedules",
    "validate_ci_file",
    "list_duo_agents_and_flows",
    "list_duo_sessions",
    "get_duo_session",
    "list_wiki_pages",
    "get_wiki_page",
    "list_vulnerabilities",
    "get_vulnerability",
    "query_graph",
    "get_orbit_context",
)
_GITLAB_WRITES = (
    ("save_project", "Creates or changes a project."),
    ("save_note", "Comments as you."),
    ("save_todo", "Changes your to-do items."),
    ("save_merge_request", "Creates or changes a merge request."),
    ("save_merge_request_review", "Reviews a merge request as you."),
    ("accept_merge_request", "Merges a merge request."),
    ("apply_suggestion", "Commits a suggested change."),
    ("save_work_item", "Creates or changes a work item."),
    ("link_work_items", "Links work items."),
    ("create_issue", "Creates an issue."),
    ("add_branch", "Creates a branch."),
    ("add_commit", "Pushes a commit."),
    ("fork_repository", "Forks a project."),
    ("save_pipeline", "Runs or changes a pipeline."),
    ("save_pipeline_job", "Plays a manual job, which can be a deploy."),
    ("manage_pipeline", "Retries, cancels or renames a pipeline."),
    ("start_duo_session", "Starts a GitLab Duo agent session."),
    ("send_duo_session_input", "Sends a GitLab Duo agent session input."),
    ("save_vulnerability", "Changes a vulnerability, such as dismissing it."),
    ("attach_scan_profile", "Attaches a security scan profile."),
)


def _gitlab_rules() -> str:
    out = [
        "  # gitlab template: reads run (rate-limited); every write (comments, merge",
        "  # requests, merges, commits, branches, pipelines, Duo sessions, security",
        "  # findings) needs a person's yes. Deleting a pipeline is denied: it",
        "  # removes the pipeline's jobs and logs for good. Orbit has one tool per",
        "  # command; the two the docs name run, the rest fall to the catch-all.",
    ]
    for tool in _GITLAB_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 120, per_seconds: 60}",
        ]
    for tool, reason in _GITLAB_WRITES:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: require_approval",
            f"    reason: {reason}",
        ]
    out += [
        "  - tool: <<server>>.delete_pipeline",
        "    decision: deny",
        "    reason: Deletes a pipeline with its jobs and logs; cannot be undone.",
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the gitlab template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


GITLAB = Template(
    name="gitlab",
    title="GitLab, read freely and approve writes",
    description=(
        "GitLab's MCP server (/api/v4/mcp): reads run (rate-limited); every write, merges "
        "and manual jobs included, needs approval; deleting a pipeline is denied."
    ),
    match=("/api/v4/mcp",),
    source=_GITLAB_SOURCE,
    rules=_sourced(_GITLAB_SOURCE, "GitLab's MCP server docs (GitLab 19.7)", _gitlab_rules()),
    # The rules check tool names only, so the samples leave arguments out rather
    # than guess the server's parameter names.
    samples="""\
- name: read a file
  tool: <<server>>.get_repository_file
  expect: allow
- name: list merge requests
  tool: <<server>>.list_merge_requests
  expect: allow
- name: merge a merge request
  tool: <<server>>.accept_merge_request
  expect: require_approval
  rule: <<server>>.accept_merge_request
- name: play a manual deploy job
  tool: <<server>>.save_pipeline_job
  expect: require_approval
- name: delete a pipeline
  tool: <<server>>.delete_pipeline
  expect: deny
  rule: <<server>>.delete_pipeline
- name: an Orbit command the docs do not name
  tool: <<server>>.run_orbit_command
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# google-drive: Google's hosted Drive MCP server (drivemcp.googleapis.com)
# --------------------------------------------------------------------------- #
# The tool names are in the toolset table of the source page (last updated
# 2026-12-04), read on 2026-12-07: 18 tools on /mcp/v1, 12 of them on /mcp/v1self.
_GDRIVE_SOURCE = "https://developers.google.com/workspace/drive/api/reference/mcp"
_GDRIVE_READS = (
    "search_files",
    "list_recent_files",
    "list_shared_drives",
    "read_file_content",
    "download_file_content",
    "get_file_metadata",
    "get_file_permissions",
    "get_shared_drive_metadata",
    "list_file_revisions",
)
_GDRIVE_WRITES = (
    ("create_file", "Creates a file in your Drive."),
    ("copy_file", "Copies a file."),
    ("update_file", "Changes a file."),
    ("upload_file_revision", "Replaces a file's content with a new revision."),
    ("add_comment_reply", "Replies to a comment as you."),
    ("resolve_comment_thread", "Resolves a comment thread."),
    ("request_access", "Asks a file's owner for access in your name."),
    ("trash_file", "Moves a file to the trash."),
)


def _gdrive_rules() -> str:
    out = [
        "  # google-drive template: reading and searching run (rate-limited); creating,",
        "  # changing, copying, commenting and trashing need a person's yes. Sharing is",
        "  # denied: it gives someone else your files. The server signs in with",
        "  # Google OAuth: run it through a proxy that does, or send a token in headers.",
    ]
    for tool in _GDRIVE_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 120, per_seconds: 60}",
        ]
    for tool, reason in _GDRIVE_WRITES:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: require_approval",
            f"    reason: {reason}",
        ]
    out += [
        "  - tool: <<server>>.share_file",
        "    decision: deny",
        "    reason: Gives other people access to your files.",
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the google-drive template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


GOOGLE_DRIVE = Template(
    name="google-drive",
    title="Google Drive, read freely and approve changes",
    description=(
        "Google's Drive MCP server (drivemcp.googleapis.com): reads and search run "
        "(rate-limited); changes, comments and trashing need approval; sharing is denied."
    ),
    match=("drivemcp.googleapis.com",),
    aliases=("gdrive", "drive"),
    source=_GDRIVE_SOURCE,
    rules=_sourced(_GDRIVE_SOURCE, "Google's Drive MCP server docs (2026-12-04)", _gdrive_rules()),
    # The rules check tool names only, so the samples leave arguments out rather
    # than guess the hosted server's parameter names.
    samples="""\
- name: search files
  tool: <<server>>.search_files
  expect: allow
- name: read a document
  tool: <<server>>.read_file_content
  expect: allow
- name: change a file
  tool: <<server>>.update_file
  expect: require_approval
- name: move a file to the trash
  tool: <<server>>.trash_file
  expect: require_approval
  rule: <<server>>.trash_file
- name: share a file
  tool: <<server>>.share_file
  expect: deny
  rule: <<server>>.share_file
- name: an unknown tool
  tool: <<server>>.delete_file_forever
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# aws: the AWS MCP Server (managed by AWS, reached through mcp-proxy-for-aws)
# --------------------------------------------------------------------------- #
# The tool names are on the source page, read on 2026-12-07. aws___call_aws is
# not on that page but is in the migration guide of the server it replaces
# (awslabs/mcp at 734ffd4a60c00417694fadb5fa083e8a76b8a90f,
# src/aws-api-mcp-server/MIGRATION.md); it gets run_script's rule. That older
# local server (awslabs.aws-api-mcp-server, call_aws) is superseded and is not
# this template: its tools fall to the catch-all deny.
_AWS_SOURCE = (
    "https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html"
)
_AWS_READS = (
    "aws___search_documentation",
    "aws___read_documentation",
    "aws___retrieve_skill",
    "aws___list_regions",
    "aws___get_regional_availability",
    "aws___get_tasks",
)


def _aws_rules() -> str:
    out = [
        "  # aws template: documentation, skills, regions and task status run. Calling",
        "  # AWS (a script, an API call) and making pre-signed S3 URLs need a person's",
        "  # yes: they act with your credentials, and a pre-signed URL is itself a",
        "  # credential. IAM is still the real limit: give the profile only what the",
        "  # agent needs.",
    ]
    for tool in _AWS_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 60, per_seconds: 60}",
        ]
    out += [
        "  - tool: <<server>>.aws___run_script",
        "    decision: require_approval",
        "    reason: Runs Python with your AWS credentials; it can change or delete resources.",
        "  - tool: <<server>>.aws___call_aws",
        "    decision: require_approval",
        "    reason: Calls the AWS API with your credentials.",
        "  - tool: <<server>>.aws___get_presigned_url",
        "    decision: require_approval",
        "    reason: Makes a URL that lets anyone holding it read or write an S3 object.",
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the aws template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


AWS = Template(
    name="aws",
    title="AWS, read the docs freely and approve every AWS call",
    description=(
        "The AWS MCP Server (through mcp-proxy-for-aws): documentation, skills and regions "
        "run; scripts, API calls and pre-signed S3 URLs need approval."
    ),
    match=("mcp-proxy-for-aws", "aws-mcp."),
    source=_AWS_SOURCE,
    rules=_sourced(_AWS_SOURCE, "the AWS MCP Server docs (2026-12-07)", _aws_rules()),
    # The rules check tool names only, so the samples leave arguments out rather
    # than guess the server's parameter names.
    samples="""\
- name: search the AWS documentation
  tool: <<server>>.aws___search_documentation
  expect: allow
- name: list regions
  tool: <<server>>.aws___list_regions
  expect: allow
- name: run a script against the account
  tool: <<server>>.aws___run_script
  expect: require_approval
  rule: <<server>>.aws___run_script
- name: make a pre-signed upload URL
  tool: <<server>>.aws___get_presigned_url
  expect: require_approval
- name: the superseded local server's call_aws
  tool: <<server>>.call_aws
  expect: deny
  rule: <<server>>.*
- name: an unknown tool
  tool: <<server>>.aws___delete_account
  expect: deny
  rule: <<server>>.*
""",
)

# --------------------------------------------------------------------------- #
# atlassian: sooperset/mcp-atlassian (Jira and Confluence)
# --------------------------------------------------------------------------- #
# The best-known Jira/Confluence server (Atlassian's own Rovo server is hosted and
# documents no tool list to pin). Tool names from src/mcp_atlassian/servers/jira.py
# and confluence.py at tag v0.24.8: each FastMCP tool is tagged read or write, and
# main.py mounts them under the jira and confluence namespaces (jira_get_issue).
_ATLASSIAN_SOURCE = (
    "https://github.com/sooperset/mcp-atlassian/tree/"
    "29518e3a438c1f92ad71bd78e7f02bdd0d3ee06c/src/mcp_atlassian/servers"
)
_ATLASSIAN_READS = (
    "jira_get_user_profile",
    "jira_search_assignable_users",
    "jira_get_issue_watchers",
    "jira_get_issue",
    "jira_search",
    "jira_search_fields",
    "jira_get_field_options",
    "jira_get_project_issues",
    "jira_get_transitions",
    "jira_get_worklog",
    "jira_download_attachments",
    "jira_get_issue_images",
    "jira_get_agile_boards",
    "jira_get_board_issues",
    "jira_get_sprints_from_board",
    "jira_get_sprint_issues",
    "jira_get_link_types",
    "jira_batch_get_changelogs",
    "jira_get_project_issue_types",
    "jira_get_create_fields",
    "jira_get_project_versions",
    "jira_get_project_components",
    "jira_get_all_projects",
    "jira_search_projects",
    "jira_get_project_fields",
    "jira_get_service_desk_for_project",
    "jira_get_service_desk_queues",
    "jira_get_queue_issues",
    "jira_get_request_types",
    "jira_get_request_type_fields",
    "jira_get_issue_proforma_forms",
    "jira_get_proforma_form_details",
    "jira_get_issue_dates",
    "jira_get_issue_sla",
    "jira_get_issue_development_info",
    "jira_get_issues_development_info",
    "jira_get_project_epic_hierarchy",
    "jira_get_cross_project_dependencies",
    "confluence_search",
    "confluence_get_page",
    "confluence_get_page_children",
    "confluence_get_space_page_tree",
    "confluence_get_comments",
    "confluence_get_labels",
    "confluence_get_inline_comments",
    "confluence_search_user",
    "confluence_get_page_history",
    "confluence_get_page_diff",
    "confluence_get_page_views",
    "confluence_get_attachments",
    "confluence_download_attachment",
    "confluence_download_content_attachments",
    "confluence_get_page_images",
    "confluence_list_page_templates",
    "confluence_get_page_template",
    "confluence_get_page_restrictions",
    "confluence_check_content_permissions",
    "confluence_get_space_permissions",
)
_ATLASSIAN_WRITES = (
    "jira_add_watcher",
    "jira_remove_watcher",
    "jira_create_issue",
    "jira_batch_create_issues",
    "jira_update_issue",
    "jira_assign_issue",
    "jira_move_issue",
    "jira_add_comment",
    "jira_edit_comment",
    "jira_add_worklog",
    "jira_link_to_epic",
    "jira_create_issue_link",
    "jira_create_remote_issue_link",
    "jira_remove_issue_link",
    "jira_transition_issue",
    "jira_create_sprint",
    "jira_update_sprint",
    "jira_add_issues_to_sprint",
    "jira_move_issues_to_backlog",
    "jira_create_customer_request",
    "jira_create_version",
    "jira_batch_create_versions",
    "jira_update_version",
    "jira_update_proforma_form_answers",
    "confluence_add_label",
    "confluence_create_page",
    "confluence_update_page",
    "confluence_update_page_section",
    "confluence_move_page",
    "confluence_add_comment",
    "confluence_reply_to_comment",
    "confluence_add_inline_comment",
    "confluence_upload_attachment",
    "confluence_upload_attachments",
    "confluence_create_page_from_template",
    "confluence_set_page_restrictions",
    "confluence_copy_page",
)


def _atlassian_rules() -> str:
    out = [
        "  # atlassian template: tools tagged read run (rate-limited); tools tagged",
        "  # write need a person's yes. Deleting an issue, a page or an attachment is",
        "  # denied: Jira deletes cannot be undone.",
    ]
    for tool in _ATLASSIAN_READS:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: allow",
            "    rate_limit: {max_calls: 120, per_seconds: 60}",
        ]
    for tool in _ATLASSIAN_WRITES:
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: require_approval",
            "    reason: Changes Jira or Confluence as you.",
        ]
    for tool in ("jira_delete_issue", "confluence_delete_page", "confluence_delete_attachment"):
        out += [
            f"  - tool: <<server>>.{tool}",
            "    decision: deny",
            "    reason: Deletes content; do it in Jira or Confluence.",
        ]
    out += [
        "  - tool: <<server>>.*",
        "    decision: deny",
        "    reason: Not covered by the atlassian template; add a rule if you need it.",
    ]
    return "\n".join(out) + "\n"


ATLASSIAN = Template(
    name="atlassian",
    title="Jira and Confluence, read freely and approve changes",
    description=(
        "mcp-atlassian: Jira and Confluence reads run (rate-limited); creating, editing, "
        "transitions and comments need approval; deleting issues, pages and attachments "
        "is denied."
    ),
    match=("mcp-atlassian",),
    aliases=("jira", "confluence"),
    source=_ATLASSIAN_SOURCE,
    rules=_sourced(_ATLASSIAN_SOURCE, "mcp-atlassian v0.24.8", _atlassian_rules()),
    samples="""\
- name: read an issue
  tool: <<server>>.jira_get_issue
  arguments: {issue_key: PROJ-1}
  expect: allow
- name: search with JQL
  tool: <<server>>.jira_search
  arguments: {jql: "project = PROJ AND status = Open"}
  expect: allow
- name: read a page
  tool: <<server>>.confluence_get_page
  arguments: {page_id: "123456"}
  expect: allow
- name: create an issue
  tool: <<server>>.jira_create_issue
  arguments: {project_key: PROJ, summary: Fix login, issue_type: Bug}
  expect: require_approval
- name: transition an issue
  tool: <<server>>.jira_transition_issue
  arguments: {issue_key: PROJ-1, transition_id: "31"}
  expect: require_approval
- name: change page restrictions
  tool: <<server>>.confluence_set_page_restrictions
  arguments: {page_id: "123456"}
  expect: require_approval
- name: delete an issue
  tool: <<server>>.jira_delete_issue
  arguments: {issue_key: PROJ-1}
  expect: deny
  rule: <<server>>.jira_delete_issue
- name: delete a page
  tool: <<server>>.confluence_delete_page
  arguments: {page_id: "123456"}
  expect: deny
- name: an unknown tool
  tool: <<server>>.jira_delete_project
  arguments: {project_key: PROJ}
  expect: deny
  rule: <<server>>.*
""",
)

TEMPLATES: dict[str, Template] = {
    t.name: t
    for t in (
        FILESYSTEM,
        GITHUB,
        POSTGRES,
        SQLITE,
        SLACK,
        FETCH,
        MEMORY,
        BRAVE_SEARCH,
        PLAYWRIGHT,
        NOTION,
        STRIPE,
        GITLAB,
        GOOGLE_DRIVE,
        AWS,
        ATLASSIAN,
    )
}


def get(name: str) -> Template | None:
    """A template by name or alias (case-insensitive)."""
    key = name.strip().lower()
    for template in TEMPLATES.values():
        if key == template.name or key in template.aliases:
            return template
    return None


def names() -> list[str]:
    return sorted(TEMPLATES)


def detect(entry: Mapping[str, Any]) -> Template | None:
    """The template whose server this gateway.yaml entry runs, if exactly one matches."""
    found = [t for t in TEMPLATES.values() if t.matches(entry)]
    return found[0] if len(found) == 1 else None


def document(server: str, template: Template, project: Path, extra: Iterable[str] = ()) -> str:
    """A complete policies.yaml holding just this template (``policy templates NAME``)."""
    head = [
        f"# {template.title} ({template.name} template, server {server!r}).",
        f"# {template.description}",
        *(f"# {line}" for line in extra),
    ]
    return (
        "\n".join(head)
        + "\nversion: 1\ndefault: deny\n\nrules:\n"
        + template.render_rules(server, project)
    )
