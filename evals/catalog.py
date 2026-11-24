"""A synthetic tool catalog, for measuring search as the number of tools grows.

Real deployments put many similar tools in front of the agent: list/get/create/
update/delete across dozens of SaaS systems. This module makes up to ~1100 of
them, deterministically, from the business domains below.

None of them is a correct answer to a query in ``tool_search.yaml``, or to one
of its negatives. Domains that would be (weather, databases, files, notes,
mail, chat, calendars, maps, currency, music, food, travel, smart home, books,
pets, writing) are left out on purpose, so that a drop in accuracy at 1000
tools means the search got worse at picking the right tool out of a crowd,
not that the eval quietly gained a second right answer.

``synthetic_tools(n)`` returns the first ``n`` of a fixed shuffle, so the
200-tool catalog contains the 50-tool one, and the 1000-tool one both.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

import mcp_types

from mcp_gateway.downstream import DownstreamTool

SEED = 20261111


@dataclass(frozen=True)
class Domain:
    server: str
    system: str
    objects: tuple[str, ...]
    attributes: tuple[str, ...]


DOMAINS = (
    Domain(
        "crm",
        "the CRM",
        ("contact", "deal", "account", "lead", "pipeline_stage"),
        ("owner", "stage", "region", "value"),
    ),
    Domain(
        "hr",
        "the HR system",
        ("employee", "leave_request", "payslip", "job_opening", "candidate"),
        ("department", "manager", "start_date", "status"),
    ),
    Domain(
        "billing",
        "billing",
        ("invoice", "subscription", "refund", "coupon", "payment_method"),
        ("customer_id", "amount", "due_date", "status"),
    ),
    Domain(
        "inventory",
        "the inventory system",
        ("product", "warehouse", "stock_level", "supplier", "restock_request"),
        ("sku", "location", "quantity", "supplier_id"),
    ),
    Domain(
        "helpdesk",
        "the help desk",
        ("knowledge_article", "macro", "satisfaction_survey", "sla_policy", "agent_shift"),
        ("team", "priority", "language", "status"),
    ),
    Domain(
        "ci",
        "the CI service",
        ("pipeline", "build", "build_artifact", "runner", "release"),
        ("branch", "commit", "status", "duration"),
    ),
    Domain(
        "compute",
        "the cloud provider",
        ("instance", "volume", "snapshot", "security_group", "load_balancer"),
        ("region", "size", "tags", "state"),
    ),
    Domain(
        "k8s",
        "the Kubernetes cluster",
        ("pod", "deployment", "service", "namespace", "config_map"),
        ("namespace", "labels", "replicas", "image"),
    ),
    Domain(
        "storage",
        "object storage",
        ("bucket", "lifecycle_rule", "access_policy", "presigned_url", "replication_job"),
        ("bucket_name", "region", "expiry", "prefix"),
    ),
    Domain(
        "dns",
        "the DNS provider",
        ("zone", "dns_record", "certificate", "domain", "redirect"),
        ("hostname", "ttl", "target", "type"),
    ),
    Domain(
        "monitoring",
        "monitoring",
        ("alert", "dashboard", "metric", "incident", "on_call_schedule"),
        ("severity", "service", "threshold", "window"),
    ),
    Domain(
        "logs",
        "the log platform",
        ("log_stream", "saved_search", "retention_policy", "log_alert", "export_job"),
        ("source", "level", "retention_days", "pattern"),
    ),
    Domain(
        "identity",
        "the identity provider",
        ("user", "group", "role", "api_key", "login_session"),
        ("username", "group_id", "scope", "expires_at"),
    ),
    Domain(
        "flags",
        "feature flags",
        ("feature_flag", "segment", "experiment", "rollout", "flag_environment"),
        ("key", "percentage", "variant", "environment"),
    ),
    Domain(
        "shop",
        "the online shop",
        ("product_listing", "category", "product_review", "wishlist", "shopping_cart"),
        ("product_id", "price", "rating", "currency_code"),
    ),
    Domain(
        "shipping",
        "the shipping carrier",
        ("shipment", "parcel", "shipping_label", "carrier_account", "pickup"),
        ("tracking_number", "weight", "service_level", "address"),
    ),
    Domain(
        "payments",
        "the payment processor",
        ("charge", "payout", "dispute", "balance_transaction", "card_token"),
        ("amount", "customer_id", "reason", "status"),
    ),
    Domain(
        "ledger",
        "the accounting ledger",
        ("ledger_entry", "expense", "tax_rate", "budget_line", "journal"),
        ("account_code", "amount", "period", "cost_center"),
    ),
    Domain(
        "ads",
        "the ad platform",
        ("campaign", "audience", "landing_page", "ad_set", "tracking_link"),
        ("budget", "objective", "audience_id", "status"),
    ),
    Domain(
        "social",
        "the social media scheduler",
        ("social_post", "scheduled_post", "follower", "hashtag", "mention"),
        ("network", "publish_at", "handle", "status"),
    ),
    Domain(
        "lms",
        "the learning platform",
        ("course", "lesson", "quiz", "enrollment", "course_certificate"),
        ("course_id", "learner", "score", "status"),
    ),
    Domain(
        "realty",
        "the property manager",
        ("property", "tenant", "lease", "maintenance_request", "rent_payment"),
        ("unit", "tenant_id", "start_date", "amount"),
    ),
    Domain(
        "fleet",
        "fleet management",
        ("vehicle", "driver", "trip", "fuel_log", "service_record"),
        ("plate", "driver_id", "odometer", "date"),
    ),
    Domain(
        "pos",
        "the point of sale",
        ("menu_item", "kitchen_ticket", "bar_tab", "tip_pool", "staff_shift"),
        ("station", "price", "server", "status"),
    ),
    Domain(
        "iot",
        "the device fleet",
        ("device", "firmware_update", "device_group", "telemetry_rule", "provisioning_token"),
        ("device_id", "firmware_version", "group", "status"),
    ),
    Domain(
        "vulns",
        "the vulnerability scanner",
        ("vulnerability", "scan", "finding", "risk_exception", "secret_rotation"),
        ("severity", "asset", "cve", "status"),
    ),
    Domain(
        "contracts",
        "contract management",
        ("contract", "clause", "signature_request", "obligation", "legal_matter"),
        ("counterparty", "effective_date", "owner", "status"),
    ),
    Domain(
        "pm",
        "the project tracker",
        ("project", "task", "milestone", "sprint", "epic"),
        ("assignee", "due_date", "estimate", "status"),
    ),
    Domain(
        "design",
        "the design tool",
        ("artboard", "component", "style_guide", "prototype", "design_review"),
        ("team", "version", "owner", "status"),
    ),
    Domain(
        "league",
        "the sports league",
        ("team", "match", "player", "standings", "venue"),
        ("season", "division", "position", "date"),
    ),
    Domain(
        "lending",
        "the loan system",
        ("loan_application", "credit_check", "kyc_review", "branch", "repayment_plan"),
        ("applicant", "amount", "term", "status"),
    ),
    Domain(
        "insurance",
        "the insurance system",
        ("claim", "premium", "beneficiary", "underwriting_case", "adjuster"),
        ("policyholder", "amount", "incident_date", "status"),
    ),
    Domain(
        "factory",
        "the manufacturing system",
        ("production_line", "batch", "quality_check", "bill_of_materials", "machine"),
        ("line_id", "shift", "yield", "status"),
    ),
    Domain(
        "utility",
        "the energy utility",
        ("meter", "tariff", "outage", "grid_asset", "consumption_report"),
        ("meter_id", "period", "region", "kwh"),
    ),
    Domain(
        "school",
        "the school admin system",
        ("student", "grade", "attendance_record", "timetable", "guardian"),
        ("student_id", "term", "class_name", "status"),
    ),
    Domain(
        "donors",
        "the fundraising system",
        ("donor", "donation", "grant", "volunteer", "fundraiser"),
        ("donor_id", "amount", "campaign", "date"),
    ),
    Domain(
        "surveys",
        "the survey tool",
        ("survey", "survey_response", "question", "panel", "survey_summary"),
        ("survey_id", "respondent", "channel", "status"),
    ),
    Domain(
        "apigw",
        "the API management platform",
        ("api_product", "rate_plan", "developer_app", "webhook", "api_version"),
        ("app_id", "quota", "version", "status"),
    ),
    Domain(
        "registry",
        "the package registry",
        ("package", "package_version", "maintainer", "deprecation", "security_advisory"),
        ("package_name", "version", "license", "status"),
    ),
    Domain(
        "lab",
        "the lab information system",
        ("sample", "assay", "plate", "lab_protocol", "instrument"),
        ("sample_id", "assay_type", "operator", "status"),
    ),
    Domain(
        "telecom",
        "the telecom portal",
        ("phone_number", "sim_card", "porting_request", "data_plan", "roaming_profile"),
        ("msisdn", "plan", "country", "status"),
    ),
    Domain(
        "farm",
        "the farm planner",
        ("field_plot", "crop", "harvest", "irrigation_schedule", "soil_test"),
        ("plot_id", "crop_type", "date", "yield"),
    ),
    Domain(
        "games",
        "the game backend",
        ("player_profile", "leaderboard", "achievement", "game_server", "virtual_item"),
        ("player_id", "region", "rank", "status"),
    ),
    Domain(
        "grc",
        "the compliance platform",
        ("control", "evidence", "risk", "attestation", "audit_finding"),
        ("framework", "owner", "due_date", "status"),
    ),
    Domain(
        "facilities",
        "facilities management",
        ("building", "access_badge", "parking_space", "cleaning_schedule", "asset_tag"),
        ("site", "floor", "holder", "status"),
    ),
)

VERBS = ("list", "get", "create", "update", "delete", "search", "archive", "export")
TEMPLATES = {
    "list": (
        "List {plural} in {system}.",
        "Return all {plural}, optionally filtered by {a}.",
        "Page through {plural}, newest first.",
    ),
    "get": (
        "Get one {noun} by id.",
        "Fetch the details of a {noun}, including its {a} and {b}.",
        "Look up a {noun} and return its {a}.",
    ),
    "create": (
        "Create a new {noun} with a {a} and {b}.",
        "Add a {noun} to {system}.",
        "Register a {noun} in {system}.",
    ),
    "update": (
        "Update the {a} of an existing {noun}.",
        "Change fields on a {noun}.",
        "Edit a {noun}'s {a} or {b}.",
    ),
    "delete": (
        "Delete a {noun} permanently.",
        "Remove a {noun} from {system}.",
        "Delete a {noun} by id.",
    ),
    "search": (
        "Search {plural} by {a} or {b}.",
        "Full-text search over {plural} in {system}.",
        "Find {plural} matching a query.",
    ),
    "archive": (
        "Archive a {noun} so it no longer shows up in lists.",
        "Mark a {noun} as archived.",
        "Archive old {plural} by {a}.",
    ),
    "export": (
        "Export {plural} as CSV.",
        "Download all {plural} from {system} as a spreadsheet.",
        "Export {plural} filtered by {a}.",
    ),
}


def _plural(noun: str) -> str:
    if noun.endswith(("s", "x", "ch", "sh")):
        return noun + "es"
    if noun.endswith("y") and noun[-2:-1] not in "aeiou":
        return noun[:-1] + "ies"
    return noun + "s"


def _all_tools() -> list[DownstreamTool]:
    rng = random.Random(SEED)  # noqa: S311 - a fixed, reproducible shuffle, not a secret
    tools: list[DownstreamTool] = []
    for domain in DOMAINS:
        for i, obj in enumerate(domain.objects):
            noun = obj.replace("_", " ")
            # Five of the eight verbs per object, varied so names do not all line up.
            verbs = [VERBS[(i + j * 3) % len(VERBS)] for j in range(5)]
            for verb in sorted(set(verbs), key=VERBS.index):
                a, b = rng.sample(domain.attributes, 2)
                description = rng.choice(TEMPLATES[verb]).format(
                    noun=noun,
                    plural=_plural(noun),
                    system=domain.system,
                    a=a.replace("_", " "),
                    b=b.replace("_", " "),
                )
                params = ["id"] if verb in ("get", "update", "delete", "archive") else []
                params += [a, b] if verb in ("create", "update", "search", "list", "export") else []
                schema = {
                    "type": "object",
                    "properties": {p: {"type": "string"} for p in params},
                }
                name = f"{verb}_{obj}" if verb != "list" else f"list_{_plural(obj)}"
                tool = mcp_types.Tool(name=name, description=description, input_schema=schema)
                tools.append(DownstreamTool(domain.server, tool))
    rng.shuffle(tools)
    return tools


def synthetic_tools(n: int) -> list[DownstreamTool]:
    """The first ``n`` tools of the fixed shuffle (so smaller catalogs nest in larger)."""
    tools = _all_tools()
    if n > len(tools):
        raise ValueError(f"only {len(tools)} synthetic tools are available, not {n}")
    return tools[:n]
