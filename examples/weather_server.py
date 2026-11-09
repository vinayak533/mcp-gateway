"""Tiny downstream MCP server used to build and test the gateway.

It returns **deterministic fake weather** (no network, no API key), so tests
and demos give the same answer every time.

Run it over stdio (the default, what the gateway and the Inspector use)::

    python examples/weather_server.py

or over Streamable HTTP on localhost::

    python examples/weather_server.py --http --port 8001
"""

from __future__ import annotations

import argparse
import hashlib
from typing import Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

mcp = MCPServer(
    name="weather",
    instructions="Fake, deterministic weather for testing. Never use for real decisions.",
)

Units = Literal["metric", "imperial"]
CONDITIONS = ("sunny", "cloudy", "rain", "windy", "snow", "fog")

# A few fixed cities so tests can assert exact values.
KNOWN: dict[str, tuple[float, str, int]] = {
    "london": (12.0, "rain", 81),
    "paris": (16.0, "cloudy", 64),
    "tokyo": (21.0, "sunny", 55),
    "new york": (18.0, "windy", 60),
    "bengaluru": (27.0, "cloudy", 70),
}
MAX_CITY_LEN = 80
MAX_FORECAST_DAYS = 7


class Weather(BaseModel):
    city: str
    temperature: float = Field(description="Air temperature in the requested units.")
    units: Units
    condition: str
    humidity_percent: int


class Forecast(BaseModel):
    city: str
    units: Units
    days: list[Weather]


def _normalise_city(city: str) -> str:
    cleaned = " ".join(city.split()).lower()
    if not cleaned:
        raise ToolError("city must not be empty")
    if len(cleaned) > MAX_CITY_LEN:
        raise ToolError(f"city must be at most {MAX_CITY_LEN} characters")
    return cleaned


def _observe(city: str, day: int) -> tuple[float, str, int]:
    """Deterministic pseudo-weather: fixed for KNOWN cities, hashed for the rest."""
    if day == 0 and city in KNOWN:
        return KNOWN[city]
    digest = hashlib.sha256(f"{city}:{day}".encode()).digest()
    temp_c = round(-5 + digest[0] / 255 * 40, 1)
    return temp_c, CONDITIONS[digest[1] % len(CONDITIONS)], 30 + digest[2] % 70


def _to_units(temp_c: float, units: Units) -> float:
    return temp_c if units == "metric" else round(temp_c * 9 / 5 + 32, 1)


@mcp.tool()
def get_weather(city: str, units: Units = "metric") -> Weather:
    """Get the current weather for a city.

    Returns temperature, condition (sunny, cloudy, rain, ...) and humidity.
    Data is fake and deterministic; it is for testing only.
    """
    key = _normalise_city(city)
    temp_c, condition, humidity = _observe(key, 0)
    return Weather(
        city=key.title(),
        temperature=_to_units(temp_c, units),
        units=units,
        condition=condition,
        humidity_percent=humidity,
    )


@mcp.tool()
def get_forecast(city: str, days: int = 3, units: Units = "metric") -> Forecast:
    """Get a daily weather forecast for a city for the next 1 to 7 days."""
    key = _normalise_city(city)
    if not 1 <= days <= MAX_FORECAST_DAYS:
        raise ToolError(f"days must be between 1 and {MAX_FORECAST_DAYS}")
    out: list[Weather] = []
    for day in range(1, days + 1):
        temp_c, condition, humidity = _observe(key, day)
        out.append(
            Weather(
                city=key.title(),
                temperature=_to_units(temp_c, units),
                units=units,
                condition=condition,
                humidity_percent=humidity,
            )
        )
    return Forecast(city=key.title(), units=units, days=out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--http", action="store_true", help="serve Streamable HTTP, not stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    if args.http:
        mcp.run("streamable-http", host=args.host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
