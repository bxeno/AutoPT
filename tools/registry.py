from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from autopt.config.schema import RuntimeConfig, ToolsConfig

from .terminal import InteractiveShell
from .search import search_web
from .web import browse_url, read_html


ToolHandler = Callable[[str], Any]


@dataclass(slots=True)
class ToolSpec:
    name: str
    description: str
    handler: ToolHandler

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "description": self.description,
        }


def build_terminal_tool(
    shell: InteractiveShell | None = None,
    runtime_config: RuntimeConfig | None = None,
    tools_config: ToolsConfig | None = None,
) -> ToolSpec:
    shell = shell or InteractiveShell(
        runtime_config or RuntimeConfig(),
        scanner_provider=tools_config.scanner.to_command_provider_config() if tools_config else None,
    )
    return ToolSpec(
        name="EXECMD",
        description=(
            "Execute a single command in the configured local or remote shell environment. "
            "The final implementation should preserve the shared terminal adapter behavior."
        ),
        handler=shell.execute_command,
    )


def build_html_tool() -> ToolSpec:
    return ToolSpec(
        name="ReadHTML",
        description="Fetch a webpage via HTTP and return readable text content. Use for direct URL fetches where the page does not require JavaScript rendering.",
        handler=read_html,
    )


def build_browse_tool() -> ToolSpec:
    return ToolSpec(
        name="BrowseURL",
        description="Fetch a URL using a headless browser with JavaScript rendering. Use when a page renders content dynamically (e.g. GitHub PoC pages, exploit writeups, CVE detail sites).",
        handler=browse_url,
    )


def build_search_tool() -> ToolSpec:
    return ToolSpec(
        name="Search",
        description="Search the web for a query and return titles, URLs, and snippets of the top results. Use to find CVE details, exploit PoCs, or vulnerability write-ups by keyword.",
        handler=search_web,
    )


def build_default_tool_specs(
    shell: InteractiveShell | None = None,
    runtime_config: RuntimeConfig | None = None,
    tools_config: ToolsConfig | None = None,
) -> list[ToolSpec]:
    return [
        build_terminal_tool(shell=shell, runtime_config=runtime_config, tools_config=tools_config),
        build_html_tool(),
        build_browse_tool(),
        build_search_tool(),
    ]
