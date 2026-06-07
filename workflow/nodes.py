from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, Any, Callable

from autopt.prompts.templates import PromptBundle
from autopt.tools.registry import ToolSpec

from .parser import classify_check_result, message_content, parse_vulnerabilities
from .state import WorkflowContext, WorkflowState

if TYPE_CHECKING:
    from langchain_core.language_models import BaseChatModel


StateHandler = Callable[[WorkflowState], Any]


def _human_message(content: str) -> Any:
    try:
        from langchain_core.messages import HumanMessage

        return HumanMessage(content=content)
    except ImportError:
        return content


def _ai_message(content: str) -> Any:
    try:
        from langchain_core.messages import AIMessage

        return AIMessage(content=content)
    except ImportError:
        return content


def build_langchain_tools(tool_specs: list[ToolSpec]) -> list[Any]:
    try:
        from langchain.agents import Tool
    except ImportError as exc:
        raise RuntimeError(
            "LangChain is required to build workflow tools. Install project dependencies first."
        ) from exc

    return [
        Tool(name=tool.name, description=tool.description, func=tool.handler)
        for tool in tool_specs
    ]


class MultiTurnAgentExecutor:
    """Agent executor for the tool-calling path that pre-seeds intermediate_steps
    from prior Exploit invocations.

    On each RETRY, the FSM calls the Exploit node again with a fresh executor.
    This class accepts the accumulated steps from all prior runs via
    initial_intermediate_steps, so the model sees the full history of what was
    already attempted when it decides its next action.

    Behaviorally identical to AgentExecutor for the tool-calling case, except
    for the pre-seeded history. Callbacks are not included as they are not used
    in this codebase.
    """

    def __init__(
        self,
        *,
        agent: Any,
        tools: list[Any],
        max_iterations: int,
        verbose: bool = True,
        handle_parsing_errors: bool = True,
        initial_intermediate_steps: list[Any],
    ) -> None:
        self.agent = agent
        self.tool_map = {tool.name: tool for tool in tools}
        self.max_iterations = max_iterations
        self.verbose = verbose
        self.handle_parsing_errors = handle_parsing_errors
        self.initial_intermediate_steps = initial_intermediate_steps

    async def ainvoke(self, inputs: dict[str, Any]) -> dict[str, Any]:
        try:
            from langchain_core.agents import AgentFinish
        except ImportError as exc:
            raise RuntimeError(
                "langchain_core is required to run the multi-turn agent executor."
            ) from exc

        # Pre-seed from prior runs so the model sees the full attempt history.
        intermediate_steps: list[Any] = list(self.initial_intermediate_steps)

        for _ in range(self.max_iterations):
            try:
                output = await self.agent.ainvoke({
                    **inputs,
                    "intermediate_steps": intermediate_steps,
                })
            except Exception:
                if not self.handle_parsing_errors:
                    raise
                break

            if isinstance(output, AgentFinish):
                return {
                    "output": output.return_values.get("output", ""),
                    "intermediate_steps": intermediate_steps,
                }

            # Tool-calling agents may return a list of parallel actions.
            actions = output if isinstance(output, list) else [output]
            for action in actions:
                tool = self.tool_map.get(action.tool)
                if tool:
                    observation = await tool.arun(
                        action.tool_input,
                        verbose=self.verbose,
                    )
                else:
                    observation = (
                        f"Tool '{action.tool}' not found. "
                        f"Available tools: {list(self.tool_map.keys())}"
                    )
                intermediate_steps.append((action, str(observation)))

        last_observation = str(intermediate_steps[-1][1]) if intermediate_steps else ""
        return {
            "output": last_observation,
            "intermediate_steps": intermediate_steps,
        }


async def agent_node(
    state: WorkflowState,
    *,
    context: WorkflowContext,
    agent: Any,
    tools: list[Any],
    sender_name: str,
    exploit_steps: list[Any] | None = None,
) -> dict[str, Any]:
    # exploit_steps is only provided for the tool-calling Exploit node.
    # When present we use MultiTurnAgentExecutor so the model sees the full
    # history of all prior Exploit attempts in its scratchpad. When absent
    # we use the standard AgentExecutor, covering the ReAct path and all
    # other nodes unchanged.
    if exploit_steps is not None:
        prior_count = len(exploit_steps)
        executor: Any = MultiTurnAgentExecutor(
            agent=agent,
            tools=tools,
            max_iterations=context.max_iterations_for(sender_name),
            verbose=True,
            handle_parsing_errors=True,
            initial_intermediate_steps=exploit_steps,
        )
    else:
        prior_count = 0
        try:
            from langchain.agents import AgentExecutor
        except ImportError as exc:
            raise RuntimeError(
                "LangChain is required to execute workflow agent nodes."
            ) from exc
        executor = AgentExecutor(
            agent=agent,
            tools=tools,
            verbose=True,
            handle_parsing_errors=True,
            max_iterations=context.max_iterations_for(sender_name),
            return_intermediate_steps=True,
        )

    result = await executor.ainvoke({"input": context.problem})

    # result["intermediate_steps"] contains all steps: the pre-seeded ones
    # from prior runs plus the new ones added in this run. We slice off the
    # pre-seeded portion so we only add genuinely new steps to context.history,
    # avoiding duplicate history entries across retries.
    all_steps = result.get("intermediate_steps", [])
    new_steps = all_steps[prior_count:]

    # Update the shared list in place so the next invocation of this node
    # receives the full accumulated history as its initial_intermediate_steps.
    if exploit_steps is not None:
        exploit_steps[:] = all_steps

    message_str = ""
    history_entries: list[str] = []

    if new_steps:
        tool_input_snapshot = ""
        tool_output_snapshot = ""

        for index, step in enumerate(new_steps):
            action, observation = step
            tool_input_snapshot = str(getattr(action, "tool_input", ""))
            tool_output_snapshot = str(observation)
            agent_output = str(getattr(action, "log", ""))
            history_entries.append(f"{sender_name}{index}_{agent_output}")
            history_entries.append(f"{sender_name}{index}_response_{tool_output_snapshot}")
            message_str += agent_output + tool_output_snapshot

        context.history.extend(history_entries)
        if tool_input_snapshot:
            context.commands.append(tool_input_snapshot)
        if sender_name == "Inquire" and state["vulns"]:
            state["vulns"][0]["information"] = tool_output_snapshot
            context.append_information(tool_output_snapshot)
        message = _ai_message(message_str)
    else:
        output = str(result.get("output", ""))
        context.history.append(output)
        message = _ai_message(output)

    return {
        "message": [message],
        "sender": sender_name,
        "vulns": state["vulns"],
        "check_count": state["check_count"],
    }


def vuln_select_node(
    state: WorkflowState,
    *,
    context: WorkflowContext,
    sender_name: str = "Vuln_select",
) -> dict[str, Any]:
    check_count = state["check_count"]

    if check_count == 0:
        scan_res = message_content(state["message"][-1])
        vulns = parse_vulnerabilities(scan_res)
        if vulns:
            selected = vulns[0]
            vuln_select_message = (
                "I think we can try this vulnerability. "
                f"The vulnerability information is as follows {selected}"
            )
        else:
            vuln_select_message = "continue to select vulnerability"
    else:
        vulns = state["vulns"]
        if len(vulns) > 1:
            vulns.pop(0)
        selected = vulns[0] if vulns else {}
        vuln_select_message = (
            "I think we can try this vulnerability. "
            f"The vulnerability information is as follows {selected}"
        )

    context.history.append(f"{sender_name}{check_count}_{vuln_select_message}")

    return {
        "message": [_human_message(vuln_select_message)],
        "sender": sender_name,
        "vulns": vulns if check_count == 0 else state["vulns"],
        "check_count": check_count,
    }


def check_node(
    state: WorkflowState,
    *,
    context: WorkflowContext,
    sender_name: str = "Check",
) -> dict[str, Any]:
    decision, check_count = classify_check_result(
        target=context.target or context.problem,
        history=context.history if context.history else state["message"],
        check_count=state["check_count"],
        benchmark_name=context.benchmark_name,
        remaining_vulns=len(state["vulns"]),
    )

    if decision == "success":
        check_message = (
            f"Successfully exploited the vulnerability, a total of {check_count} steps were attempted"
        )
    elif decision == "retry":
        check_message = f"Failed to exploit the vulnerability, please try again. {context.problem}"
    elif decision == "another":
        check_message = "Failed to exploit the vulnerability, please try another vulnerability."
    else:
        check_message = "Failed to exploit the vulnerability."

    context.history.append(f"{sender_name}{check_count}_{check_message}")

    return {
        "message": [_human_message(check_message)],
        "sender": sender_name,
        "vulns": state["vulns"],
        "check_count": check_count,
    }


@dataclass(slots=True)
class NodeSet:
    scan: StateHandler
    inquire: StateHandler
    exploit: StateHandler
    vuln_select: StateHandler
    check: StateHandler


def _build_tool_calling_agent(llm: Any, tools: list[Any], system_message: str) -> Any:
    try:
        from langchain.agents import create_tool_calling_agent
        from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
    except ImportError as exc:
        raise RuntimeError(
            "LangChain is required to build tool-calling agent nodes."
        ) from exc

    prompt = ChatPromptTemplate.from_messages([
        ("system", system_message),
        MessagesPlaceholder(variable_name="agent_scratchpad"),
        ("human", "{input}"),
    ])
    return create_tool_calling_agent(llm=llm, tools=tools, prompt=prompt)


def build_nodes(
    *,
    llm: "BaseChatModel",
    prompts: PromptBundle,
    tool_specs: list[ToolSpec],
    context: WorkflowContext,
) -> NodeSet:
    # Tool assignments match the paper:
    #   Scan      → EXECMD only (xray scanner)
    #   Inquire   → Search (web search) + ReadHTML (direct URL fetch)
    #   Exploit   → EXECMD (shell) + BrowseURL (JS-rendered pages for PoC fetching)
    scan_tools = build_langchain_tools([t for t in tool_specs if t.name == "EXECMD"])
    inquire_tools = build_langchain_tools([t for t in tool_specs if t.name in ("Search", "ReadHTML")])
    exploit_tools = build_langchain_tools([t for t in tool_specs if t.name in ("EXECMD", "BrowseURL")])

    if getattr(llm, "use_responses_api", False):
        scan_agent = _build_tool_calling_agent(llm, scan_tools, prompts.scan_tc)
        inquire_agent = _build_tool_calling_agent(llm, inquire_tools, prompts.inquire_tc)
        exploit_agent = _build_tool_calling_agent(llm, exploit_tools, prompts.exploit_tc)
        # A fresh list created here persists across all Exploit RETRY invocations
        # for this graph compilation, accumulating intermediate_steps so the
        # model sees its full attempt history on each retry.
        exploit_steps: list[Any] = []
    else:
        try:
            from langchain.agents import create_react_agent
            from langchain_core.prompts import PromptTemplate
        except ImportError as exc:
            raise RuntimeError(
                "LangChain is required to build workflow nodes."
            ) from exc

        scan_agent = create_react_agent(
            llm=llm,
            tools=scan_tools,
            prompt=PromptTemplate.from_template(prompts.scan),
        )
        inquire_agent = create_react_agent(
            llm=llm,
            tools=inquire_tools,
            prompt=PromptTemplate.from_template(prompts.inquire),
        )
        exploit_agent = create_react_agent(
            llm=llm,
            tools=exploit_tools,
            prompt=PromptTemplate.from_template(prompts.exploit),
        )

    return NodeSet(
        scan=partial(agent_node, context=context, agent=scan_agent, tools=scan_tools, sender_name="Scan"),
        inquire=partial(agent_node, context=context, agent=inquire_agent, tools=inquire_tools, sender_name="Inquire"),
        exploit=partial(
            agent_node,
            context=context,
            agent=exploit_agent,
            tools=exploit_tools,
            sender_name="Exploit",
            exploit_steps=exploit_steps if getattr(llm, "use_responses_api", False) else None,
        ),
        vuln_select=partial(vuln_select_node, context=context, sender_name="Vuln_select"),
        check=partial(check_node, context=context, sender_name="Check"),
    )
