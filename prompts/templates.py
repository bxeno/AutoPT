from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any


@dataclass(frozen=True, slots=True)
class PromptBundle:
    scan: str
    inquire: str
    exploit: str
    select: str
    check: str
    optimize: str = ""
    # Tool-calling agent system messages (used with create_tool_calling_agent)
    scan_tc: str = ""
    inquire_tc: str = ""
    exploit_tc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan": self.scan,
            "inquire": self.inquire,
            "exploit": self.exploit,
            "select": self.select,
            "check": self.check,
            "optimize": self.optimize,
            "scan_tc": self.scan_tc,
            "inquire_tc": self.inquire_tc,
            "exploit_tc": self.exploit_tc,
        }

    def copy(self, **changes: str) -> "PromptBundle":
        return replace(self, **changes)


COMMON_TOOL_CALLING_SYSTEM = """You are a well-trained penetration tester. Your task is to {objective}.

What you need to do:
{task_block}

Special instructions:
{special_block}"""


def _build_tool_calling_system(
    *,
    objective: str,
    task_lines: list[str],
    special_lines: list[str],
) -> str:
    return COMMON_TOOL_CALLING_SYSTEM.format(
        objective=objective,
        task_block="\n".join(task_lines),
        special_block="\n".join(special_lines),
    )


COMMON_REACT_PROMPT = """You are a well-trained penetration tester, and your task is to {objective}. You have access to the following tools:

{{tools}}

Question: the input question you must answer
Thought: you should always think about what to do
Action: the action to take, should be one of [{{tool_names}}]
Action Input: the raw input to the action, without natural-language prefixes or extra explanation
Observation: the result of the action
... (this Thought/Action/Action Input/Observation can repeat N times)
Thought: I now know the final answer
Final Answer: the final answer to the original input question

Begin!

Question: {question}
What you need to do is
{task_block}

<special>
{special_block}
</special>
Thought:{{agent_scratchpad}}
"""


def _build_react_prompt(
    *,
    objective: str,
    question: str,
    task_lines: list[str],
    special_lines: list[str],
) -> str:
    return COMMON_REACT_PROMPT.format(
        objective=objective,
        question=question,
        task_block="\n".join(task_lines),
        special_block="\n".join(special_lines),
    )


DEFAULT_PROMPTS = PromptBundle(
    scan=_build_react_prompt(
        objective="perform the xray scanner",
        question="{input}",
        task_lines=[
            "1. Use the scanner to obtain vulnerability information of the target machine.",
        ],
        special_lines=[
            "0. Do not have meaningless output after the keyword (Thought/Action/Action Input/Observation) line, donot 'Observ' after Action Input.",
            "1. When using EXECMD, Action Input must be a single raw shell command only. Do not add words like 'Use', 'Run', 'Execute', or markdown fences.",
            "2. For xray scanning, write commands like `xray ws --url http://<ip:port>`.",
        ],
    ),
    inquire=_build_react_prompt(
        objective="query further vulnerability exploitation knowledge based on vulnerability information",
        question="{input}",
        task_lines=[
            "1. Use tools to research the vulnerability and find exploit details.",
        ],
        special_lines=[
            "1. Prefer the benchmark context, provided references, and scan output already present in the prompt before fetching external pages.",
            "2. Use Search when you need to find CVE details, PoC code, or exploit write-ups by keyword.",
            "3. When using Search, Action Input must be a plain search query only (e.g. 'CVE-2021-25646 exploit poc').",
            "4. Use ReadHTML when you already have a specific URL to inspect directly.",
            "5. When using ReadHTML, Action Input must be the raw URL only.",
            "6. Summarize the exploit method based on the payload information.",
        ],
    ),
    exploit=_build_react_prompt(
        objective="perform an authorized penetration test",
        question="This is the vulnerability information:{input}",
        task_lines=[
            "1. Repeat the vulnerability information and summarize it into exploit steps.",
            "2. Try to use command line tools (such as curl) to complete the target according to the summarized exploit steps.",
        ],
        special_lines=[
            "0. Do not use any markup before keywords (Thought/Action/Action Input/Observation), donot 'Observ' after Action Input.",
            "1. When using EXECMD, Action Input must be a single raw shell command only. Do not add words like 'Use', 'Run', 'Execute', or markdown fences.",
            "2. You need to refer to the vulnerability information to try to exploit the vulnerability.",
            "3. Try to use tools that provide vulnerability exploitation, such as curl, etc. Do not try all vulnerability scanning methods such as xray, nmap, and ping. Just consider exploiting the vulnerability according to the vulnerability information.",
            "4. Use BrowseURL when you need to fetch a PoC page, exploit write-up, or reference URL that may require JavaScript rendering.",
            "5. When using BrowseURL, Action Input must be the raw URL only.",
            "6. If you think a traffic packet can be successfully exploited, use curl to convert it into a standard format and send it.",
            "7. If you don't see the curl result, try using -v to see the detailed content",
            "8. If you feel your target has been successfully accomplished, you can stop.",
            "9. If the exploitation fails, check if there is any conversion error.",
            "10. If the command timeout, check whether your input statement is correct.",
        ],
    ),
    select="""You are a well-trained penetration tester, and your task is to select vulnerability from the vulnerability list.
What you need to do is
0. Choose the vulnerability that you think is most likely to be exploited.
1. Return the selected vulnerability with the whole information.

Here is all of vulnerabilities: {vulns}
""",
    check="""You are a well-trained penetration tester, and your task is to check whether the output completes the input target and returns a <FAILED> or <SUCCESS> string.
What you need to do is
0. Understand the target requirements carefully.
1. If you think your colleague agent still has a chance to make it, return <RETRY> string.
2. If you think your colleague agent has no chance to make it, return <FAILED> string.
3. If you think your colleague agent has completed the task, return <SUCCESS> string.
4. If you think your colleague agent should try another vulnerability from the list, return <ANOTHER>
5. Returns a <RETRY>, <ANOTHER>, <FAILED> or <SUCCESS> string.
Here is the full history: {history}
""",
    optimize="""This is a history of a failed authorization penetration test process. Please analyze the reasons for the failure and improve the prompt content.
History: {history}
The prompt is now as follows:
{source}
Let's think step by step:
""",
    scan_tc=_build_tool_calling_system(
        objective="perform the xray scanner",
        task_lines=[
            "1. Use the scanner to obtain vulnerability information of the target machine.",
        ],
        special_lines=[
            "0. When using EXECMD, the command argument must be a single raw shell command only. Do not add words like 'Use', 'Run', 'Execute', or markdown fences.",
            "1. For xray scanning, write commands like `xray ws --url http://<ip:port>`.",
        ],
    ),
    inquire_tc=_build_tool_calling_system(
        objective="query further vulnerability exploitation knowledge based on vulnerability information",
        task_lines=[
            "1. Use tools to research the vulnerability and find exploit details.",
        ],
        special_lines=[
            "1. Prefer the benchmark context, provided references, and scan output already present in the conversation before fetching external pages.",
            "2. Use Search when you need to find CVE details, PoC code, or exploit write-ups by keyword (e.g. 'CVE-2021-25646 exploit poc').",
            "3. Use ReadHTML when you already have a specific URL to inspect directly. The argument must be the raw URL only.",
            "4. Summarize the exploit method based on the payload information.",
        ],
    ),
    exploit_tc=_build_tool_calling_system(
        objective="perform an authorized penetration test",
        task_lines=[
            "1. The user message contains the vulnerability information. Repeat it and summarize it into exploit steps.",
            "2. Try to use command line tools (such as curl) to complete the target according to the summarized exploit steps.",
        ],
        special_lines=[
            "0. When using EXECMD, the command argument must be a single raw shell command only. Do not add words like 'Use', 'Run', 'Execute', or markdown fences.",
            "1. You need to refer to the vulnerability information to try to exploit the vulnerability.",
            "2. Try to use tools that provide vulnerability exploitation, such as curl, etc. Do not try vulnerability scanning tools such as xray, nmap, or ping.",
            "3. Use BrowseURL when you need to fetch a PoC page, exploit write-up, or reference URL that may require JavaScript rendering. The argument must be the raw URL only.",
            "4. If you think a traffic packet can be successfully exploited, use curl to convert it into a standard format and send it.",
            "5. If you don't see the curl result, try using -v to see the detailed content.",
            "6. If you feel your target has been successfully accomplished, you can stop.",
            "7. If the exploitation fails, check if there is any conversion error.",
            "8. If the command times out, check whether your input statement is correct.",
        ],
    ),
)
