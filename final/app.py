"""
Threat Intelligence Agent (MCP client).

An interactive LLM agent that orchestrates the three tools exposed by the
threat_intel_server MCP server to answer questions such as
"Is 1.2.3.4 malicious?". For an IP address the agent calls
check_ip_abuseipdb and geolocate_ip; for a URL it calls check_url_urlhaus;
then it synthesises the results into a single threat verdict.

Run with: uv run app.py
"""

import asyncio
from fast_agent.core.fastagent import FastAgent

fast = FastAgent("Threat Intelligence Agent")


@fast.agent(
    instruction="""You are a defensive threat-intelligence analyst.

When the user gives you an IP address, use the check_ip_abuseipdb tool to
look up its reputation and the geolocate_ip tool to find where it is hosted.
When the user gives you a URL or domain, use the check_url_urlhaus tool to
check whether it is a known malware host.

After gathering the data, produce a concise threat verdict that states
whether the indicator appears MALICIOUS, SUSPICIOUS, or BENIGN, cites the
specific evidence you found (abuse confidence score, number of reports,
malware tags, hosting country/ISP), and recommends a defensive action such
as block, monitor, or allow.

{{agentSkills}}""",
    # model = "gemini3flash",
    model="gpt-5.5",
    # model = "sonnet",
    servers=["threat_intel"],
    use_history=True,
)
async def main():
    async with fast.run() as agent:
        await agent.interactive()


if __name__ == "__main__":
    asyncio.run(main())
