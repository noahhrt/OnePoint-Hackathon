"""Auditor: agents that explore a code repository and write an audit report.

Four axes: accessibility, security, Green IT, privacy (GDPR). Hosted LLM of the user's choice (Claude,
ChatGPT or Gemini, with their own API key) behind one adapter, and a ReAct loop with no
LLM framework.
"""
__version__ = "0.1.0"
