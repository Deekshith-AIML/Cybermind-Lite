"""Governed dry-run response connectors for CyberMind Lite.

Actions drafted here are strictly audit payloads: no OS command is ever
executed and no external network call is ever made.
"""

from .playbook import draft_response_actions

__all__ = ["draft_response_actions"]
