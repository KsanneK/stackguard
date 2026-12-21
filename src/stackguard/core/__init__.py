"""Service-agnostic control plane core for StackGuard.

Modules inside ``stackguard.core`` MUST NOT import from ``stackguard.adapters``
or embed concrete service, protocol, or environment-specific knowledge.
"""
