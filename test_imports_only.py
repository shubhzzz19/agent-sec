#!/usr/bin/env python3
"""
Test that all modules can be imported successfully
"""

def test_imports():
    print("Testing module imports...")

    # Test main module
    import agent_security
    print("✓ agent_security imported")

    # Test submodules
    from agent_security import (
        create_secured_agent, SecurityConfig,
        SecurityPolicyViolation, PRODUCTION_PROPERTIES,
    )
    print("✓ Main imports successful")

    from agent_security.models import ToolEvent, ScanResult
    print("✓ models imported")

    from agent_security.properties import NeverAfter, RequiresBefore
    print("✓ properties imported")

    from agent_security.monitor import TemporalMonitor
    print("✓ monitor imported")

    from agent_security.scanner import ToolOutputScanner
    print("✓ scanner imported")

    from agent_security.anomaly import AnomalyDetector
    print("✓ anomaly imported")

    from agent_security.opa_client import OPAClient
    print("✓ opa_client imported")

    from agent_security.threat_intel import ThreatIntelClient
    print("✓ threat_intel imported")

    from agent_security.memory_guard import AgentMemoryGuard
    print("✓ memory_guard imported")

    from agent_security.identity import AgentIdentityVerifier
    print("✓ identity imported")

    from agent_security.audit_chain import AuditChain
    print("✓ audit_chain imported")

    from agent_security.producer import AgentEventProducer
    print("✓ producer imported")

    from agent_security.middleware import AgentSecurityMiddleware, instrument_tool
    print("✓ middleware imported")

    print("\nAll imports successful!")

if __name__ == "__main__":
    test_imports()