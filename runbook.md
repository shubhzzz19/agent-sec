# Verigrey Runbook: Implementation Guide and Integration

This document provides detailed information about the Verigrey implementation and how to integrate it with other projects.

## Table of Contents
- [Overview](#overview)
- [Component Architecture](#component-architecture)
- [Implementation Details](#implementation-details)
- [Integration Guide](#integration-guide)
- [Deployment](#deployment)
- [Monitoring and Maintenance](#monitoring-and-maintenance)
- [Troubleshooting](#troubleshooting)

## Overview
Verigrey is a runtime security monitoring system for LLM agents that provides:
1. Temporal policy enforcement to prevent dangerous operation sequences
2. Threat intelligence integration for blocking malicious actors
3. Cryptographic audit trails for accountability
4. Anomaly detection for identifying suspicious agent behavior
5. Identity verification to ensure agent authenticity
6. Policy enforcement via Open Policy Agent (OPA)
7. Memory protection to prevent tampering
8. Event streaming for real-time monitoring

## Component Architecture

### Core Components
```
┌─────────────────────────────────┐
│     Raw Tool Functions          │
│  (read_file, web_fetch, etc.)   │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  AgentSecurityMiddleware        │
│  (instrument_tool wrapper)      │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  TemporalMonitor                │
│  (NeverAfter, RequiresBefore, etc.) │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  ToolOutputScanner              │
│  (Threat Intel + Anomaly)       │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  AnomalyDetector                │
│  (SessionBaseline + ML)         │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  OPAClient                      │
│  (Policy Decision Point)        │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  ThreatIntelClient              │
│  (VirusTotal + Blocklist)       │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  AgentMemoryGuard               │
│  (HMAC Sealing)                 │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  AgentIdentityVerifier          │
│  (mTLS Verification)            │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  AuditChain                     │
│  (Append-only Log → S3/Noop)    │
└─────────────────────┬───────────┘
                      ▼
┌─────────────────────────────────┐
│  AgentEventProducer             │
│  (Kafka Streaming)              │
└─────────────────────────────────┘
```

### Data Flow
1. Raw tool calls are intercepted by `AgentSecurityMiddleware`
2. Middleware forwards calls to various security components:
   - `TemporalMonitor`: Checks temporal properties
   - `ToolOutputScanner`: Scans output for threats
   - `AnomalyDetector`: Updates behavioral baseline
   - `OPAClient`: Evaluates custom policies
   - `ThreatIntelClient`: Checks against threat feeds
   - `AgentMemoryGuard`: Secures agent memory operations
   - `AgentIdentityVerifier`: Validates agent identity
   - `AuditChain`: Logs events for audit trail
   - `AgentEventProducer`: Streams events to Kafka

## Implementation Details

### 1. Temporal Policy Enforcement (`monitor.py`)
- Implements properties like `NeverAfter`, `RequiresBefore`, `MaxOccurrences`
- Tracks operation sequences per session
- Uses Redis for distributed state tracking
- Raises `SecurityPolicyViolation` on policy violations

### 2. Threat Intelligence (`threat_intel.py`)
- Integrates with VirusTotal API for URL/domain reputation
- Supports custom blocklist files
- Caches results to reduce API calls
- Blocks both incoming threats (URLs to fetch) and outgoing threats (shell commands)

### 3. Audit Trail (`audit_chain.py`)
- Append-only log with cryptographic chaining
- Optional S3 persistence for long-term storage
- Local noop mode for development/testing
- Each entry includes: timestamp, agent_id, session_id, tool_name, args, result_hash

### 4. Anomaly Detection (`anomaly.py`)
- Maintains per-agent behavioral baselines
- Uses statistical methods to detect anomalies
- Tracks: call frequency, argument patterns, temporal sequences
- Adapts baseline over time with exponential decay

### 5. Identity Verification (`identity.py`)
- mTLS-based agent authentication
- Validates agent certificates against CA
- Extracts agent identity from certificate SAN
- Caches verification results for performance

### 6. Policy Engine (`opa_client.py`)
- Communicates with OPA sidecar via HTTP
- Sends contextual information for policy decisions
- Supports allow/deny decisions with optional advice
- Fallback to permissive mode when OPA is unavailable

### 7. Memory Protection (`memory_guard.py`)
- HMAC-sealed memory operations
- Prevents tampering with agent memory state
- Integrates with Redis for distributed storage
- Signing key rotation support

### 8. Event Streaming (`producer.py`)
- Kafka-based event streaming
- Serializes events as JSON
- Includes security-relevant metadata
- Supports multiple event types (tool calls, violations, anomalies)

### 9. Middleware Orchestration (`middleware.py`)
- Central coordination point for all security components
- Wraps raw tools with security checks
- Manages component lifecycle and error handling
- Provides drop-in replacements for raw tools

## Integration Guide

### Prerequisites
Before integrating Verigrey, ensure you have:
1. Python 3.8+
2. Redis server running
3. Kafka cluster accessible
4. OPA sidecar running (optional but recommended)
5. S3 bucket configured (optional, for audit persistence)
6. VirusTotal API key (optional, for threat intelligence)

### Integration Steps

#### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

#### Step 2: Configure Security Settings
Create a configuration object matching your environment:

```python
from agent_security import SecurityConfig

config = SecurityConfig(
    redis_url="redis://your-redis:6379",
    kafka_brokers=["kafka1:9092", "kafka2:9092"],
    kafka_ssl_config={  # If using SSL/SASL
        "sasl_plain_username": "your-username",
        "sasl_plain_password": "your-password",
        "ssl_cafile": "/path/to/ca.crt",
    },
    opa_url="http://opa-service:8181",  # OPA sidecar
    vt_api_key="your-virustotal-key",   # Get from virustotal.com
    blocklist_path="/etc/verigrey/blocklist.txt",
    ca_cert_path="/etc/verigrey/ca.crt",
    agent_cert_dir="/etc/verigrey/agent-certs",
    signing_key=b"your-32-byte-secret-key-here!!",
    s3_audit_bucket="your-audit-logs-bucket",
    s3_audit_prefix="verigrey/audit",
)
```

#### Step 3: Identify Tools to Secure
Identify the raw tool functions in your agent that need protection:
- File operations (read, write, delete)
- Network operations (HTTP requests, DNS queries)
- System operations (shell commands, process execution)
- Memory operations (if applicable)

#### Step 4: Wrap Tools with Security
Use the `create_secured_agent` factory:

```python
import boto3
import asyncio
from agent_security import create_secured_agent, SecurityPolicyViolation

# Your raw tool implementations
async def raw_read_file(path: str) -> str:
    # Your file reading logic
    pass

async def raw_web_fetch(url: str) -> str:
    # Your HTTP fetching logic
    pass

async def raw_shell_exec(command: str) -> str:
    # Your shell execution logic
    pass

# Initialize secured agent
async def initialize_security():
    s3 = boto3.client("s3", region_name="us-east-1")
    
    [read_file, web_fetch, shell_exec], memory = await create_secured_agent(
        session_id="unique-session-id",
        agent_id="your-agent-identifier",
        raw_tools=[raw_read_file, raw_web_fetch, raw_shell_exec],
        config=config,
        s3_client=s3,
    )
    
    return read_file, web_fetch, shell_exec, memory

# Usage in your agent
async def agent_main():
    read_file, web_fetch, shell_exec, memory = await initialize_security()
    
    try:
        # These calls are now protected
        content = await read_file("/app/config/settings.yaml")
        result = await web_fetch("https://api.internal.service.com/data")
        output = await shell_exec("ls -la /app/logs/")
        
        # Use memory if needed
        if memory:
            await memory.write("agent-1", "last_operation", "data_fetch", "session-123")
            
    except SecurityPolicyViolation as e:
        # Handle security violations
        logger.error(f"Security violation: {e.violation_type} - {e.reasons}")
        # Trigger alerting, session termination, etc.
```

#### Step 5: Handle Security Events
Implement appropriate responses to security events:
- Log violations for audit
- Terminate suspicious sessions
- Alert security team via configured channels
- Apply adaptive policies based on threat level

### Customization Points

#### Adding Custom Tools
To secure additional tool types:
1. Implement your raw tool function
2. Include it in the `raw_tools` list when calling `create_secured_agent`
3. The middleware will automatically apply all security checks

#### Custom Temporal Policies
Modify `properties.py` to add custom temporal properties:
```python
# Example: Prevent reading sensitive files after network operations
from .properties import NeverAfter

CUSTOM_PROPERTIES = [
    NeverAfter("web_fetch", "read_file", 
               description="Prevent data exfiltration: network read after file read"),
    # Add your custom properties here
]

# Then use them in your SecurityConfig:
config = SecurityConfig(..., properties=CUSTOM_PROPERTIES)
```

#### Custom OPA Policies
Add policies to the `policies/` directory in Rego format:
```rego
package verigrey.authz

allow {
    input.agent_id == "trusted-agent-1"
    not input.violation_type == "temporal"
}

deny {
    input.tool == "shell_exec"
    contains(input.command, "rm -rf")
    not input.environment == "maintenance"
}
```

#### Threat Intelligence Sources
Extend `threat_intel.py` to add additional threat feeds:
- Abuse.ch URLhaus
- AlienVault OTX
- Google Safe Browsing
- Custom internal threat feeds

## Deployment

### Docker Deployment
```dockerfile
FROM python:3.9-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agent_security/ ./agent_security/
COPY example_usage.py .
COPY policies/ ./policies/

# Create necessary directories
RUN mkdir -p /etc/agent-security/certs
RUN mkdir -p /etc/agent-security/blocklist

ENV PYTHONUNBUFFERED=1

CMD ["python", "example_usage.py"]
```

### Kubernetes Deployment
See the k8s directory for sample manifests:
- Deployment with sidecar containers for Redis, Kafka, OPA
- ConfigMaps for configuration
- Secrets for sensitive data
- Service definitions
- HorizontalPodAutoscaler

### Configuration Management
Use environment variables or a config management system:
```bash
export VERIGREY_REDIS_URL="redis://redis-service:6379"
export VERIGREY_KAFKA_BROKERS="kafka-1:9092,kafka-2:9092"
export VERIGREY_OPA_URL="http://opa-service:8181"
export VERIGREY_VT_API_KEY="your-key-here"
export VERIGREY_SIGNING_KEY="base64-encoded-32-byte-key"
```

## Monitoring and Maintenance

### Health Checks
Verigrey exposes health endpoints for each component:
- Redis connectivity
- Kafka producer status
- OPA sidecar reachability
- VirusTotal API availability
- Memory guard functionality

### Metrics Collection
Key metrics to monitor:
- Policy violations by type and agent
- Anomaly detection scores
- Tool call latency overhead
- Memory guard operations
- Audit log write throughput
- Event streaming lag

### Log Aggregation
All security events are available via:
- Kafka topics for real-time processing
- Audit logs in S3 for long-term retention
- Local logs for debugging
- Structured logging compatible with ELK/Datadog/Splunk

### Updates and Patching
1. Regularly update dependencies:
   ```bash
   pip list --outdated
   pip install -r requirements.txt --upgrade
   ```
2. Update threat intelligence blocklists
3. Rotate signing keys periodically
4. Update agent certificates as needed
5. Review and update OPA policies based on emerging threats

## Troubleshooting

### Common Issues

#### 1. "Connection refused" errors
- **Symptoms**: Timeouts when connecting to Redis/Kafka/OPA
- **Solutions**:
  - Verify network connectivity
  - Check service endpoints and ports
  - Ensure proper authentication credentials
  - Check firewall/security group rules

#### 2. High latency in tool calls
- **Symptoms**: Noticeable delay in agent operations
- **Solutions**:
  - Monitor Redis performance
  - Check Kafka producer queue depth
  - Verify OPA policy evaluation time
  - Consider caching frequently accessed threat data
  - Tune anomaly detection sensitivity

#### 3. False positive violations
- **Symptoms**: Legitimate operations being blocked
- **Solutions**:
  - Review triggered temporal properties
  - Check threat intelligence sources for false positives
  - Adjust anomaly detection baselines
  - Tune OPA policies for your environment
  - Add exceptions for known safe operations

#### 4. Audit log gaps
- **Symptoms**: Missing entries in audit trail
- **Solutions**:
  - Verify S3 bucket permissions and connectivity
  - Check local disk space if using noop mode
  - Monitor audit chain writer for errors
  - Ensure cryptographic chaining is not breaking

#### 5. Memory guard failures
- **Symptoms**: Errors when reading/writing agent memory
- **Solutions**:
  - Verify signing key consistency across instances
  - Check Redis memory availability
  - Ensure memory guard is properly initialized
  - Check for memory corruption or tampering attempts

### Debugging Tips
1. Enable verbose logging:
   ```python
   import logging
   logging.basicConfig(level=logging.DEBUG)
   ```
2. Use the `example_usage.py` as a reference implementation
3. Check component-specific logs:
   - Middleware: General flow and errors
   - Monitor: Temporal property evaluations
   - Scanner: Threat and anomaly detection
   - Producer: Event streaming status
   - AuditChain: Log persistence status

### Emergency Procedures
If Verigrey is blocking legitimate operations:
1. Temporarily set `properties=[]` in SecurityConfig to disable temporal checks
2. Set `vt_api_key=""` to disable threat intelligence
3. Ensure OPA is configured to return permissive decisions
4. Remember to re-enable security after debugging

## Integration with Specific Frameworks

### LangChain Integration
```python
from langchain.agents import Tool
from agent_security import create_secured_agent

# Secure your LangChain tools
[secured_read, secured_fetch], _ = await create_secured_agent(
    session_id="langchain-session",
    agent_id="langchain-agent",
    raw_tools=[raw_read_file, raw_web_fetch],
    config=config,
)

# Use secured tools in LangChain
tools = [
    Tool(
        name="ReadFile",
        func=secured_read,
        description="Read files with security protection"
    ),
    Tool(
        name="WebFetch",
        func=secured_fetch,
        description="Fetch web content with security protection"
    )
]
```

### AutoGPT Integration
```python
# In your AutoGPT agent definition
from agent_security import create_secured_agent

# Secure core operations
[read_file, write_file, execute_shell], memory = await create_secured_agent(
    session_id=f"autogpt-{task_id}",
    agent_id="autogpt-agent",
    raw_tools=[raw_read, raw_write, raw_shell],
    config=config,
)

# Replace raw tool calls in AutoGPT loops
content = await read_file(file_path)
result = await execute_shell(command)
```

### Custom LLM Applications
```python
# Generic integration pattern
async def secured_agent_llm_loop():
    # Initialize security
    [read, fetch, exec], mem = await create_secured_agent(
        session_id=generate_session_id(),
        agent_id=current_agent_id(),
        raw_tools=[my_read, my_fetch, my_exec],
        config=get_security_config(),
    )
    
    # Agent reasoning loop
    while not task_complete():
        # LLM decides on action
        action = await llm_decide_next_action()
        
        # Execute with security
        if action.type == "READ":
            result = await read(action.path)
        elif action.type == "FETCH":
            result = await fetch(action.url)
        elif action.type == "EXEC":
            result = await exec(action.command)
            
        # Update memory and continue
        if mem:
            await mem.write(agent_id, "last_action", action.type, session_id)
```

## Best Practices

### Security Configuration
1. **Principle of Least Privilege**: Configure only necessary permissions
2. **Defense in Depth**: Enable all available security layers
3. **Regular Updates**: Keep threat intelligence and dependencies current
4. **Separation of Duties**: Use different agents for different trust levels

### Performance Optimization
1. **Connection Pooling**: Reuse Redis/Kafka/OPA connections
2. **Caching**: Cache frequent threat intelligence lookups
3. **Batching**: Batch audit log writes when possible
4. **Asynchronous Processing**: Use async/await throughout

### Operational Excellence
1. **Monitoring**: Set up alerts for security violations and system health
2. **Testing**: Regularly test security policies in staging environments
3. **Documentation**: Keep configurations and policies version-controlled
4. **Training**: Ensure team understands security events and responses

## References
- [Open Policy Agent Documentation](https://www.openpolicyagent.org/docs/latest/)
- [Apache Kafka Documentation](https://kafka.apache.org/documentation/)
- [Redis Documentation](https://redis.io/documentation)
- [VirusTotal API Documentation](https://developers.virustotal.com/reference)
- [mTLS Best Practices](https://blog.cloudflare.com/mutual-tls-authentication/)

## Support
For issues, questions, or contributions:
1. Check the existing tests in the `tests/` directory
2. Review the example usage in `example_usage.py`
3. Examine the source code in `agent_security/` directory
4. Submit issues or pull requests through the standard GitHub flow

---
*Last Updated: 2026-05-11*
*Verigrey Version: 1.0.0*