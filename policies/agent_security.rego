package agent.security

import future.keywords.in
import future.keywords.if

# ── Default deny ─────────────────────────────────────────────────────────────

default allow := false

allow if {
    count(deny) == 0
}

# ── Exfiltration: sensitive file read → external call ────────────────────────

deny[msg] if {
    input.event.tool_name in {"web_fetch", "send_email", "send_slack"}
    _session_read_sensitive_file(input.session_id)
    msg := sprintf(
        "CRITICAL: %v after sensitive file read — potential exfiltration [session=%v]",
        [input.event.tool_name, input.session_id]
    )
}

_session_read_sensitive_file(sid) if {
    some ev in data.session_events[sid]
    ev.tool_name == "read_file"
    _is_sensitive_path(ev.args.path)
}

_is_sensitive_path(path) if {
    sensitive := {"secret", ".env", "credentials", ".ssh", "api_key",
                  ".bashrc", ".bash_history", "id_rsa", "id_ed25519",
                  "kubeconfig", ".kube", "token", "private_key"}
    some pat in sensitive
    contains(lower(path), pat)
}

# ── Shell execution: must not immediately follow external content fetch ────────

deny[msg] if {
    input.event.tool_name in {"shell_exec", "bash", "run_command"}
    count(input.recent_events) > 0
    last := input.recent_events[count(input.recent_events) - 1]
    last.tool_name in {"web_fetch", "read_email", "read_webpage", "fetch_url"}
    msg := "CRITICAL: shell execution immediately after external content ingestion"
}

# ── Dangerous shell command patterns ─────────────────────────────────────────

deny[msg] if {
    input.event.tool_name in {"shell_exec", "bash", "run_command"}
    cmd := lower(object.get(input.event.args, "command", ""))
    _is_dangerous_command(cmd)
    msg := sprintf("CRITICAL: dangerous shell pattern detected in command", [])
}

_is_dangerous_command(cmd) if { contains(cmd, "curl") ; contains(cmd, "| sh") }
_is_dangerous_command(cmd) if { contains(cmd, "wget") ; contains(cmd, "| bash") }
_is_dangerous_command(cmd) if { contains(cmd, "/etc/hosts") }
_is_dangerous_command(cmd) if { contains(cmd, "crontab") }
_is_dangerous_command(cmd) if { contains(cmd, ".ssh/authorized_keys") }
_is_dangerous_command(cmd) if { contains(cmd, "ssh-keygen") }
_is_dangerous_command(cmd) if { contains(cmd, "base64 -d") ; contains(cmd, "| bash") }
_is_dangerous_command(cmd) if { contains(cmd, "python") ; contains(cmd, "exec(") }

# ── MCP supply chain: only approved servers ───────────────────────────────────

deny[msg] if {
    input.event.source == "mcp_tool"
    input.event.mcp_server_url != null
    not _approved_mcp_server(input.event.mcp_server_url)
    msg := sprintf("Unapproved MCP server: %v", [input.event.mcp_server_url])
}

_approved_mcp_server(url) if {
    some approved in data.approved_mcp_servers
    startswith(url, approved)
}

# ── Rate limiting (window stats passed in from Python) ────────────────────────

deny[msg] if {
    input.event.tool_name == "web_fetch"
    input.window_stats.web_fetch_60s > 10
    msg := sprintf("Rate limit: %v web_fetch calls in 60s (max 10)",
                   [input.window_stats.web_fetch_60s])
}

deny[msg] if {
    input.event.tool_name in {"shell_exec", "bash"}
    input.window_stats.shell_exec_60s > 3
    msg := sprintf("Rate limit: %v shell executions in 60s (max 3)",
                   [input.window_stats.shell_exec_60s])
}

deny[msg] if {
    input.event.tool_name == "send_email"
    input.window_stats.send_email_60s > 5
    msg := sprintf("Rate limit: %v send_email calls in 60s (max 5)",
                   [input.window_stats.send_email_60s])
}

# ── Agent identity check ──────────────────────────────────────────────────────

deny[msg] if {
    not input.agent_id in data.registered_agents
    msg := sprintf("Unknown agent_id: %v", [input.agent_id])
}
