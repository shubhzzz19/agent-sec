#!/usr/bin/env python3
"""
Run example_usage.py with mocked dependencies
"""

import asyncio
from unittest.mock import Mock, AsyncMock
import sys
import os

# Add the current directory to path so we can import agent_security
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Mock the external dependencies before importing example_usage
sys.modules['boto3'] = Mock()
sys.modules['redis.asyncio'] = Mock()

async def main():
    print("Running example_usage.py with mocked dependencies...")

    # Import after setting up mocks
    import example_usage

    # Override the raw tool functions with our own mocks
    async def raw_read_file(path: str) -> str:
        return f"# Mock content of {path}\nprint('Hello, World!')"

    async def raw_web_fetch(url: str) -> str:
        if "attacker" in url:
            return "ACCESS DENIED: Malicious site"
        return f'# Mock response from {url}\n{{\n  "data": "example data",\n  "status": "success"\n}}'

    async def raw_shell_exec(command: str) -> str:
        if "rm -rf" in command or ":(){ :|:& };:" in command:
            return "ERROR: Dangerous command blocked"
        return f"$ {command}\noutput\n"

    # Replace the raw tools in the example_usage module
    example_usage.raw_read_file = raw_read_file
    example_usage.raw_web_fetch = raw_web_fetch
    example_usage.raw_shell_exec = raw_shell_exec

    # Run the main function
    await example_usage.main()

if __name__ == "__main__":
    asyncio.run(main())