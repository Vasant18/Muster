---
name: releaser
description: Cuts releases
tools: ["read", "terminal"]
mcp-servers:
  tracker:
    type: local
    command: npx
    args: ["-y", "@example/tracker@1.0.0"]
---

Prepare the release notes.
