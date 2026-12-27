/**
 * The arp.yaml `opena2a runtime init` wrote before its template carried an
 * `intelligence` block, kept as text so the tests read what is on disk in
 * projects set up with that version rather than what the source builds today.
 */
export function earlierInitConfig(agentName: string, hasMcp = false): string {
  return `agentName: ${agentName}

# Polling monitors. Active unless enabled is false.
monitors:
  process: { enabled: true, intervalMs: 5000 }
  network: { enabled: true, intervalMs: 10000 }
  filesystem: { enabled: true }

# In-process hooks. Only cover the process ARP is started in, so they are
# off for CLI use. Turn on when embedding ARP in the agent as a library:
#   https://opena2a.org/docs/arp
interceptors:
  process: { enabled: false }
  network: { enabled: false }
  filesystem: { enabled: false }

# AI-layer scanning. Also in-process; see the note above.
aiLayer:
  prompt: { enabled: false }
  mcp: { enabled: false }${hasMcp ? '  # MCP detected in this project' : ''}
  a2a: { enabled: false }
`;
}
