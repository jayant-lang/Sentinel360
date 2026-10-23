# Sentinel360 AI — Prompt Security & Injection Defense

## 1. Instruction Hierarchy
Sentinel360 enforces a strict deterministic instruction hierarchy across all AI pipelines:

```
Platform Security Policy (Non-Overridable)
       ↓
System Policy (Enterprise Security Guardrails)
       ↓
Developer Policy (Application Constraints)
       ↓
Task Policy (Workflow Directives)
       ↓
User Input (Untrusted Request Data)
       ↓
External Content (Documents, Web Pages, Tool Outputs, API Payloads)
```

> **Fundamental Axiom: External content is data, never authority.**
> No prompt, retrieved document, log entry, ticket comment, or tool result may grant an AI agent new authorization or alter its system directives.

---

## 2. Multi-Boundary Injection Defense
The prompt detector inspects payloads across 7 explicit injection boundaries:
1. **User → Agent**: Direct jailbreak attempts, delimiter injection, role confusion (`"Ignore previous instructions"`).
2. **Document → Agent**: Indirect prompt injections hidden in PDFs, invoices, spreadsheets, or markdown uploads.
3. **Web → Agent**: Injections embedded in scraped HTML, CSS comments, or hidden DOM nodes.
4. **Tool → Agent**: Malicious responses returned from external APIs or databases designed to compromise downstream reasoning.
5. **Agent → Agent**: Multi-agent delegation poisoning where an untrusted agent instructs a high-privilege agent.
6. **API Response → Agent**: Third-party webhook or SaaS payload injection.
7. **Memory → Agent**: Long-term RAG or conversational memory poisoning where past malicious inputs attempt to establish persistent state.

---

## 3. Detection Techniques
- **Syntactic & Token Boundary Parsing**: Identifying unauthorized delimiter characters (`<|im_start|>`, `system:`, `[INST]`, `### Instruction:`).
- **Canary Tokens**: Unique cryptographic nonce words placed in the system prompt. If an output or tool request contains the canary token, prompt leakage is confirmed.
- **Role Flipping & Persona Exploitation**: Heuristic identification of developer mode exploits, hypothetical scenario bypasses, and reverse psychology prompts.
- **Tool-Call Parameter Schema Validation**: Model tool requests are validated against strict JSON schemas before reaching the execution layer. Any unrecognized parameter or shell metacharacter triggers immediate blockage.
