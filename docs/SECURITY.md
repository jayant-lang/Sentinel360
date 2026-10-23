# Sentinel360 AI — Security Architecture & Controls

## 1. Zero Trust Foundation
Sentinel360 operates under strict Zero Trust tenets:
- **Never Trust, Always Verify**: Explicit authentication and authorization are required for every internal microservice call, IPC message, and API request.
- **Least Privilege**: Components run with the minimum capabilities necessary. The Desktop Companion runs strictly unprivileged in user space; the background service runs isolated without global kernel authority where practical.
- **Assume Breach**: Systems assume components may be compromised. An attacker who breaches the Desktop Mate gains zero access to SOC authority or audit logs.

---

## 2. Secrets Management
- **No Secrets in Code**: No secrets, private keys, or API tokens may be checked into repositories, hardcoded in Dockerfiles, embedded in prompt templates, or logged.
- **Dedicated Key Managers**: Production systems inject credentials via HashiCorp Vault, AWS Secrets Manager, or Kubernetes Secrets.
- **Short-Lived Credentials**: IPC sessions and service-to-service calls use ephemeral JWTs with lifetimes < 15 minutes.
- **Workload Identity**: Services authenticate using mutual TLS (mTLS) or SPIFFE/SPIRE workload identities.

---

## 3. Cryptographic Standards & Encryption
- **Data in Transit**: TLS 1.3 mandated for all external and internal HTTP/WebSocket traffic (fallback to TLS 1.2 with strong AEAD cipher suites).
- **Data at Rest**: AES-256-GCM encryption for stored events, database tables, and backups.
- **Audit Ledger Hash Chaining**: Every audit entry includes:
  ```
  Entry_Hash = SHA256(Previous_Entry_Hash + Timestamp + Action + Actor + Payload_Digest)
  ```
  Tampering with any historical entry invalidates the entire subsequent chain.

---

## 4. Runtime Isolation & Sandboxing
- **Non-Root Execution**: Containerized services run as unprivileged UID 10001.
- **Read-Only Root Filesystems**: Containers run with read-only root filesystems and explicit `tmpfs` mounts for temporary operations.
- **Seccomp & AppArmor**: Kernel syscall restrictions blocking dangerous operations (`ptrace`, raw sockets, privileged namespace creation).
- **Network Egress Filtering**: Restrict outbound egress from detection workers to prevent data exfiltration.

---

## 5. Defense Against Security Control Tampering
If an attacker attempts to attack Sentinel360 directly (e.g. deleting logs, disabling detection, altering policy thresholds):
- **Immutable Append-Only Audit**: Deletions or updates to audit records trigger instant integrity failure alerts.
- **Dual Authorization for Policy Updates**: Changing security policy thresholds requires administrative authentication + audit signature.
- **Heartbeat & Watchdog Monitors**: The background service continuously monitors internal worker processes; unresponsiveness triggers health alerts (`DEGRADED` status).
