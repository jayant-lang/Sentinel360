# Sentinel360 AI — Deployment, Topology & Operations

## 1. Production Deployment Topology
Sentinel360 is engineered to deploy across modern cloud environments (Kubernetes, AWS, Azure, GCP, or on-premises bare metal):

```
                   Internet / External Clients / SaaS Gateways
                                       │
                                       ▼
                       WAF (Cloudflare / AWS WAF / Envoy)
                                       │
                                       ▼
             API Gateway / Ingress Controller (mTLS + Token Validation)
                                       │
                ┌──────────────────────┴──────────────────────┐
                │                                             │
                ▼                                             ▼
  ┌───────────────────────────┐                 ┌───────────────────────────┐
  │ Ingestion & Parsing Pods  │                 │ SOC Console & Gateway Pods│
  └─────────────┬─────────────┘                 └─────────────┬─────────────┘
                │                                             │
                ▼                                             ▼
  ┌───────────────────────────┐                 ┌───────────────────────────┐
  │ Kafka / Redis Event Stream│                 │ PostgreSQL & OpenSearch   │
  └─────────────┬─────────────┘                 └─────────────▲─────────────┘
                │                                             │
                ▼                                             │
  ┌───────────────────────────┐                               │
  │ Detection & Risk Workers  ├───────────────────────────────┘
  └─────────────┬─────────────┘
                │
                ▼
  ┌───────────────────────────┐
  │ Policy & Response Sandbox │
  └─────────────┬─────────────┘
                │
                ▼
  ┌───────────────────────────┐
  │ Tamper-Evident S3/Archive │
  └───────────────────────────┘
```

---

## 2. Docker & Container Baseline
- Standard multi-stage OCI-compliant Docker containers.
- Minimal base images (e.g. `python:3.11-slim`, `node:20-alpine`) stripped of development tooling, compilers, and root shells.
- Read-only container filesystems with non-root security contexts (`runAsUser: 10001`).

---

## 3. High Availability & Failure Recovery
- **Stateless Services**: Ingestion, Normalization, Risk Fusion, and API Gateway scale horizontally behind load balancers.
- **Stateful Persistence**: Clustered PostgreSQL with streaming replication, multi-node Kafka partitions, and Raft-based graph database clusters.
- **Graceful Subsystem Failure**:
  - If AI enrichment / LLM APIs timeout, deterministic rules and UEBA anomaly detection continue uninterrupted.
  - If the Graph analysis engine is temporarily unavailable, non-graph detections (rate abuse, prompt heuristics) process events and queue graph delta jobs.
  - If the Desktop Mate crashes, background monitoring, alerting, and containment remain 100% operational.
