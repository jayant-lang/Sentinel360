# Sentinel360 AI — Privacy, Multi-Tenancy & Data Governance

## 1. Core Privacy Tenets
Sentinel360 provides enterprise security while preserving employee privacy and regulatory compliance (GDPR, CCPA/CPRA, HIPAA):
- **Data Minimization**: Collect only security-relevant telemetry (process lineage, API call headers, network destinations, file metadata). Never collect keystrokes, personal browsing histories, or private camera/microphone feeds.
- **Purpose Limitation**: Telemetry is strictly utilized for threat detection, incident response, and security auditing. It is prohibited to use Sentinel360 data for employee productivity scoring or performance reviews.
- **Pseudonymization**: User identifiers and employee names can be pseudonymized in non-forensic analyst views; deanonymization requires dual-authorization and generates an auditable record.
- **No Unnecessary Content Ingestion**: Full message bodies and document contents are hashed (SHA-256); only suspicious payload fragments or regex matches are preserved for evidence review.

---

## 2. Multi-Tenancy Architecture
- **Tenant Isolation**: Every event, node, edge, alert, and incident is bound to an immutable `tenant_id`.
- **Database Partitioning**: Tenant-level logical separation enforced at query middleware; cross-tenant queries are blocked by default.
- **Agent Memory Scoping**: AI agent context and retrieval indexes are strictly sandboxed per tenant. Cross-tenant RAG leakage is prevented at the capability broker layer.
- **Retention Controls**: Independent lifecycle policies per tenant (e.g. 30 days hot storage, 365 days cold archive) with cryptographic deletion upon contract termination.
