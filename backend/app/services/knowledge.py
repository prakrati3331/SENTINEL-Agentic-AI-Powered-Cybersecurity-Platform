"""RAG knowledge base for SENTINEL.

Stores MITRE ATT&CK technique descriptions, incident-response runbooks, and
 finalized incident reports in ChromaDB. Agents retrieve relevant context to
ground LLM reasoning; approved incident reports are indexed for future
few-shot retrieval.
"""

import logging
import re
import threading
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger(__name__)

CHROMA_DIR = Path("data/chroma")
COLLECTION = "security_kb"

# ---------------------------------------------------------------- seed corpus
# MITRE ATT&CK technique entries relevant to SENTINEL's detection rules.
MITRE_DOCS = [
    ("T1110", "Brute Force",
     "Adversaries may attempt to acquire credentials by brute forcing passwords. "
     "Common against external-facing services: SSH, VPN, web logins, RDP. "
     "Detection: monitor repeated authentication failures from a single source, "
     "password spraying across many accounts, and account lockouts. "
     "Response: block source IP, force password resets, enable MFA, rate-limit auth endpoints."),
    ("T1046", "Network Service Discovery",
     "Adversaries may attempt to get a listing of services running on remote hosts "
     "and local network infrastructure. Port scans probe many ports on a target. "
     "Detection: many connection attempts to distinct ports from one source, "
     "especially external IPs. Response: block scanner IP, review exposed services."),
    ("T1105", "Ingress Tool Transfer",
     "Adversaries may transfer tools or other files from an external system into "
     "a compromised environment. Includes downloading executables over HTTP/HTTPS. "
     "Detection: downloads of .exe/.dll/.ps1, unsigned binaries, rare processes "
     "with network connections. Response: block C2 domain/IP, isolate host, hash lookup."),
    ("T1071.001", "Application Layer Protocol: Web Protocols",
     "Adversaries may communicate using application layer protocols like HTTPS "
     "to blend with legitimate traffic. C2 and exfiltration often ride HTTPS. "
     "Detection: unusual bytes-out to rare destinations, DGA-like domains, "
     "beaconing intervals. Response: DNS sinkhole, TLS inspection, egress filtering."),
    ("T1071.004", "Application Layer Protocol: DNS",
     "Adversaries may communicate using the DNS protocol for C2 or exfiltration. "
     "Detection: high-entropy subdomains, suspicious TLDs, TXT record abuse, "
     "DNS tunneling volume anomalies. Response: DNS filtering, query logging."),
    ("T1048", "Exfiltration Over Alternative Protocol",
     "Adversaries may steal data by exfiltrating it over a different protocol "
     "than the one used for C2, e.g., HTTPS uploads to cloud storage or paste sites. "
     "Detection: large outbound transfers to external domains, bulk file reads "
     "preceding uploads. Response: DLP rules, egress quotas, destination blocklists."),
    ("T1530", "Data from Local System",
     "Adversaries may search local system sources to find files of interest "
     "before exfiltration. Bulk access to sensitive directories is a precursor. "
     "Detection: unusual bulk reads on file shares, access outside business hours. "
     "Response: tighten share permissions, UEBA on file access."),
    ("T1021.002", "Remote Services: SMB/Windows Admin Shares",
     "Adversaries may use SMB and Windows admin shares (ADMIN$, C$) for lateral "
     "movement between hosts. Detection: NTLM logons from unexpected hosts, "
     "writes to admin shares, PsExec-style service creation. "
     "Response: disable unnecessary shares, segment network, monitor admin share access."),
    ("T1078", "Valid Accounts",
     "Adversaries may obtain and abuse credentials of existing accounts instead "
     "of creating new ones, making detection harder. Detection: logons from new "
     "geographies, impossible travel, unusual logon types (type 3 NTLM). "
     "Response: conditional access, session revocation, credential hygiene."),
    ("T1204.002", "User Execution: Malicious File",
     "Adversaries may rely on users to execute malicious files, e.g., trojanized "
     "installers or macro documents. Detection: unsigned executables spawned by "
     "user applications, masquerading names (update_*.exe), LOLBins. "
     "Response: application allowlisting, EDR isolation, user awareness."),
]

RUNBOOK_DOCS = [
    ("runbook-brute-force",
     "Brute force incident response runbook: 1) Confirm source IP and targeted accounts. "
     "2) Block source IP at perimeter firewall. 3) Disable or lock targeted accounts pending reset. "
     "4) Force password reset and revoke active sessions/tokens. 5) Enable or verify MFA. "
     "6) Check for successful logins from the same source after the attack window. "
     "7) Review auth logs for password spraying across other accounts."),
    ("runbook-exfiltration",
     "Data exfiltration response runbook: 1) Identify the user account and data scope accessed. "
     "2) Isolate affected host from the network immediately. 2b) Block destination domain/IP at proxy and DNS. "
     "3) Preserve disk and memory forensics before remediation. 4) Reset credentials for the involved account. "
     "5) Notify data owner / legal if regulated data was exposed. 6) Review DLP and egress policies."),
    ("runbook-lateral-movement",
     "Lateral movement response runbook: 1) Map all hosts the account authenticated to. "
     "2) Isolate patient-zero host and any host showing admin share writes. 3) Reset the account password "
     "and revoke Kerberos tickets (klist purge / revocation). 4) Audit local admin group membership on affected hosts. "
     "5) Scan for newly created accounts or services (PsExec artifacts)."),
    ("runbook-port-scan",
     "Reconnaissance / port scan response runbook: 1) Identify scanner source IP and scanned hosts/ports. "
     "2) Block source IP if external and unverified. 3) If internal, identify the host and check for compromise. "
     "4) Review whether any probed services have known vulnerabilities exposed. 5) Consider moving sensitive "
     "services behind VPN or additional ACLs."),
    ("runbook-malware",
     "Malware execution response runbook: 1) Isolate the host immediately (network quarantine). "
     "2) Capture process tree, command line, and network connections before termination. 3) Hash the binary "
     "and check against threat intel. 4) Block C2 domains/IPs at DNS and firewall. 5) Sweep for persistence "
     "(run keys, scheduled tasks, services). 6) Reimage host if rootkit suspected."),
]

SEED_DOCS = [(tid, f"MITRE ATT&CK {tid} — {name}\n\n{desc}") for tid, name, desc in MITRE_DOCS]
SEED_DOCS += RUNBOOK_DOCS


# ------------------------------------------------------------------- service

class KnowledgeBase:
    _instance: Optional["KnowledgeBase"] = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        import chromadb

        CHROMA_DIR.mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(CHROMA_DIR))
        self.collection = self.client.get_or_create_collection(COLLECTION)
        self._seeded = self.collection.count() > 0
        if not self._seeded:
            self._seed()

    @classmethod
    def get(cls) -> "KnowledgeBase":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def _seed(self) -> None:
        ids = [d[0] for d in SEED_DOCS]
        # avoid duplicates on re-seed
        existing = set(self.collection.get(ids=ids, include=[])["ids"])
        docs, doc_ids = [], []
        for doc_id, text in SEED_DOCS:
            if doc_id not in existing:
                docs.append(text)
                doc_ids.append(doc_id)
        if docs:
            self.collection.add(documents=docs, ids=doc_ids)
        self._seeded = True
        log.info("Knowledge base seeded with %d documents", self.collection.count())

    # ------------------------------------------------------------- queries

    def search(self, query: str, k: int = 4) -> list[str]:
        try:
            res = self.collection.query(query_texts=[query], n_results=min(k, self.collection.count() or 1))
            return res.get("documents", [[]])[0]
        except Exception as exc:  # noqa: BLE001
            log.warning("KB search failed: %s", exc)
            return []

    def context_for_techniques(self, technique_ids: list[str], k: int = 6) -> str:
        """Retrieve docs most relevant to a set of MITRE technique IDs."""
        query = " ".join(f"MITRE ATT&CK {t}" for t in technique_ids) or "incident response"
        docs = self.search(query, k=k)
        return "\n---\n".join(docs)

    # ------------------------------------------------------------- indexing

    def index_report(self, incident_id: str, markdown: str) -> None:
        """Index a finalized incident report for future retrieval."""
        doc_id = f"report-{incident_id}"
        try:
            self.collection.upsert(
                documents=[markdown[:8000]],
                ids=[doc_id],
                metadatas=[{"type": "incident_report", "incident_id": incident_id}],
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("Failed to index report %s: %s", incident_id, exc)

    def search_reports(self, query: str, k: int = 3) -> list[str]:
        try:
            res = self.collection.query(
                query_texts=[query], n_results=k,
                where={"type": "incident_report"},
            )
            return res.get("documents", [[]])[0]
        except Exception:
            return []

    def stats(self) -> dict[str, Any]:
        try:
            return {"documents": self.collection.count(), "collection": COLLECTION}
        except Exception:
            return {"documents": 0, "collection": COLLECTION}
