"""Zero-server in-process Python SDK (`BoresightKB`).

Embeds the entire Boresight SQLite + FTS5 + Int8 vector + custom-docs KB
directly from a single `.db` file without starting an HTTP server.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .config import BoresightSettings
from .core.custom_docs import delete_custom_doc, get_custom_doc, list_custom_docs, upsert_custom_doc
from .core.db import Database
from .core.subdomains import SubdomainStore
from .core.tools import ToolRuntime
from .engine.embeddings import HybridSearchEngine


class BoresightKB:
    """In-process Boresight knowledge base client (zero HTTP server required)."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        *,
        embedder_dir: Optional[str | Path] = None,
        readonly: bool = False,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self.settings = settings or BoresightSettings.from_env(
            db_path=db_path, embedder_dir=embedder_dir
        )
        self.db = Database(self.settings.db_path, readonly=readonly, settings=self.settings)
        self.search_engine = HybridSearchEngine(
            self.db, embedder_dir=self.settings.embedder_dir, settings=self.settings
        )
        self.subdomains = SubdomainStore(self.db)
        self.tools = ToolRuntime(self.db, self.search_engine, self.subdomains)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "BoresightKB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        record_audit: bool = False,
    ) -> Dict[str, Any]:
        return self.tools.execute(name, arguments or {}, caller="sdk", record_audit=record_audit)

    def list_classes(self) -> Dict[str, Any]:
        return self.tools.execute("boresight_list_classes", {}, caller="sdk", record_audit=False)["data"]

    def search_reports(
        self,
        query: Optional[str] = None,
        *,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        min_severity: Optional[str] = None,
        min_bounty: Optional[float] = None,
        status: Optional[str] = None,
        search_writeups: bool = False,
        sort: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "query": query,
                "topic": topic,
                "program": program,
                "min_severity": min_severity,
                "min_bounty": min_bounty,
                "status": status,
                "search_writeups": search_writeups,
                "sort": sort,
                "limit": limit,
                "offset": offset,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_search_reports", args, caller="sdk", record_audit=False)["data"]

    def get_report(self, report_id: int, *, max_chars: int = 15000) -> Dict[str, Any]:
        return self.tools.execute(
            "boresight_get_report",
            {"id": int(report_id), "max_chars": max_chars},
            caller="sdk",
            record_audit=False,
        )["data"]

    def get_testing_playbook(
        self,
        topic: str,
        *,
        program: Optional[str] = None,
        limit: int = 5,
        excerpt_chars: int = 2500,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"topic": topic, "limit": limit, "excerpt_chars": excerpt_chars}
        if program:
            args["program"] = program
        return self.tools.execute("boresight_get_testing_playbook", args, caller="sdk", record_audit=False)["data"]

    def get_program_history(self, program: str, *, limit: int = 8) -> Dict[str, Any]:
        return self.tools.execute(
            "boresight_get_program_history",
            {"program": program, "limit": limit},
            caller="sdk",
            record_audit=False,
        )["data"]

    def find_bypasses(
        self,
        *,
        protection: Optional[str] = None,
        blocked_by: Optional[str] = None,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        limit: int = 5,
        excerpt_chars: int = 900,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "protection": protection,
                "blocked_by": blocked_by,
                "topic": topic,
                "program": program,
                "limit": limit,
                "excerpt_chars": excerpt_chars,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_find_bypasses", args, caller="sdk", record_audit=False)["data"]

    def find_payloads(
        self,
        *,
        topic: Optional[str] = None,
        need: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 4,
        excerpt_chars: int = 2200,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "topic": topic,
                "need": need,
                "source": source,
                "limit": limit,
                "excerpt_chars": excerpt_chars,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_find_payloads", args, caller="sdk", record_audit=False)["data"]

    def list_payload_topics(self, *, source: Optional[str] = None) -> Dict[str, Any]:
        topics = self.db.technique_topics(source=source)
        sources = self.db.technique_sources()
        return {
            "source": source,
            "total_topics": len(topics),
            "total_passages": sum(int(t["n"]) for t in topics),
            "sources": sources,
            "topics": topics,
        }

    def plan_tests(
        self,
        feature: str,
        *,
        program: Optional[str] = None,
        limit: int = 6,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"feature": feature, "limit": limit}
        if program:
            args["program"] = program
        return self.tools.execute("boresight_plan_tests", args, caller="sdk", record_audit=False)["data"]

    def find_cves(
        self,
        technologies: Sequence[str],
        *,
        only_exploited: bool = False,
        min_severity: Optional[str] = None,
        limit: int = 8,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {
            "technologies": list(technologies),
            "only_exploited": only_exploited,
            "limit": limit,
        }
        if min_severity:
            args["min_severity"] = min_severity
        return self.tools.execute("boresight_find_cves", args, caller="sdk", record_audit=False)["data"]

    def get_cve(self, cve_id: str) -> Dict[str, Any]:
        return self.tools.execute("boresight_get_cve", {"id": cve_id}, caller="sdk", record_audit=False)["data"]

    def get_attack_surface(
        self,
        program: str,
        *,
        domain: Optional[str] = None,
        contains: Optional[str] = None,
        limit: int = 60,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "program": program,
                "domain": domain,
                "contains": contains,
                "limit": limit,
                "offset": offset,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_get_attack_surface", args, caller="sdk", record_audit=False)["data"]

    def hybrid_search(
        self,
        query: str,
        *,
        scope: str = "all",
        source: Optional[str] = None,
        mode: str = "hybrid",
        rrf_k: Optional[int] = None,
        alpha: Optional[float] = None,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        min_severity: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 10,
    ) -> Dict[str, Any]:
        return self.search_engine.hybrid_search(
            query,
            scope=scope,
            source=source,
            mode=mode,
            rrf_k=rrf_k,
            alpha=alpha,
            topic=topic,
            program=program,
            min_severity=min_severity,
            status=status,
            limit=limit,
        )

    def semantic_search(self, query: str, **kwargs: Any) -> Dict[str, Any]:
        kwargs.setdefault("mode", "semantic")
        return self.hybrid_search(query, **kwargs)

    def similar_reports(self, report_id: int, *, limit: int = 8) -> Dict[str, Any]:
        if isinstance(report_id, bool) or int(report_id) <= 0:
            raise ValueError("report_id must be a positive integer")
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.search_engine.similar_reports(int(report_id), limit=limit)

    def semantic_map(
        self,
        *,
        include_lateral: bool = True,
        include_kev: bool = True,
    ) -> Dict[str, Any]:
        return self.search_engine.semantic_map(
            include_lateral=include_lateral, include_kev=include_kev
        )

    def semantic_neighbors(self, report_id: int, *, limit: int = 10) -> Dict[str, Any]:
        if isinstance(report_id, bool) or int(report_id) <= 0:
            raise ValueError("report_id must be a positive integer")
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.search_engine.semantic_neighbors(int(report_id), limit=limit)

    def program_matrix(self, *, limit: int = 120) -> Dict[str, Any]:
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.db.get_program_matrix(limit=limit)

    def cve_matrix(self, *, limit: int = 6000) -> Dict[str, Any]:
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.db.get_cve_matrix(limit=limit)

    def add_custom_doc(
        self,
        *,
        slug: str,
        title: str,
        content: str,
        program: Optional[str] = None,
        vuln_class: Optional[str] = None,
        severity: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        source_path: Optional[str] = None,
        embed: bool = True,
    ) -> Dict[str, Any]:
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot add custom docs.")
        doc = upsert_custom_doc(
            self.db,
            slug=slug,
            title=title,
            content=content,
            program=program,
            vuln_class=vuln_class,
            severity=severity,
            tags=tags,
            source_path=source_path,
        )
        embedded = False
        if embed and self.search_engine.embedder.available:
            try:
                embedded = self.search_engine.embed_custom_doc(doc)
            except Exception:
                embedded = False
        doc["embedded"] = embedded
        return doc

    def get_custom_doc(self, slug: str) -> Optional[Dict[str, Any]]:
        return get_custom_doc(self.db, slug)

    def list_custom_docs(
        self,
        *,
        program: Optional[str] = None,
        vuln_class: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        return list_custom_docs(self.db, program=program, vuln_class=vuln_class, q=q, limit=limit, offset=offset)

    def delete_custom_doc(self, slug: str) -> bool:
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot delete custom docs.")
        deleted = delete_custom_doc(self.db, slug)
        if deleted:
            self.search_engine.invalidate("custom_docs")
        return deleted

    def search_custom_docs(
        self,
        query: str = "",
        *,
        program: Optional[str] = None,
        vuln_class: Optional[str] = None,
        mode: str = "hybrid",
        limit: int = 10,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "query": query,
                "program": program,
                "vuln_class": vuln_class,
                "mode": mode,
                "limit": limit,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_search_custom_docs", args, caller="sdk", record_audit=False)["data"]

    def hunt_target(
        self,
        target: str,
        *,
        focus: Optional[str] = None,
        technologies: Optional[Sequence[str]] = None,
        limit: int = 8,
    ) -> Dict[str, Any]:
        """Build a 1-shot offline Target Attack Dossier."""
        args: Dict[str, Any] = {"target": target, "limit": limit}
        if focus:
            args["focus"] = focus
        if technologies:
            args["technologies"] = list(technologies)
        return self.tools.execute("boresight_hunt_target", args, caller="sdk", record_audit=False)["data"]

    def enrich_findings(
        self,
        content: str | bytes,
        *,
        fmt: str = "auto",
        fail_on: str = "none",
        epss_threshold_pct: float = 50.0,
        limit: int = 3,
    ) -> Dict[str, Any]:
        """Parse and enrich Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, or CycloneDX/SPDX SBOMs offline."""
        from .core.workflows import MAX_ENRICH_BYTES, enrich_findings as _enrich

        return _enrich(
            self.tools,
            content,
            fmt=fmt,
            max_bytes=MAX_ENRICH_BYTES,
            limit=limit,
            fail_on=fail_on,
            epss_threshold_pct=epss_threshold_pct,
        )

    def graph(self) -> Dict[str, Any]:
        return self.db.get_graph()

    def attack_chains(self, *, limit: int = 60) -> Dict[str, Any]:
        return self.db.get_attack_chains(limit=limit)

    def ingest_status(self) -> Dict[str, Any]:
        return self.db.ingest_status()
