from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Generator

from .client import IndexerClient, JsonObject
from .errors import APIError, ValidationError


class LogExtractor:
    def __init__(self, indexer: IndexerClient) -> None:
        self.indexer = indexer

    def build_deep_query(
        self,
        since_str: str,
        size: int = 500,
        search_after: list[Any] | None = None
    ) -> JsonObject:
        """Builds a query for comprehensive field extraction and pagination."""
        query_body: JsonObject = {
            "size": size,
            "query": {
                "bool": {
                    "must": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": f"now-{since_str}",
                                    "format": "strict_date_optional_time"
                                }
                            }
                        }
                    ]
                }
            },
            "sort": [
                {"@timestamp": "asc"},
                {"_id": "asc"}
            ]
        }
        if search_after:
            query_body["search_after"] = search_after
        return query_body

    def extract_stream(
        self,
        source: str,
        since: str,
        batch_size: int = 1000
    ) -> Generator[JsonObject, None, None]:
        """Extracts complete raw documents using search_after pagination."""
        # Translate source label to actual index patterns
        resolved_index = source
        if source == "findings":
            resolved_index = "wazuh-findings-v5-*"
        elif source == "events":
            resolved_index = "wazuh-events-v5-*"
        elif source == "raw_events":
            resolved_index = "wazuh-events-raw-v5-*"

        search_after_pointer: list[Any] | None = None
        seen_ids: set[str] = set()
        
        while True:
            query = self.build_deep_query(since, batch_size, search_after_pointer)
            
            # Request logs directly from the IndexerClient
            result = self.indexer.search(resolved_index, query)
            hits = result.get("hits", {}).get("hits", [])
            
            if not hits:
                break
                
            for hit in hits:
                doc_id = hit.get("_id", "")
                
                # Check for duplicates without discarding distinct records
                if doc_id in seen_ids:
                    continue
                seen_ids.add(doc_id)
                
                # Prepare clean, untruncated original record
                record = {
                    "_id": doc_id,
                    "_index": hit.get("_index"),
                    "extracted_at": datetime.now(timezone.utc).isoformat() + " UTC",
                    "_source": hit.get("_source", {})
                }
                yield record
                
            # Set cursor point to last item for next page request
            last_hit = hits[-1]
            search_after_pointer = last_hit.get("sort")


def export_to_jsonl(
    records: Generator[JsonObject, None, None],
    filepath: str,
    limit: int | None = None
) -> int:
    """Writes original records continuously into JSONL file format."""
    count = 0
    with open(filepath, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
            count += 1
            if limit and count >= limit:
                break
    return count
