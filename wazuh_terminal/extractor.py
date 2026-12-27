from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from typing import Any, Generator

from .client import IndexerClient, JsonObject
from .errors import APIError, ValidationError


class LogExtractor:
    def __init__(self, indexer: IndexerClient) -> None:
        self.indexer = indexer

    def validate_time_range(self, since: str) -> None:
        """Validates relative time ranges (e.g., 24h, 7d, 30m) or strict ISO format."""
        if re.match(r"^\d+[smhd]$", since):
            return
        try:
            # Check if it's a valid ISO-8601 string
            datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError as err:
            raise ValidationError(
                f"Invalid time format: '{since}'. Use relative values (e.g., 24h, 7d) or ISO-8601 timestamps."
            ) from err

    def resolve_indices(self, source: str) -> list[str]:
        """Resolves target patterns by querying active indices from indexer discovery."""
        discovery = self.indexer.discover()
        
        # Point 1: Map the correct key pattern to raw events index list
        source_map = {
            "findings": "findings",
            "events": "events",
            "raw_events": "raw_events"
        }
        
        resolved_key = source_map.get(source)
        if not resolved_key or resolved_key not in discovery:
            raise ValidationError(f"Invalid extraction source specified: {source}")
            
        discovered_items = discovery[resolved_key]
        if not discovered_items:
            raise APIError(f"No active indices discovered on the Wazuh Indexer for source category: {source}")
            
        # Points 2 & 3: Extract over all matched index categories dynamically
        return [item.name for item in discovered_items]

    def build_query(
        self,
        since_str: str,
        size: int = 1000,
        search_after: list[Any] | None = None
    ) -> JsonObject:
        """Builds a robust, stable-sort query for indexer extraction."""
        # Check if time format is relative or timestamp
        time_filter: JsonObject = {}
        if re.match(r"^\d+[smhd]$", since_str):
            time_filter = {
                "range": {
                    "@timestamp": {
                        "gte": f"now-{since_str}",
                        "format": "strict_date_optional_time"
                    }
                }
            }
        else:
            time_filter = {
                "range": {
                    "@timestamp": {
                        "gte": since_str,
                        "format": "strict_date_optional_time"
                    }
                }
            }

        query_body: JsonObject = {
            "size": size,
            "query": {
                "bool": {
                    "must": [time_filter]
                }
            },
            # Point 5: Stable search_after sorting via timestamp and unique document ID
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
        batch_size: int = 1000,
        progress_callback: Any | None = None
    ) -> Generator[JsonObject, None, None]:
        """Extracts untruncated records continuously across dynamically discovered index patterns."""
        self.validate_time_range(since)
        target_indices = self.resolve_indices(source)
        index_pattern = ",".join(target_indices)

        search_after_pointer: list[Any] | None = None
        # Point 8: Use compound keys (index, ID) for rigorous deduplication
        seen_keys: set[tuple[str, str]] = set()

        while True:
            query = self.build_query(since, batch_size, search_after_pointer)
            result = self.indexer.search(index_pattern, query)

            # Point 6: Prevent silent corruption by checking shard errors or query timeouts
            if result.get("timed_out"):
                raise APIError("Extraction terminated: Wazuh Indexer search query timed out.")
                
            shards_meta = result.get("_shards", {})
            failed_shards = shards_meta.get("failed", 0)
            if failed_shards > 0:
                raise APIError(f"Extraction halted: {failed_shards} shards failed to respond.")

            hits = result.get("hits", {}).get("hits", [])
            if not hits:
                break

            for hit in hits:
                doc_id = hit.get("_id", "")
                index_name = hit.get("_index", "")
                compound_key = (index_name, doc_id)

                if compound_key in seen_keys:
                    continue
                seen_keys.add(compound_key)

                # Point 10: Preserve pristine documents with custom metadata
                record = {
                    "extracted_metadata": {
                        "extraction_run_id": os.getpid(),
                        "extraction_timestamp": datetime.now(timezone.utc).isoformat() + " UTC",
                        "index": index_name,
                        "document_id": doc_id,
                        "source_category": source
                    },
                    "_id": doc_id,
                    "_index": index_name,
                    "_source": hit.get("_source", {})
                }
                yield record

            if progress_callback:
                progress_callback(len(hits))

            # Move cursor to the last element's sort criteria
            search_after_pointer = hits[-1].get("sort")


# Point 7: Thread-safe and atomic file writing mechanics
def export_to_jsonl_safely(
    stream: Generator[JsonObject, None, None],
    filepath: str,
    limit: int | None = None,
    write_mode: str = "overwrite",
    metadata: dict[str, Any] | None = None
) -> int:
    """Writes logs safely using temporary staging files and atomic local replaces."""
    count = 0
    dir_name = os.path.dirname(os.path.abspath(filepath))
    os.makedirs(dir_name, exist_ok=True)

    # Open staging file inside the destination directory
    with tempfile.NamedTemporaryFile("w", dir=dir_name, delete=False, suffix=".tmp", encoding="utf-8") as tmp_file:
        tmp_filepath = tmp_file.name
        try:
            # Point 13: Write structured extraction metadata block as line 1
            if metadata:
                tmp_file.write(json.dumps({"_metadata": metadata}, ensure_ascii=False) + "\n")

            # Append existing lines if in append mode
            if write_mode == "append" and os.path.exists(filepath):
                with open(filepath, "r", encoding="utf-8") as orig:
                    for line in orig:
                        if line.strip():
                            tmp_file.write(line)

            for record in stream:
                tmp_file.write(json.dumps(record, ensure_ascii=False) + "\n")
                count += 1
                if limit and count >= limit:
                    break

        except Exception as err:
            tmp_file.close()
            os.unlink(tmp_filepath)
            raise err

    # Atomically replace the target file only upon successful completion
    os.replace(tmp_filepath, filepath)
    return count
