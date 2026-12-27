from __future__ import annotations

import json
import os
from unittest.mock import MagicMock

import pytest

from wazuh_terminal.client import DiscoveredIndex, IndexerClient
from wazuh_terminal.errors import APIError, ValidationError
from wazuh_terminal.extractor import LogExtractor, export_to_jsonl_safely


@pytest.fixture
def mock_indexer() -> IndexerClient:
    client = MagicMock(spec=IndexerClient)
    client.discover.return_value = {
        "findings": [DiscoveredIndex(name="wazuh-findings-v5-sys", documents=10)],
        "events": [DiscoveredIndex(name="wazuh-events-v5-sys", documents=20)],
        "raw_events": [DiscoveredIndex(name="wazuh-events-raw-v5-sys", documents=5)]
    }
    return client


def test_time_range_validation(mock_indexer: IndexerClient) -> None:
    extractor = LogExtractor(mock_indexer)
    extractor.validate_time_range("24h")
    extractor.validate_time_range("30m")
    extractor.validate_time_range("2026-12-27T00:00:00Z")
    
    with pytest.raises(ValidationError):
        extractor.validate_time_range("invalid_time_format")


def test_index_discovery(mock_indexer: IndexerClient) -> None:
    extractor = LogExtractor(mock_indexer)
    resolved = extractor.resolve_indices("findings")
    assert resolved == ["wazuh-findings-v5-sys"]


def test_shard_failure_detection(mock_indexer: IndexerClient) -> None:
    extractor = LogExtractor(mock_indexer)
    mock_indexer.search.return_value = {
        "_shards": {"total": 5, "successful": 4, "skipped": 0, "failed": 1},
        "hits": {"hits": []}
    }
    stream = extractor.extract_stream("findings", "24h")
    with pytest.raises(APIError, match="shards failed to respond"):
        next(stream)


def test_deduplication_by_compound_key(mock_indexer: IndexerClient) -> None:
    extractor = LogExtractor(mock_indexer)
    
    # Use side_effect to safely return empty hits on the second call to break the pagination loop
    mock_indexer.search.side_effect = [
        {
            "_shards": {"failed": 0},
            "hits": {
                "hits": [
                    {"_id": "dup1", "_index": "indexA", "_source": {"data": "first"}, "sort": [1]},
                    {"_id": "dup1", "_index": "indexB", "_source": {"data": "second"}, "sort": [2]},
                    {"_id": "dup1", "_index": "indexA", "_source": {"data": "duplicate"}, "sort": [3]}
                ]
            }
        },
        {
            "_shards": {"failed": 0},
            "hits": {"hits": []}
        }
    ]
    
    stream = list(extractor.extract_stream("findings", "24h", batch_size=3))
    assert len(stream) == 2
    assert stream[0]["_index"] == "indexA"
    assert stream[1]["_index"] == "indexB"


def test_safe_atomic_export() -> None:
    test_filepath = "test_run_output.jsonl"
    dummy_records = [{"_id": "rec1", "_source": {"msg": "log1"}}]
    
    saved_count = export_to_jsonl_safely(
        iter(dummy_records),
        test_filepath,
        write_mode="overwrite",
        metadata={"run": 1}
    )
    
    assert saved_count == 1
    assert os.path.exists(test_filepath)
    
    with open(test_filepath, "r", encoding="utf-8") as f:
        lines = f.readlines()
        assert len(lines) == 2
        assert "_metadata" in json.loads(lines[0])
        assert "rec1" in json.loads(lines[1])["_id"]
        
    os.remove(test_filepath)
