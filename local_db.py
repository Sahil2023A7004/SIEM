"""
local_db.py - Persistent Local SQLite Storage Backend for TLS MITRE SIEM

Provides a zero-dependency, thread-safe, PyMongo-compatible collection interface
persisted to a local SQLite database file. Avoids external database exposure
and preserves captured telemetry across restarts without pickle deserialization.
"""

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_DT_MARKER = "__siem_dt__"


def _to_json(obj: Any) -> str:
    def _default(value: Any) -> Any:
        if isinstance(value, datetime):
            dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            return {_DT_MARKER: dt.isoformat()}
        return str(value)

    return json.dumps(obj, default=_default, separators=(",", ":"))


def _from_json(raw: str) -> Any:
    def _hook(dct: Dict[str, Any]) -> Any:
        if len(dct) == 1 and _DT_MARKER in dct:
            return datetime.fromisoformat(dct[_DT_MARKER])
        return dct

    return json.loads(raw, object_hook=_hook)


def _normalize_comparable(val: Any) -> Any:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return val
    return val


def _matches_condition(doc_val: Any, cond: Any) -> bool:
    if isinstance(cond, dict):
        for op, target in cond.items():
            if op == "$in":
                if isinstance(doc_val, list):
                    if not any(item in target for item in doc_val):
                        return False
                elif doc_val not in target:
                    return False
            elif op == "$gte":
                if doc_val is None or _normalize_comparable(doc_val) < _normalize_comparable(target):
                    return False
            elif op == "$lte":
                if doc_val is None or _normalize_comparable(doc_val) > _normalize_comparable(target):
                    return False
            elif op == "$gt":
                if doc_val is None or _normalize_comparable(doc_val) <= _normalize_comparable(target):
                    return False
            elif op == "$lt":
                if doc_val is None or _normalize_comparable(doc_val) >= _normalize_comparable(target):
                    return False
            elif op == "$ne":
                if doc_val == target:
                    return False
            else:
                return doc_val == cond
        return True

    if isinstance(doc_val, list):
        return cond in doc_val or doc_val == cond
    return doc_val == cond


def _matches_query(doc: Dict[str, Any], query: Optional[Dict[str, Any]]) -> bool:
    if not query:
        return True
    for key, expected in query.items():
        if key == "$or":
            if not any(_matches_query(doc, branch) for branch in expected):
                return False
        elif key == "$and":
            if not all(_matches_query(doc, branch) for branch in expected):
                return False
        else:
            if not _matches_condition(doc.get(key), expected):
                return False
    return True


def _sort_key_value(doc: Dict[str, Any], field: str) -> Tuple[int, Any]:
    val = doc.get(field)
    if val is None:
        return (1, "")
    if isinstance(val, datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
        return (0, dt.timestamp())
    if isinstance(val, (int, float)):
        return (0, float(val))
    return (0, str(val))


class _InsertOneResult:
    def __init__(self, inserted_id: str):
        self.inserted_id = inserted_id


class _UpdateResult:
    def __init__(self, matched_count: int, modified_count: int, upserted_id: Optional[str]):
        self.matched_count = matched_count
        self.modified_count = modified_count
        self.upserted_id = upserted_id


class _DeleteResult:
    def __init__(self, deleted_count: int):
        self.deleted_count = deleted_count


class LocalCursor:
    """Minimal PyMongo-compatible cursor supporting sort, skip, limit, and iteration."""

    def __init__(self, docs: List[Dict[str, Any]]):
        self._docs = docs

    def sort(self, key_or_list: Any, direction: Optional[int] = None) -> "LocalCursor":
        if isinstance(key_or_list, list):
            for field, dir_val in reversed(key_or_list):
                reverse = dir_val < 0
                self._docs.sort(key=lambda d: _sort_key_value(d, field), reverse=reverse)
        else:
            reverse = (direction or 1) < 0
            self._docs.sort(key=lambda d: _sort_key_value(d, key_or_list), reverse=reverse)
        return self

    def skip(self, count: int) -> "LocalCursor":
        if count > 0:
            self._docs = self._docs[count:]
        return self

    def limit(self, count: int) -> "LocalCursor":
        if count > 0:
            self._docs = self._docs[:count]
        return self

    def __iter__(self):
        return iter(self._docs)


class LocalCollection:
    """Thread-safe collection backed by a local SQLite table."""

    def __init__(self, client: "LocalStorageClient", db_name: str, name: str):
        self._client = client
        self.database_name = db_name
        self.name = name

    def _load_all(self) -> List[Tuple[str, Dict[str, Any]]]:
        cur = self._client._conn.execute(
            "SELECT doc_id, payload FROM documents WHERE collection = ?",
            (self.name,),
        )
        rows = []
        for doc_id, payload in cur.fetchall():
            rows.append((doc_id, _from_json(payload)))
        return rows

    def create_index(self, *args: Any, **kwargs: Any) -> str:
        # Track unique constraints cleanly in memory per collection
        keys = args[0] if args else []
        unique = bool(kwargs.get("unique", False))
        sparse = bool(kwargs.get("sparse", False))
        if unique and isinstance(keys, list) and len(keys) == 1:
            field = keys[0][0]
            self._client._register_unique_index(self.name, field, sparse)
        return f"{self.name}_idx"

    def _check_unique(self, doc: Dict[str, Any], exclude_doc_id: Optional[str] = None) -> None:
        from pymongo.errors import DuplicateKeyError

        unique_fields = self._client._unique_indexes.get(self.name, [])
        if not unique_fields:
            return
        for _, existing in self._load_all():
            if exclude_doc_id and existing.get("_id") == exclude_doc_id:
                continue
            for field, sparse in unique_fields:
                val = doc.get(field)
                if sparse and val is None:
                    continue
                if existing.get(field) == val:
                    raise DuplicateKeyError(f"Duplicate value for unique field '{field}'")

    def find(self, query: Optional[Dict[str, Any]] = None) -> LocalCursor:
        with self._client._lock:
            matched = [doc for _, doc in self._load_all() if _matches_query(doc, query)]
        return LocalCursor(matched)

    def find_one(self, query: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        with self._client._lock:
            for _, doc in self._load_all():
                if _matches_query(doc, query):
                    return doc
        return None

    def insert_one(self, document: Dict[str, Any]) -> _InsertOneResult:
        with self._client._lock:
            doc = dict(document)
            doc_id = str(doc.get("_id") or uuid.uuid4().hex)
            doc["_id"] = doc_id
            self._check_unique(doc)
            self._client._conn.execute(
                "INSERT INTO documents (collection, doc_id, payload) VALUES (?, ?, ?)",
                (self.name, doc_id, _to_json(doc)),
            )
            self._client._conn.commit()
            return _InsertOneResult(doc_id)

    def update_one(
        self,
        filter_query: Dict[str, Any],
        update: Dict[str, Any],
        upsert: bool = False,
    ) -> _UpdateResult:
        with self._client._lock:
            for doc_id, existing in self._load_all():
                if _matches_query(existing, filter_query):
                    updated = dict(existing)
                    if "$set" in update:
                        updated.update(update["$set"])
                    self._check_unique(updated, exclude_doc_id=doc_id)
                    if updated != existing:
                        self._client._conn.execute(
                            "UPDATE documents SET payload = ? WHERE collection = ? AND doc_id = ?",
                            (_to_json(updated), self.name, doc_id),
                        )
                        self._client._conn.commit()
                        return _UpdateResult(1, 1, None)
                    return _UpdateResult(1, 0, None)

            if not upsert:
                return _UpdateResult(0, 0, None)

            new_doc = dict(filter_query)
            if "$setOnInsert" in update:
                new_doc.update(update["$setOnInsert"])
            if "$set" in update:
                new_doc.update(update["$set"])
            doc_id = str(new_doc.get("_id") or uuid.uuid4().hex)
            new_doc["_id"] = doc_id
            self._check_unique(new_doc)
            self._client._conn.execute(
                "INSERT INTO documents (collection, doc_id, payload) VALUES (?, ?, ?)",
                (self.name, doc_id, _to_json(new_doc)),
            )
            self._client._conn.commit()
            return _UpdateResult(0, 0, doc_id)

    def delete_many(self, query: Dict[str, Any]) -> _DeleteResult:
        with self._client._lock:
            if not query:
                cur = self._client._conn.execute(
                    "DELETE FROM documents WHERE collection = ?",
                    (self.name,),
                )
                self._client._conn.commit()
                return _DeleteResult(cur.rowcount)

            to_delete = [doc_id for doc_id, doc in self._load_all() if _matches_query(doc, query)]
            for doc_id in to_delete:
                self._client._conn.execute(
                    "DELETE FROM documents WHERE collection = ? AND doc_id = ?",
                    (self.name, doc_id),
                )
            self._client._conn.commit()
            return _DeleteResult(len(to_delete))

    def count_documents(self, query: Dict[str, Any]) -> int:
        with self._client._lock:
            if not query:
                cur = self._client._conn.execute(
                    "SELECT COUNT(*) FROM documents WHERE collection = ?",
                    (self.name,),
                )
                return int(cur.fetchone()[0])
            return sum(1 for _, doc in self._load_all() if _matches_query(doc, query))

    def distinct(self, field: str) -> List[Any]:
        with self._client._lock:
            seen = []
            for _, doc in self._load_all():
                val = doc.get(field)
                if val is not None and val not in seen:
                    seen.append(val)
            return seen


class LocalDatabase:
    def __init__(self, client: "LocalStorageClient", name: str):
        self._client = client
        self.name = name

    def __getitem__(self, collection_name: str) -> LocalCollection:
        return LocalCollection(self._client, self.name, collection_name)


class LocalStorageClient:
    """Thread-safe local SQLite client mimicking MongoClient."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.RLock()
        self._unique_indexes: Dict[str, List[Tuple[str, bool]]] = {}

        if db_path != ":memory:":
            parent = Path(db_path).parent
            parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass

        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        with self._lock:
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    collection TEXT NOT NULL,
                    doc_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (collection, doc_id)
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_documents_col ON documents (collection)"
            )
            self._conn.commit()

        if db_path != ":memory:" and os.name != "nt":
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass

    def _register_unique_index(self, collection: str, field: str, sparse: bool) -> None:
        entries = self._unique_indexes.setdefault(collection, [])
        entry = (field, sparse)
        if entry not in entries:
            entries.append(entry)

    def __getitem__(self, db_name: str) -> LocalDatabase:
        return LocalDatabase(self, db_name)

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
