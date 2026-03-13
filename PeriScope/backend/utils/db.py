"""
Centralized MongoDB access layer for PeriScope.
All database operations must go through this module.
"""

from motor.motor_asyncio import AsyncIOMotorClient
from config import settings

_client: AsyncIOMotorClient | None = None
_db = None


async def connect_db():
    """Establish connection to MongoDB and create indexes."""
    global _client, _db
    _client = AsyncIOMotorClient(settings.MONGO_URI)
    _db = _client[settings.MONGO_DB_NAME]
    await _create_indexes()


async def close_db():
    """Close the MongoDB connection."""
    global _client, _db
    if _client:
        _client.close()
        _client = None
        _db = None


def get_db():
    """Return the database instance. Raises if not connected."""
    if _db is None:
        raise RuntimeError("Database not connected. Call connect_db() first.")
    return _db


# --- Collection accessors ---

def scans_collection():
    return get_db()["scans"]


def assets_collection():
    return get_db()["assets"]


def subdomains_collection():
    return get_db()["subdomains"]


def services_collection():
    return get_db()["services"]


def vulnerabilities_collection():
    return get_db()["vulnerabilities"]


def raw_tool_outputs_collection():
    return get_db()["raw_tool_outputs"]


def scan_history_collection():
    return get_db()["scan_history"]


# --- Index creation ---

async def _create_indexes():
    """Create indexes for frequently queried fields."""
    await scans_collection().create_index("scan_id", unique=True)
    await scans_collection().create_index("target")
    await scans_collection().create_index("status")
    await scans_collection().create_index("created_at")

    await assets_collection().create_index("scan_id")
    await assets_collection().create_index("target")

    await subdomains_collection().create_index("scan_id")
    await subdomains_collection().create_index("domain")

    await services_collection().create_index("scan_id")
    await services_collection().create_index("port")

    await vulnerabilities_collection().create_index("scan_id")
    await vulnerabilities_collection().create_index("severity")
    await vulnerabilities_collection().create_index("created_at")

    await raw_tool_outputs_collection().create_index("scan_id")
    await raw_tool_outputs_collection().create_index("tool")

    await scan_history_collection().create_index("scan_id")
    await scan_history_collection().create_index("created_at")


# --- Synchronous DB access for Celery workers ---

from pymongo import MongoClient

_sync_client: MongoClient | None = None
_sync_db = None


def get_sync_db():
    """Return a synchronous database instance for use in Celery tasks."""
    global _sync_client, _sync_db
    if _sync_db is None:
        _sync_client = MongoClient(settings.MONGO_URI)
        _sync_db = _sync_client[settings.MONGO_DB_NAME]
    return _sync_db


def sync_scans_collection():
    return get_sync_db()["scans"]


def sync_assets_collection():
    return get_sync_db()["assets"]


def sync_subdomains_collection():
    return get_sync_db()["subdomains"]


def sync_services_collection():
    return get_sync_db()["services"]


def sync_vulnerabilities_collection():
    return get_sync_db()["vulnerabilities"]


def sync_raw_tool_outputs_collection():
    return get_sync_db()["raw_tool_outputs"]


def sync_scan_history_collection():
    return get_sync_db()["scan_history"]
