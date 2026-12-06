"""Small ordered SQLite schema migrations; each version is applied once."""
from datetime import datetime, timezone

MIGRATIONS = {
    2: (
        'CREATE INDEX IF NOT EXISTS ix_documents_owner_deleted ON documents(owner_id, deleted)',
        'CREATE INDEX IF NOT EXISTS ix_shares_document_state_expiry ON shares(document_id, revoked, expires)',
        'CREATE INDEX IF NOT EXISTS ix_events_resource_id ON events(resource, id)',
        'CREATE INDEX IF NOT EXISTS ix_alerts_status_id ON alerts(status, id)',
    ),
    3: (
        'ALTER TABLE documents ADD COLUMN wrapped_key TEXT',
        'ALTER TABLE versions ADD COLUMN wrapped_key TEXT',
    ),
    4: (
        "ALTER TABLE documents ADD COLUMN encryption_mode TEXT NOT NULL DEFAULT 'server'",
        "ALTER TABLE versions ADD COLUMN encryption_mode TEXT NOT NULL DEFAULT 'server'",
    ),
    5: (
        "CREATE INDEX IF NOT EXISTS ix_documents_crypto_mode ON documents(encryption_mode, deleted)",
    ),
    6: (
        "CREATE TABLE redactions(id TEXT PRIMARY KEY, source_document_id TEXT NOT NULL REFERENCES documents(id), derivative_document_id TEXT NOT NULL UNIQUE REFERENCES documents(id), actor_user_id INTEGER NOT NULL REFERENCES users(id), mode TEXT NOT NULL, selected_types TEXT NOT NULL, threshold REAL NOT NULL, entity_counts TEXT NOT NULL, image_report TEXT NOT NULL, source_sha256 TEXT NOT NULL, derivative_sha256 TEXT NOT NULL, engine_version TEXT NOT NULL, created TEXT NOT NULL)",
        "CREATE INDEX ix_redactions_source_created ON redactions(source_document_id, created)",
    ),
}

def apply_migrations(connection):
    connection.execute('CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied TEXT NOT NULL)')
    for version, statements in sorted(MIGRATIONS.items()):
        if connection.execute('SELECT 1 FROM schema_migrations WHERE version=?',(version,)).fetchone():
            continue
        if not connection.in_transaction: connection.execute('BEGIN IMMEDIATE')
        try:
            for statement in statements: connection.execute(statement)
            connection.execute('INSERT INTO schema_migrations(version,applied) VALUES(?,?)',(version,datetime.now(timezone.utc).isoformat()))
            connection.commit()
        except Exception:
            connection.rollback(); raise
