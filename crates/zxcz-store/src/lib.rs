//! Durable zxcz-server state persistence and SQLite storage semantics.

use self::connection_observation::{
    lock_connection as observed_lock_connection, StoreConnectionGuard, StoreConnectionObserver,
    TracingStoreConnectionObserver,
};
use crate::models::PairingCodeRecord;
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

mod accounts;
mod activity;
mod admin_project_lifecycle;
mod audit;
mod connection_observation;
mod execution_admissions;
mod history_budget;
mod job_receipts;
pub mod models;
mod project_reference;
mod schema;
mod server_instance;
mod trace_query;

pub use self::admin_project_lifecycle::{AdminProjectAudit, AdminProjectIdempotencyRecord};
pub use self::connection_observation::with_connection_trace;
pub(crate) use self::connection_observation::StoreDomain;
pub use self::execution_admissions::{
    AdmitExecutionRejection, ExistingExecutionAdmission, FenceExecutionRequestItemOutcome,
    FenceExecutionRequestsOutcome, EXECUTION_ADMISSION_TTL_MS, MAX_RETAINED_ADMISSION_SCOPES,
    MAX_RETAINED_EXECUTION_ADMISSIONS, PER_SCOPE_MAX_RETAINED_EXECUTION_ADMISSIONS,
    PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS,
};
pub use self::history_budget::{HistoryReadBudget, HistoryReadDiagnostics};
pub use self::project_reference::{ProjectReferenceRecord, ProjectReferenceStoreError};
pub use self::schema::ZXCZ_SCHEMA_USER_VERSION;
pub use self::server_instance::ServerInstanceGuard;
pub use self::trace_query::{ToolTraceCallRecord, ToolTraceQueryFilter};

/// Minimum seconds between two `last_used_at` writes for one credential.
/// `last_used_at` is display/audit metadata only (token-management listing);
/// every authorization decision re-validates expiry/revocation directly, so a
/// coarse floor removes one write per request without weakening anything.
pub const LAST_USED_UPDATE_FLOOR_SECS: i64 = 60;

pub struct Database {
    conn: Mutex<Connection>,
    // Exactly one additional, read-only WAL connection for potentially long history.
    // Fast authority/reference/receipt reads stay on the canonical writer lane.
    history_reader: std::sync::OnceLock<Mutex<Connection>>,
    #[cfg(any(test, feature = "root-test-support"))]
    history_budget_reads: std::sync::atomic::AtomicUsize,
    connection_observer: Arc<dyn StoreConnectionObserver>,
    state_path: PathBuf,
}

impl Database {
    fn from_connection(conn: Connection, state_path: PathBuf) -> Self {
        Self {
            conn: Mutex::new(conn),
            history_reader: std::sync::OnceLock::new(),
            #[cfg(any(test, feature = "root-test-support"))]
            history_budget_reads: std::sync::atomic::AtomicUsize::new(0),
            connection_observer: Arc::new(TracingStoreConnectionObserver),
            state_path,
        }
    }

    pub(crate) fn lock_connection(&self, domain: StoreDomain) -> StoreConnectionGuard<'_> {
        observed_lock_connection(&self.conn, self.connection_observer.as_ref(), domain)
    }

    pub(crate) fn open_history_reader(&self) -> anyhow::Result<()> {
        let connection = Connection::open_with_flags(
            &self.state_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.execute_batch("PRAGMA query_only=ON; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA cache_size=-2048;")?;
        self.history_reader
            .set(Mutex::new(connection))
            .map_err(|_| anyhow::anyhow!("history reader already initialized"))
    }

    pub(crate) fn lock_history_connection(
        &self,
        domain: StoreDomain,
    ) -> anyhow::Result<history_budget::HistoryConnectionGuard<'_>> {
        self.history_connection(
            self.history_reader
                .get()
                .expect("history reader initialized before Database::open returns"),
            domain,
        )
    }

    pub(crate) fn state_path(&self) -> &Path {
        &self.state_path
    }
}

#[derive(Debug, Clone)]
pub enum PairingConsumeResult {
    NotFound,
    Consumed(PairingCodeRecord),
    AlreadyUsed(PairingCodeRecord),
    Expired(PairingCodeRecord),
    ClientMismatch(PairingCodeRecord),
}

#[cfg(any(test, feature = "root-test-support"))]
impl Database {
    /// Admitted budget scopes, isolated to this test Database.
    pub fn history_budget_reads_for_test(&self) -> usize {
        self.history_budget_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only access to the underlying connection so tests can assert on
    /// raw storage (e.g. that a plaintext token is never stored as `key_hash`).
    pub fn conn_for_tests(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }
}

#[cfg(test)]
mod db_tests;
#[cfg(test)]
mod job_receipts_tests;
#[cfg(test)]
mod project_reference_tests;
