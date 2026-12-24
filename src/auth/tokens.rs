//! Bearer token verification and token-kind classification.

use std::sync::Arc;

use crate::{Config, Database};
#[cfg(test)]
use salvo::prelude::async_trait;

use super::pat::hash_token;
use super::scopes::SCOPE_ACCOUNT_MANAGE;
use super::{bootstrap_context, AuthContext, AuthError, AuthKind};

// ---------------------------------------------------------------------------
// TokenVerifier — the trait for bearer token verification
// ---------------------------------------------------------------------------

/// A `TokenVerifier` validates a bearer token and returns an [`AuthContext`] on
/// success.
///
/// This trait is the extension point for plugging in alternative verification
/// strategies. The current implementation is [`PatVerifier`].
///
/// ## Design notes
///
/// The trait is `Send + Sync` so it can be stored in shared state (e.g. behind
/// an `Arc`). Implementations receive `&Config` and `Option<&Database>` so they
/// can perform the full validation chain (bootstrap token check, database
/// lookup, etc.) without owning those resources.
#[cfg(test)]
#[async_trait]
pub(crate) trait TokenVerifier: Send + Sync {
    /// Attempt to verify the given bearer token.
    ///
    /// Returns `Ok(Some(AuthContext))` on success, `Ok(None)` when this verifier
    /// does not recognize the token format (allowing a chained verifier to try),
    /// and `Err` for hard failures.
    async fn verify(
        &self,
        config: &Config,
        db: Option<&Arc<Database>>,
        token: &str,
    ) -> Result<Option<AuthContext>, String>;
}

/// PAT / bootstrap verifier — synchronous first step of the bearer chain.
///
/// This verifier handles:
/// 1. Auth-disabled mode (returns bootstrap)
/// 2. Bootstrap token match
/// 3. Database lookup by SHA-256 hash for API keys and account credentials
pub(crate) struct PatVerifier;

#[cfg(test)]
#[async_trait]
impl TokenVerifier for PatVerifier {
    async fn verify(
        &self,
        config: &Config,
        db: Option<&Arc<Database>>,
        token: &str,
    ) -> Result<Option<AuthContext>, String> {
        Self::verify_sync(config, db, token)
    }
}

impl PatVerifier {
    /// Synchronous PAT verifier: the bearer chain runs on the blocking pool
    /// (see `authenticate`), so the database work must not await anything.
    pub(crate) fn verify_sync(
        config: &Config,
        db: Option<&Arc<Database>>,
        token: &str,
    ) -> Result<Option<AuthContext>, String> {
        // Bootstrap token check (constant-time comparison).
        if config.validate_token(token) {
            return Ok(Some(bootstrap_context()));
        }

        // Database lookup.
        let Some(db) = db else {
            return Ok(None);
        };
        let token_hash = hash_token(token);

        // API key lookup (personal API tokens and agent tokens).
        if let Ok(Some(api_key)) = db.get_api_key_by_hash(&token_hash) {
            let user = db
                .get_user_by_id(&api_key.user_id)
                .ok()
                .flatten()
                .ok_or_else(|| "user not found".to_string())?;

            if user.is_disabled() {
                return Err("user is disabled".to_string());
            }

            let now = chrono::Utc::now().timestamp();
            if api_key.is_expired(now) {
                return Err("token expired".to_string());
            }

            if let Err(e) = db.update_api_key_last_used(&api_key.id, now) {
                tracing::warn!("failed to update api key last_used_at: {}", e);
            }

            let auth_kind = if api_key.is_agent_token() {
                AuthKind::AgentToken
            } else {
                AuthKind::ApiToken
            };

            return Ok(Some(AuthContext {
                user_id: Some(user.id.clone()),
                username: Some(user.username.clone()),
                api_key_id: Some(api_key.id.clone()),
                role: Some(user.role.clone()),
                scopes: api_key.scopes_vec(),
                token_kind: Some(api_key.kind().to_string()),
                allowed_client_id: api_key.allowed_client_id.clone(),
                ..AuthContext::new(auth_kind)
            }));
        }

        // Account credential lookup.
        if let Ok(Some(account_credential)) = db.get_account_credential_by_hash(&token_hash) {
            let user = db
                .get_user_by_id(&account_credential.user_id)
                .ok()
                .flatten()
                .ok_or_else(|| "user not found".to_string())?;

            if user.is_disabled() {
                return Err("user is disabled".to_string());
            }

            let now = chrono::Utc::now().timestamp();
            if let Err(e) = db.update_account_credential_last_used(&account_credential.id, now) {
                tracing::warn!("failed to update account credential last_used_at: {}", e);
            }

            return Ok(Some(AuthContext {
                user_id: Some(user.id.clone()),
                username: Some(user.username.clone()),
                role: Some(user.role.clone()),
                scopes: vec![SCOPE_ACCOUNT_MANAGE.to_string()],
                token_kind: Some("account".to_string()),
                ..AuthContext::new(AuthKind::AccountCredential)
            }));
        }

        // Token not recognized by any verifier.
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Verifier chain — shared authentication logic
// ---------------------------------------------------------------------------

/// Run the token through [`PatVerifier`] and return an [`AuthContext`].
///
/// If the verifier returns `Err`, authentication fails immediately (the token
/// was recognized but invalid — e.g. disabled user or expired token). If it
/// returns `Ok(None)`, the token is unknown and the caller should return 401.
///
/// This is the **single** token verification path used by both the HTTP
/// [`crate::auth::AuthMiddleware`] and the non-HTTP
/// [`crate::auth::authenticate_bearer`].
pub(crate) async fn authenticate(
    config: Arc<Config>,
    db: Option<&Arc<Database>>,
    token: &str,
) -> Result<Option<AuthContext>, AuthError> {
    // Token verification is entirely synchronous SQLite work on the shared
    // writer connection. Run it on the blocking pool so a token check never
    // stalls an async worker while that connection is contended. The token is
    // moved into the task and dropped with it — never logged. Every failure,
    // including a lost blocking task, stays a rejection.
    let db = db.cloned();
    let token = token.to_string();
    let outcome =
        tokio::task::spawn_blocking(move || PatVerifier::verify_sync(&config, db.as_ref(), &token))
            .await
            .unwrap_or_else(|error| Err(format!("auth verification task failed: {error}")));
    match outcome {
        Ok(Some(context)) => Ok(Some(context)),
        Ok(None) => Ok(None),
        Err(_) => Err(AuthError::InvalidToken),
    }
}
