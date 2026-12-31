use super::{RecoveryKind, ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use crate::projects::ProjectConfig;
use crate::runner_protocol::{RunnerProjectLineage, RunnerProjectSummary, RunnerView};
use serde_json::{json, Value};

const MODEL_PROJECT_REFERENCE_PREFIX: &str = "~p";
const DEFAULT_HANDSHAKE_MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandshakeRunnerMetadata {
    pub(crate) os: Option<String>,
    pub(crate) arch: Option<String>,
    pub(crate) max_output_bytes: usize,
    pub(crate) host_privacy_tier: Option<zxcz_core::runner_protocol::HostPrivacyTier>,
    pub(crate) git_snapshot_v1: bool,
    pub(crate) internal_posix_script: bool,
    pub(crate) sub_repo_file_read_v1: bool,
    pub(crate) git_read_native_v1: bool,
    pub(crate) managed_worktree: bool,
    pub(crate) managed_worktree_remove: bool,
    pub(crate) remote_checkpoints_v1: bool,
}

fn os_from_target_triple(target: &str) -> Option<&'static str> {
    let lower = target.to_ascii_lowercase();
    if lower.contains("darwin") || lower.contains("macos") {
        Some("macos")
    } else if lower.contains("linux") {
        Some("linux")
    } else if lower.contains("windows") {
        Some("windows")
    } else if lower.contains("freebsd") {
        Some("freebsd")
    } else if lower.contains("openbsd") {
        Some("openbsd")
    } else if lower.contains("netbsd") {
        Some("netbsd")
    } else {
        None
    }
}

fn arch_from_target_triple(target: &str) -> Option<String> {
    let prefix = target.split('-').next()?.trim();
    (!prefix.is_empty()).then(|| prefix.to_string())
}

impl ToolRuntime {
    /// Strictly read-only, non-probing Runner metadata lookup for `zxcz-v1`
    /// `initialize` / `server/discover`. Never triggers Runner I/O or clones
    /// the full project inventory; falls back to `None` (server metadata) on
    /// any unauthorized, offline, unknown, disabled, or deferred-unverified root.
    pub(crate) async fn resolve_handshake_runner_metadata(
        &self,
        default_project: Option<&str>,
        auth: Option<&AuthContext>,
    ) -> Option<HandshakeRunnerMetadata> {
        let raw = default_project?.trim();
        if raw.is_empty() {
            return None;
        }
        let (canonical_project_id, expected_root_fingerprint) =
            if let Some(reference_index) = project_reference_index(raw) {
                let reference_index = reference_index.ok()?;
                let reference = self.lookup_project_reference(reference_index, auth)?;
                (
                    reference.canonical_project_id,
                    Some(reference.root_fingerprint),
                )
            } else {
                (raw.to_string(), None)
            };
        let rest = canonical_project_id.strip_prefix("agent:")?;
        let (client_id, project_id) = rest.split_once(':')?;
        if client_id.is_empty() || project_id.is_empty() || project_id.contains(':') {
            return None;
        }
        let access = crate::runner_http::runner_access_from_auth(auth);
        let metadata = self
            .runner_registry
            .get_handshake_project_metadata_for_auth(
                client_id,
                project_id,
                expected_root_fingerprint.as_deref(),
                access.as_ref(),
            )
            .await?;
        let build = metadata.build.as_ref();
        let os = build
            .and_then(|b| b.target.as_deref())
            .and_then(os_from_target_triple)
            .map(str::to_string);
        let arch = build.and_then(|b| {
            b.architecture
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .or_else(|| b.target.as_deref().and_then(arch_from_target_triple))
        });
        Some(HandshakeRunnerMetadata {
            os,
            arch,
            max_output_bytes: metadata
                .max_output_bytes
                .unwrap_or(DEFAULT_HANDSHAKE_MAX_OUTPUT_BYTES),
            host_privacy_tier: metadata.host_privacy_tier,
            git_snapshot_v1: metadata.git_snapshot_v1,
            internal_posix_script: metadata.internal_posix_script,
            sub_repo_file_read_v1: metadata.sub_repo_file_read_v1,
            git_read_native_v1: metadata.git_read_native_v1,
            managed_worktree: metadata.managed_worktree,
            managed_worktree_remove: metadata.managed_worktree_remove,
            remote_checkpoints_v1: metadata.remote_checkpoints_v1,
        })
    }
}

/// Derive the Runner-local project id from a server-resolved runtime id.
/// Never derived from model-supplied free-form ids.
pub(crate) fn runner_local_project_id(resolved_id: &str) -> Option<&str> {
    let rest = resolved_id.strip_prefix("agent:")?;
    let (_client, project_id) = rest.split_once(':')?;
    if project_id.is_empty() {
        None
    } else {
        Some(project_id)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ProjectResolverCandidate {
    pub(crate) id: String,
    pub(crate) client_id: String,
    pub(crate) agent_project_id: String,
    pub(crate) name: Option<String>,
    pub(crate) path: String,
    pub(crate) allow_patch: bool,
    pub(crate) root_probe_deferred: bool,
    pub(crate) root_fingerprint: Option<String>,
    pub(crate) registration_incarnation: Option<String>,
    pub(crate) runner_instance_id: String,
    pub(crate) lineage: Option<RunnerProjectLineage>,
    pub(crate) connected: bool,
    pub(crate) status: String,
    pub(crate) last_seen: i64,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProjectKnowledgeUnavailableReason {
    RunnerUnavailable,
    InventoryIncomplete,
    SourceUnavailable,
    SourceIdentityUnavailable,
    Unauthorized,
}

#[cfg(test)]
impl ProjectKnowledgeUnavailableReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::RunnerUnavailable => "runner_unavailable",
            Self::InventoryIncomplete => "inventory_incomplete",
            Self::SourceUnavailable => "source_unavailable",
            Self::SourceIdentityUnavailable => "source_identity_unavailable",
            Self::Unauthorized => "unauthorized",
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct AuthorizedProjectKnowledgeSource {
    pub(crate) source: ResolvedProject,
    pub(crate) base_sha: String,
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) enum ProjectKnowledgeSourceResolution {
    NotAssociated,
    Available(AuthorizedProjectKnowledgeSource),
    Unavailable(ProjectKnowledgeUnavailableReason),
    Stale,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedProject {
    #[allow(dead_code)]
    pub(crate) input: String,
    pub(crate) resolved_id: String,
    pub(crate) config: ProjectConfig,
    /// Inventory defers this root, even after an earlier request observed it.
    pub(crate) root_probe_deferred: bool,
    /// Root identity from the same Runner project-inventory snapshot that
    /// produced this resolution. It is descriptive only and never authorizes
    /// access by itself.
    pub(crate) root_fingerprint: Option<String>,
    pub(crate) registration_incarnation: Option<String>,
    pub(crate) runner_instance_id: String,
    pub(crate) runner_connected: bool,
    /// Descriptive Runner-owned lineage only. It never changes execution cwd,
    /// ProjectConfig, Session authority, Plugin placement, or tool permission.
    #[allow(dead_code)]
    pub(crate) knowledge_association: Option<RunnerProjectLineage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProjectResolverErrorKind {
    UnknownProject,
    AmbiguousProject,
    IdentityUnavailable,
}

impl ProjectResolverErrorKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::UnknownProject => "unknown_project",
            Self::AmbiguousProject => "ambiguous_project",
            Self::IdentityUnavailable => "project_root_unverified",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ProjectResolverError {
    pub(crate) kind: ProjectResolverErrorKind,
    pub(crate) project: String,
    pub(crate) candidates: Vec<ProjectResolverCandidate>,
}

const PROJECT_ERROR_CANDIDATE_LIMIT: usize = 5;
const PROJECT_ERROR_INPUT_CHARS: usize = 200;
const PROJECT_ERROR_LABEL_CHARS: usize = 128;
const PROJECT_SIMILARITY_CHARS: usize = 64;

fn bounded_project_text(value: &str, max_chars: usize) -> (String, bool) {
    let mut chars = value.chars();
    let text = chars.by_ref().take(max_chars).collect();
    (text, chars.next().is_some())
}

/// A thresholded, diagonal-band edit distance; arbitrary paths/names never
/// cause an unbounded all-pairs string-distance calculation.
fn project_edit_distance(left: &[char], right: &[char]) -> usize {
    const MAX: usize = 2;
    if left.len().abs_diff(right.len()) > MAX {
        return MAX + 1;
    }
    let mut previous = [MAX + 1; PROJECT_SIMILARITY_CHARS + 1];
    for (index, value) in previous
        .iter_mut()
        .enumerate()
        .take(right.len().min(MAX) + 1)
    {
        *value = index;
    }
    for (index, left_char) in left.iter().enumerate() {
        let row = index + 1;
        let mut current = [MAX + 1; PROJECT_SIMILARITY_CHARS + 1];
        current[0] = row.min(MAX + 1);
        let mut minimum = current[0];
        for column in row.saturating_sub(MAX).max(1)..=(row + MAX).min(right.len()) {
            current[column] = (previous[column] + 1)
                .min(current[column - 1] + 1)
                .min(previous[column - 1] + usize::from(*left_char != right[column - 1]));
            minimum = minimum.min(current[column]);
        }
        if minimum > MAX {
            return MAX + 1;
        }
        previous = current;
    }
    previous[right.len()]
}

fn project_candidate_relevance(input: &str, candidate: &ProjectResolverCandidate) -> (u8, usize) {
    let input = input.rsplit(':').next().unwrap_or(input).trim();
    if input.is_empty() {
        return (5, 0);
    }
    let query = input
        .chars()
        .take(PROJECT_SIMILARITY_CHARS)
        .flat_map(char::to_lowercase)
        .take(PROJECT_SIMILARITY_CHARS)
        .collect::<String>();
    let query_chars = query.chars().collect::<Vec<_>>();
    [
        Some(candidate.agent_project_id.as_str()),
        candidate.name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter(|field| !field.is_empty())
    .map(|field| {
        if field.len() <= PROJECT_SIMILARITY_CHARS * 4
            && input.len() <= PROJECT_SIMILARITY_CHARS * 4
            && field == input
        {
            return (0, 0);
        }
        let value = field
            .chars()
            .take(PROJECT_SIMILARITY_CHARS)
            .flat_map(char::to_lowercase)
            .take(PROJECT_SIMILARITY_CHARS)
            .collect::<String>();
        if value == query {
            return (1, 0);
        }
        if value.starts_with(&query) || query.starts_with(&value) {
            return (2, 0);
        }
        if value.contains(&query) {
            return (3, 0);
        }
        let distance = project_edit_distance(&query_chars, &value.chars().collect::<Vec<_>>());
        if distance <= 2 {
            (4, distance)
        } else {
            (5, 0)
        }
    })
    .min()
    .unwrap_or((5, 0))
}

impl ProjectResolverError {
    fn candidate_payload(candidate: &ProjectResolverCandidate) -> Value {
        let name = candidate
            .name
            .as_deref()
            .map(|name| bounded_project_text(name, PROJECT_ERROR_LABEL_CHARS));
        let mut value = json!({
            "id": candidate.id,
            "client_id": candidate.client_id,
            "connected": candidate.connected,
            "status": bounded_project_text(&candidate.status, 32).0,
        });
        if let Some((name, truncated)) = name {
            value["name"] = json!(name);
            if truncated {
                value["name_truncated"] = json!(true);
            }
        }
        value
    }

    fn to_output(&self) -> Value {
        let (project, truncated) = bounded_project_text(&self.project, PROJECT_ERROR_INPUT_CHARS);
        // Retain only five ranked references during selection. Identity fields
        // are never shortened into a different, apparently executable selector.
        let mut best = Vec::with_capacity(PROJECT_ERROR_CANDIDATE_LIMIT + 1);
        for candidate in &self.candidates {
            if candidate.id.len() > 512
                || candidate.client_id.len() > 128
                || candidate.id.chars().any(char::is_control)
                || candidate.client_id.chars().any(char::is_control)
            {
                continue;
            }
            let rank = project_candidate_relevance(&project, candidate);
            best.push((rank, candidate));
            best.sort_by(|(left_rank, left), (right_rank, right)| {
                left_rank
                    .cmp(right_rank)
                    .then_with(|| right.connected.cmp(&left.connected))
                    .then_with(|| left.id.cmp(&right.id))
            });
            best.truncate(PROJECT_ERROR_CANDIDATE_LIMIT);
        }
        let candidates = best
            .iter()
            .map(|(_, candidate)| Self::candidate_payload(candidate))
            .collect::<Vec<_>>();
        let query = project.rsplit(':').next().unwrap_or(&project).trim();
        let (query, _) = bounded_project_text(query, PROJECT_ERROR_LABEL_CHARS);
        let mut arguments = json!({"limit": 30});
        if !project.starts_with(MODEL_PROJECT_REFERENCE_PREFIX)
            && !query.is_empty()
            && !query.chars().any(char::is_control)
        {
            arguments["query"] = json!(query);
        }
        let mut output = json!({
            "error_kind": self.kind.as_str(),
            "project": project,
            "hint": "Call list_projects with the suggested filters; select an exact id or project_ref. Suggestions never select an execution target.",
            "candidates": candidates,
            "candidate_count": self.candidates.len(),
            "candidates_truncated": candidates.len() < self.candidates.len(),
            "suggested_call": super::SuggestedToolCall::fallback_recovery("list_projects", arguments).to_value(),
        });
        if truncated {
            output["project_truncated"] = json!(true);
        }
        output
    }

    pub(crate) fn to_message(&self) -> String {
        let (project, _) = bounded_project_text(&self.project, PROJECT_ERROR_INPUT_CHARS);
        format!(
            "{} {}. Use list_projects to select an exact id or project_ref.",
            self.kind.as_str(),
            json!(project)
        )
    }

    pub(crate) fn into_tool_result(self) -> ToolResult {
        ToolResult::err_with_output(self.to_message(), self.to_output())
            .with_recovery(RecoveryKind::FixInput)
    }
}

impl std::fmt::Display for ProjectResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_message())
    }
}

impl From<ProjectResolverError> for String {
    fn from(value: ProjectResolverError) -> Self {
        value.to_message()
    }
}

pub(crate) fn runner_project_runtime_id(client_id: &str, project_id: &str) -> String {
    format!("agent:{}:{}", client_id, project_id)
}

fn project_reference_index(raw: &str) -> Option<Result<u64, ()>> {
    let digits = raw.strip_prefix(MODEL_PROJECT_REFERENCE_PREFIX)?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return Some(Err(()));
    }
    Some(
        digits
            .parse::<u64>()
            .ok()
            .filter(|index| *index > 0)
            .ok_or(()),
    )
}

fn format_project_reference(ref_index: u64) -> String {
    format!("{MODEL_PROJECT_REFERENCE_PREFIX}{ref_index}")
}

fn project_reference_principal_key(auth: Option<&AuthContext>) -> Option<String> {
    super::project_reference_principal_fingerprint(auth).ok()
}

impl ToolRuntime {
    pub(crate) fn project_reference_for_identity(
        &self,
        canonical_project_id: &str,
        root_fingerprint: Option<&str>,
        auth: Option<&AuthContext>,
    ) -> Option<String> {
        let db = self.project_reference_db.as_ref()?;
        let principal_key = project_reference_principal_key(auth)?;
        let root_fingerprint = root_fingerprint?;
        let record = db
            .get_or_create_project_reference(
                &principal_key,
                canonical_project_id,
                root_fingerprint,
                chrono::Utc::now().timestamp(),
            )
            .ok()?;
        Some(format_project_reference(record.ref_index))
    }

    #[cfg(test)]
    pub(crate) fn project_reference_for_resolved(
        &self,
        project: &ResolvedProject,
        auth: Option<&AuthContext>,
    ) -> Option<String> {
        self.project_reference_for_identity(
            &project.resolved_id,
            project.root_fingerprint.as_deref(),
            auth,
        )
    }

    fn lookup_project_reference(
        &self,
        ref_index: u64,
        auth: Option<&AuthContext>,
    ) -> Option<crate::db::ProjectReferenceRecord> {
        let db = self.project_reference_db.as_ref()?;
        let principal_key = project_reference_principal_key(auth)?;
        db.lookup_project_reference(&principal_key, ref_index)
            .ok()
            .flatten()
    }

    fn project_candidate_from_view(
        client: &RunnerView,
        project: &RunnerProjectSummary,
    ) -> ProjectResolverCandidate {
        ProjectResolverCandidate {
            id: runner_project_runtime_id(&client.client_id, &project.id),
            client_id: client.client_id.clone(),
            agent_project_id: project.id.clone(),
            name: project.name.clone(),
            path: project.path.clone(),
            allow_patch: project.allow_patch,
            root_probe_deferred: project.deferred_root_path.is_some(),
            root_fingerprint: project.root_fingerprint.clone(),
            // Keep the registration identity from the last complete inventory
            // across a disconnect. An incomplete inventory proves no binding.
            registration_incarnation: project.registration_incarnation.clone().filter(|_| {
                client
                    .project_inventory
                    .as_ref()
                    .is_some_and(|i| i.sync_state == "complete")
            }),
            runner_instance_id: client.runner_instance_id.clone(),
            lineage: project.lineage.clone(),
            connected: client.connected,
            status: client.status.clone(),
            last_seen: client.last_seen,
        }
    }

    fn project_config_from_candidate(candidate: &ProjectResolverCandidate) -> ProjectConfig {
        ProjectConfig {
            path: candidate.path.clone(),
            client_id: candidate.client_id.clone(),
            allow_patch: candidate.allow_patch,
        }
    }

    fn resolved_from_candidate(
        input: &str,
        candidate: &ProjectResolverCandidate,
    ) -> ResolvedProject {
        ResolvedProject {
            input: input.to_string(),
            resolved_id: candidate.id.clone(),
            config: Self::project_config_from_candidate(candidate),
            root_probe_deferred: candidate.root_probe_deferred,
            root_fingerprint: candidate.root_fingerprint.clone(),
            registration_incarnation: candidate.registration_incarnation.clone(),
            runner_instance_id: candidate.runner_instance_id.clone(),
            runner_connected: candidate.connected,
            knowledge_association: candidate.lineage.clone(),
        }
    }

    fn sort_resolver_candidates(candidates: &mut [ProjectResolverCandidate]) {
        candidates.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then_with(|| a.status.cmp(&b.status))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    async fn agent_project_candidates_for_auth(
        &self,
        auth: Option<&AuthContext>,
    ) -> Vec<ProjectResolverCandidate> {
        let mut candidates = Vec::new();
        let access = crate::runner_http::runner_access_from_auth(auth);
        for client in self
            .runner_registry
            .list_runners_for_auth(access.as_ref())
            .await
        {
            for project in client.projects.iter().filter(|project| !project.disabled) {
                candidates.push(Self::project_candidate_from_view(&client, project));
            }
        }
        Self::sort_resolver_candidates(&mut candidates);
        candidates
    }

    /// Targeted identity observation. Passive inventory never calls this.
    /// The Runner re-reads the exact registry revision before opening the share;
    /// the Server does not synthesize a canonical fingerprint from its spelling.
    pub(crate) async fn observe_deferred_project_root(
        &self,
        client_id: &str,
        instance: &str,
        project: &RunnerProjectSummary,
        auth: Option<&AuthContext>,
    ) -> Result<(String, String), String> {
        let revision = project
            .revision
            .as_deref()
            .ok_or("missing Project revision")?;
        let incarnation = project
            .registration_incarnation
            .as_deref()
            .ok_or("missing Project incarnation")?;
        let access = crate::runner_http::runner_access_from_auth(auth);
        if access.is_some() {
            self.runner_registry
                .assert_runner_access(access.as_ref(), client_id)
                .await?;
        }
        let (request, response) = self
            .runner_registry
            .enqueue_project_identity_probe(client_id, instance, project, access.as_ref())
            .await?;
        let result = match tokio::time::timeout(std::time::Duration::from_secs(32), response).await
        {
            Ok(Ok(result)) => result,
            _ => {
                self.runner_registry
                    .cancel_request_dispatch_state(&request)
                    .await;
                return Err("Project root observation unavailable".into());
            }
        };
        if result.exit_code != Some(0) || result.error.is_some() {
            return Err("Project root observation rejected".into());
        }
        let value: Value =
            serde_json::from_str(result.stdout.as_deref().ok_or("missing observation")?)
                .map_err(|_| "invalid Project root observation")?;
        if value["agent_project_id"].as_str() != Some(&project.id)
            || value["revision"].as_str() != Some(revision)
            || value["registration_incarnation"].as_str() != Some(incarnation)
            || value["outcome"].as_str() != Some("observed")
            || value["changed"].as_bool() != Some(false)
        {
            return Err("Project root observation identity changed".into());
        }
        let path = value["path"].as_str().ok_or("missing observed path")?;
        let fingerprint = value["root_fingerprint"]
            .as_str()
            .ok_or("missing observed root")?;
        self.runner_registry
            .record_deferred_project_root(
                access.as_ref(),
                client_id,
                instance,
                &project.id,
                project
                    .deferred_root_path
                    .as_deref()
                    .ok_or("missing deferred path")?,
                revision,
                incarnation,
                fingerprint,
                path,
            )
            .await?;
        Ok((path.to_owned(), fingerprint.to_owned()))
    }

    pub(in crate::tool_runtime) async fn complete_deferred_project_root_for_auth(
        &self,
        mut resolved: ResolvedProject,
        reference_root: Option<String>,
        auth: Option<&AuthContext>,
    ) -> Result<ResolvedProject, ProjectResolverError> {
        if !resolved.root_probe_deferred {
            return Ok(resolved);
        }
        let project_input = resolved.input.clone();
        let unavailable = || ProjectResolverError {
            kind: ProjectResolverErrorKind::IdentityUnavailable,
            project: project_input.clone(),
            candidates: Vec::new(),
        };
        if !resolved.runner_connected {
            return Err(unavailable());
        }
        let access = crate::runner_http::runner_access_from_auth(auth);
        let view = self
            .runner_registry
            .get_runner_view_for_auth(&resolved.config.client_id, access.as_ref())
            .await
            .ok_or_else(unavailable)?;
        if view.runner_instance_id != resolved.runner_instance_id {
            return Err(unavailable());
        }
        let id = resolved
            .resolved_id
            .strip_prefix(&format!("agent:{}:", view.client_id))
            .ok_or_else(unavailable)?;
        let row = view
            .projects
            .iter()
            .find(|row| {
                row.id == id
                    && !row.disabled
                    && row.deferred_root_path.is_some()
                    && row.path == resolved.config.path
                    && row.registration_incarnation == resolved.registration_incarnation
            })
            .ok_or_else(unavailable)?;
        let (path, fingerprint) = self
            .observe_deferred_project_root(&view.client_id, &view.runner_instance_id, row, auth)
            .await
            .map_err(|_| unavailable())?;
        if reference_root.is_some_and(|root| root != fingerprint) {
            return Err(unavailable());
        }
        resolved.config.path = path;
        resolved.root_fingerprint = Some(fingerprint);
        Ok(resolved)
    }

    pub(crate) async fn resolve_project_input_for_auth(
        &self,
        project: &str,
        auth: Option<&AuthContext>,
    ) -> Result<ResolvedProject, ProjectResolverError> {
        let (resolved, reference_root) = self.select_project_for_auth(project, auth).await?;
        self.complete_deferred_project_root_for_auth(resolved, reference_root, auth)
            .await
    }

    // The optional root belongs to the principal's durable Ref. It is a pin to
    // compare with live evidence or stored Session history, never live evidence itself.
    pub(in crate::tool_runtime) async fn select_project_for_auth(
        &self,
        project: &str,
        auth: Option<&AuthContext>,
    ) -> Result<(ResolvedProject, Option<String>), ProjectResolverError> {
        let raw = project.trim();
        if raw.is_empty() {
            return Err(ProjectResolverError {
                kind: ProjectResolverErrorKind::UnknownProject,
                project: project.to_string(),
                candidates: self.agent_project_candidates_for_auth(auth).await,
            });
        }

        let all_candidates = self.agent_project_candidates_for_auth(auth).await;

        if let Some(reference_index) = project_reference_index(raw) {
            let reference_index = match reference_index {
                Ok(reference_index) => reference_index,
                Err(()) => {
                    return Err(ProjectResolverError {
                        kind: ProjectResolverErrorKind::UnknownProject,
                        project: raw.to_string(),
                        candidates: all_candidates,
                    });
                }
            };
            let Some(reference) = self.lookup_project_reference(reference_index, auth) else {
                return Err(ProjectResolverError {
                    kind: ProjectResolverErrorKind::UnknownProject,
                    project: raw.to_string(),
                    candidates: all_candidates,
                });
            };
            if let Some(candidate) = all_candidates.iter().find(|candidate| {
                candidate.id == reference.canonical_project_id
                    && match candidate.root_fingerprint.as_deref() {
                        Some(root) => root == reference.root_fingerprint,
                        None => {
                            candidate.root_probe_deferred
                                && candidate.registration_incarnation.is_some()
                        }
                    }
            }) {
                return Ok((
                    Self::resolved_from_candidate(project, candidate),
                    Some(reference.root_fingerprint),
                ));
            }
            return Err(ProjectResolverError {
                kind: ProjectResolverErrorKind::UnknownProject,
                project: raw.to_string(),
                candidates: all_candidates,
            });
        }

        if raw.starts_with("agent:") {
            let Some(rest) = raw.strip_prefix("agent:") else {
                unreachable!();
            };
            let Some((client_id, agent_project_id)) = rest.split_once(':') else {
                return Err(ProjectResolverError {
                    kind: ProjectResolverErrorKind::UnknownProject,
                    project: raw.to_string(),
                    candidates: all_candidates,
                });
            };
            if client_id.trim().is_empty() || agent_project_id.trim().is_empty() {
                return Err(ProjectResolverError {
                    kind: ProjectResolverErrorKind::UnknownProject,
                    project: raw.to_string(),
                    candidates: all_candidates,
                });
            }
            if let Some(candidate) = all_candidates.iter().find(|candidate| candidate.id == raw) {
                return Ok((Self::resolved_from_candidate(project, candidate), None));
            }
            let mut same_client: Vec<ProjectResolverCandidate> = all_candidates
                .iter()
                .filter(|candidate| candidate.client_id == client_id)
                .cloned()
                .collect();
            Self::sort_resolver_candidates(&mut same_client);
            return Err(ProjectResolverError {
                kind: ProjectResolverErrorKind::UnknownProject,
                project: raw.to_string(),
                candidates: same_client,
            });
        }

        if let Some((client_id, agent_project_id)) = raw.split_once(':') {
            if !client_id.trim().is_empty() && !agent_project_id.trim().is_empty() {
                let mut matches: Vec<ProjectResolverCandidate> = all_candidates
                    .iter()
                    .filter(|candidate| {
                        candidate.client_id == client_id
                            && candidate.agent_project_id == agent_project_id
                    })
                    .cloned()
                    .collect();
                Self::sort_resolver_candidates(&mut matches);
                match matches.len() {
                    1 => {
                        let candidate = matches.remove(0);
                        return Ok((Self::resolved_from_candidate(project, &candidate), None));
                    }
                    0 => {
                        let mut same_client: Vec<ProjectResolverCandidate> = all_candidates
                            .iter()
                            .filter(|candidate| candidate.client_id == client_id)
                            .cloned()
                            .collect();
                        Self::sort_resolver_candidates(&mut same_client);
                        return Err(ProjectResolverError {
                            kind: ProjectResolverErrorKind::UnknownProject,
                            project: raw.to_string(),
                            candidates: same_client,
                        });
                    }
                    _ => {
                        return Err(ProjectResolverError {
                            kind: ProjectResolverErrorKind::AmbiguousProject,
                            project: raw.to_string(),
                            candidates: matches,
                        });
                    }
                }
            }
        }

        let mut short_id_matches: Vec<ProjectResolverCandidate> = all_candidates
            .iter()
            .filter(|candidate| candidate.agent_project_id == raw)
            .cloned()
            .collect();
        Self::sort_resolver_candidates(&mut short_id_matches);
        match short_id_matches.len() {
            1 => {
                let candidate = short_id_matches.remove(0);
                return Ok((Self::resolved_from_candidate(project, &candidate), None));
            }
            n if n > 1 => {
                return Err(ProjectResolverError {
                    kind: ProjectResolverErrorKind::AmbiguousProject,
                    project: raw.to_string(),
                    candidates: short_id_matches,
                });
            }
            _ => {}
        }

        let mut name_matches: Vec<ProjectResolverCandidate> = all_candidates
            .iter()
            .filter(|candidate| candidate.name.as_deref() == Some(raw))
            .cloned()
            .collect();
        Self::sort_resolver_candidates(&mut name_matches);
        match name_matches.len() {
            1 => {
                let candidate = name_matches.remove(0);
                Ok((Self::resolved_from_candidate(project, &candidate), None))
            }
            n if n > 1 => Err(ProjectResolverError {
                kind: ProjectResolverErrorKind::AmbiguousProject,
                project: raw.to_string(),
                candidates: name_matches,
            }),
            _ => Err(ProjectResolverError {
                kind: ProjectResolverErrorKind::UnknownProject,
                project: raw.to_string(),
                candidates: all_candidates,
            }),
        }
    }

    /// Re-observe and reauthorize a managed-worktree repository knowledge source.
    /// Association identity is descriptive only; every call consults the current
    /// exact Runner inventory and ordinary Project authorization again.
    #[cfg(test)]
    pub(crate) async fn resolve_project_knowledge_source_for_auth(
        &self,
        target: &ResolvedProject,
        auth: Option<&AuthContext>,
    ) -> ProjectKnowledgeSourceResolution {
        let Some(RunnerProjectLineage::ManagedWorktreeSource {
            source_project_id,
            source_root_fingerprint,
            base_sha,
        }) = target.knowledge_association.as_ref()
        else {
            return ProjectKnowledgeSourceResolution::NotAssociated;
        };

        let access = crate::runner_http::runner_access_from_auth(auth);
        let Some(runner) = self
            .runner_registry
            .get_runner_view_for_auth(&target.config.client_id, access.as_ref())
            .await
        else {
            return ProjectKnowledgeSourceResolution::Unavailable(
                ProjectKnowledgeUnavailableReason::Unauthorized,
            );
        };
        if !runner.connected {
            return ProjectKnowledgeSourceResolution::Unavailable(
                ProjectKnowledgeUnavailableReason::RunnerUnavailable,
            );
        }
        if runner
            .project_inventory
            .as_ref()
            .is_none_or(|status| status.sync_state != "complete")
        {
            return ProjectKnowledgeSourceResolution::Unavailable(
                ProjectKnowledgeUnavailableReason::InventoryIncomplete,
            );
        }
        let Some(source_summary) = runner
            .projects
            .iter()
            .find(|project| project.id == *source_project_id && !project.disabled)
        else {
            return ProjectKnowledgeSourceResolution::Unavailable(
                ProjectKnowledgeUnavailableReason::SourceUnavailable,
            );
        };
        let Some(current_root_fingerprint) = source_summary.root_fingerprint.as_deref() else {
            return ProjectKnowledgeSourceResolution::Unavailable(
                ProjectKnowledgeUnavailableReason::SourceIdentityUnavailable,
            );
        };
        if current_root_fingerprint != source_root_fingerprint {
            return ProjectKnowledgeSourceResolution::Stale;
        }

        let source_runtime_id =
            runner_project_runtime_id(&target.config.client_id, source_project_id);
        let Ok(source) = self
            .resolve_project_input_for_auth(&source_runtime_id, auth)
            .await
        else {
            return ProjectKnowledgeSourceResolution::Unavailable(
                ProjectKnowledgeUnavailableReason::Unauthorized,
            );
        };
        if source.config.client_id != target.config.client_id
            || source.resolved_id != source_runtime_id
        {
            return ProjectKnowledgeSourceResolution::Stale;
        }
        // The initial Runner view and canonical Project resolution are two
        // observations. Re-pin the final resolved source to the persisted root
        // identity so a same-id re-registration between those observations
        // cannot silently retarget knowledge reads.
        match source.root_fingerprint.as_deref() {
            None => {
                return ProjectKnowledgeSourceResolution::Unavailable(
                    ProjectKnowledgeUnavailableReason::SourceIdentityUnavailable,
                );
            }
            Some(current) if current != source_root_fingerprint => {
                return ProjectKnowledgeSourceResolution::Stale;
            }
            Some(_) => {}
        }
        ProjectKnowledgeSourceResolution::Available(AuthorizedProjectKnowledgeSource {
            source,
            base_sha: base_sha.clone(),
        })
    }

    #[cfg(test)]
    pub(crate) async fn project_knowledge_association_diagnostic(
        &self,
        target: &ResolvedProject,
        auth: Option<&AuthContext>,
    ) -> Option<Value> {
        if target.knowledge_association.is_none() {
            return None;
        }
        let projection = match self
            .resolve_project_knowledge_source_for_auth(target, auth)
            .await
        {
            ProjectKnowledgeSourceResolution::NotAssociated => return None,
            ProjectKnowledgeSourceResolution::Available(available) => json!({
                "kind": "managed_worktree_source",
                "status": "available",
                "source_project": available.source.resolved_id,
                "base_sha": available.base_sha,
                "read_through": false,
            }),
            ProjectKnowledgeSourceResolution::Stale => json!({
                "kind": "managed_worktree_source",
                "status": "stale",
                "read_through": false,
            }),
            ProjectKnowledgeSourceResolution::Unavailable(reason) => {
                tracing::debug!(
                    target: "zxcz_server::project_knowledge",
                    reason = reason.as_str(),
                    "repository knowledge association unavailable"
                );
                json!({
                    "kind": "managed_worktree_source",
                    "status": "unavailable",
                    "read_through": false,
                })
            }
        };
        Some(projection)
    }

    pub(crate) async fn resolve_project_input(
        &self,
        project: &str,
    ) -> Result<ResolvedProject, ProjectResolverError> {
        self.resolve_project_input_for_auth(project, None).await
    }

    pub(crate) async fn resolve_project(
        &self,
        project: &str,
    ) -> Result<ProjectConfig, ProjectResolverError> {
        self.resolve_project_input(project)
            .await
            .map(|resolved| resolved.config)
    }

    pub(crate) async fn resolve_project_for_auth(
        &self,
        project: &str,
        auth: Option<&AuthContext>,
    ) -> Result<ProjectConfig, ProjectResolverError> {
        self.resolve_project_input_for_auth(project, auth)
            .await
            .map(|resolved| resolved.config)
    }
}
