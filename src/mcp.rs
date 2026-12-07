//! Official `rmcp` Streamable HTTP MCP server exposing the 6 note/Git tools.

use std::future::Future;
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, ServerHandler, tool, tool_router};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::AppError;
use crate::git_ops::NotesRepository;

const DEFAULT_HISTORY_LIMIT: i64 = 10;

const fn default_history_limit() -> i64 {
    DEFAULT_HISTORY_LIMIT
}

fn deserialize_nullable_limit<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or(DEFAULT_HISTORY_LIMIT))
}

fn optional_message_schema(_gen: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "description": "Optional Git commit message."
    })
}

fn limit_schema(_gen: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "integer",
        "description": "Maximum number of recent commits to return (1..=50, default 10).",
        "minimum": 1,
        "maximum": 50,
        "default": 10
    })
}

/// Strip draft-specific `$schema` and invalid `null` defaults from generated tool
/// schemas so strict MCP clients (e.g. Gemini) accept every tool declaration.
fn normalize_tool_schema(schema: &JsonObject) -> Arc<JsonObject> {
    let mut cleaned = schema.clone();
    cleaned.remove("$schema");
    if let Some(Value::Object(props)) = cleaned.get_mut("properties") {
        for prop in props.values_mut() {
            if let Some(obj) = prop.as_object_mut()
                && obj.get("default") == Some(&Value::Null)
            {
                obj.remove("default");
            }
        }
    }
    Arc::new(cleaned)
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ReadNoteParams {
    /// Relative path to the Markdown note (e.g. `notes/welcome.md`).
    path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct WriteNoteParams {
    /// Relative path to the Markdown note (e.g. `notes/topic.md`).
    path: String,
    /// Full Markdown content to write.
    content: String,
    /// Optional Git commit message.
    #[serde(default)]
    #[schemars(schema_with = "optional_message_schema")]
    message: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DeleteNoteParams {
    /// Relative path to the Markdown note to delete.
    path: String,
    /// Optional Git commit message.
    #[serde(default)]
    #[schemars(schema_with = "optional_message_schema")]
    message: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GitHistoryParams {
    /// Maximum number of recent commits to return (1..=50, default 10).
    #[serde(
        default = "default_history_limit",
        deserialize_with = "deserialize_nullable_limit"
    )]
    #[schemars(schema_with = "limit_schema")]
    limit: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct RollbackCommitParams {
    /// Abbreviated or full Git commit hash to revert.
    commit_hash: String,
}

/// MCP server handler backed by [`NotesRepository`].
#[derive(Debug, Clone)]
pub struct SphinxNotesMcp {
    repo: NotesRepository,
    tool_router: ToolRouter<Self>,
}

fn tool_error(tool: &str, err: &AppError) -> CallToolResult {
    tracing::warn!(tool, error = %err, "MCP tool returned error");
    CallToolResult::error(vec![ContentBlock::text(err.to_string())])
}

#[tool_router]
impl SphinxNotesMcp {
    /// Create a new MCP handler bound to `repo`.
    #[must_use]
    pub fn new(repo: NotesRepository) -> Self {
        let mut tool_router = Self::tool_router();
        for route in tool_router.map.values_mut() {
            route.attr.input_schema = normalize_tool_schema(&route.attr.input_schema);
        }
        Self { repo, tool_router }
    }

    #[tool(description = "List all Markdown notes in the repository.")]
    fn list_notes(&self) -> Result<CallToolResult, ErrorData> {
        match self.repo.list_notes() {
            Ok(notes) => {
                tracing::info!(tool = "list_notes", count = notes.len(), "MCP tool ok");
                match serde_json::to_string(&notes) {
                    Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                    Err(err) => Err(ErrorData::internal_error(
                        format!("Serialization error: {err}"),
                        None,
                    )),
                }
            }
            Err(err) => Ok(tool_error("list_notes", &err)),
        }
    }

    #[tool(description = "Read a Markdown note by relative path.")]
    fn read_note(&self, Parameters(params): Parameters<ReadNoteParams>) -> CallToolResult {
        match self.repo.read_note(&params.path) {
            Ok((rel, content)) => {
                tracing::info!(
                    tool = "read_note",
                    path = %rel,
                    bytes = content.len(),
                    "MCP tool ok"
                );
                CallToolResult::success(vec![ContentBlock::text(content)])
            }
            Err(err) => tool_error("read_note", &err),
        }
    }

    #[tool(description = "Create or update a Markdown note and commit the change to Git.")]
    async fn write_note(
        &self,
        Parameters(params): Parameters<WriteNoteParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let message = params.message.as_deref().filter(|s| !s.trim().is_empty());
        match self
            .repo
            .write_note(&params.path, &params.content, message)
            .await
        {
            Ok(res) => {
                tracing::info!(
                    tool = "write_note",
                    path = %res.path,
                    commit = %res.commit,
                    "MCP tool ok"
                );
                match serde_json::to_string(&res) {
                    Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                    Err(err) => Err(ErrorData::internal_error(
                        format!("Serialization error: {err}"),
                        None,
                    )),
                }
            }
            Err(err) => Ok(tool_error("write_note", &err)),
        }
    }

    #[tool(description = "Delete a Markdown note and commit the deletion to Git.")]
    async fn delete_note(
        &self,
        Parameters(params): Parameters<DeleteNoteParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let message = params.message.as_deref().filter(|s| !s.trim().is_empty());
        match self.repo.delete_note(&params.path, message).await {
            Ok(res) => {
                tracing::info!(
                    tool = "delete_note",
                    path = %res.deleted,
                    commit = %res.commit,
                    "MCP tool ok"
                );
                match serde_json::to_string(&res) {
                    Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                    Err(err) => Err(ErrorData::internal_error(
                        format!("Serialization error: {err}"),
                        None,
                    )),
                }
            }
            Err(err) => Ok(tool_error("delete_note", &err)),
        }
    }

    #[tool(description = "Return recent Git commits for auditing or rollback.")]
    fn git_history(
        &self,
        Parameters(params): Parameters<GitHistoryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let safe_limit = usize::try_from(params.limit.clamp(1, 50)).unwrap_or(10);
        match self.repo.git_history(safe_limit) {
            Ok(entries) => {
                tracing::info!(tool = "git_history", count = entries.len(), "MCP tool ok");
                match serde_json::to_string(&entries) {
                    Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                    Err(err) => Err(ErrorData::internal_error(
                        format!("Serialization error: {err}"),
                        None,
                    )),
                }
            }
            Err(err) => Ok(tool_error("git_history", &err)),
        }
    }

    #[tool(description = "Revert a specific Git commit by hash.")]
    async fn rollback_commit(
        &self,
        Parameters(params): Parameters<RollbackCommitParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.repo.rollback_commit(&params.commit_hash).await {
            Ok(res) => {
                tracing::info!(
                    tool = "rollback_commit",
                    reverted = %res.reverted,
                    new_commit = %res.new_commit,
                    "MCP tool ok"
                );
                match serde_json::to_string(&res) {
                    Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                    Err(err) => Err(ErrorData::internal_error(
                        format!("Serialization error: {err}"),
                        None,
                    )),
                }
            }
            Err(err) => Ok(tool_error("rollback_commit", &err)),
        }
    }
}

impl ServerHandler for SphinxNotesMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "sphinx-notes",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Self-hosted Sphinx Markdown knowledge base with atomic Git commits and rollbacks. \
                 Store notes under notes/<slug>.md; avoid unnecessary read_note or git_history calls \
                 before write_note unless updating an existing note.",
            )
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        let tools = self.tool_router.list_all();
        tracing::info!(count = tools.len(), "MCP tools/list");
        std::future::ready(Ok(ListToolsResult::with_all_items(tools)))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool_name = request.name.clone();
        let tcc = ToolCallContext::new(self, request, context);
        let result = self.tool_router.call(tcc).await;
        match &result {
            Ok(CallToolResponse::Complete(res)) if res.is_error == Some(true) => {
                tracing::warn!(tool = %tool_name, "MCP tools/call returned isError=true");
            }
            Err(err) => {
                tracing::warn!(tool = %tool_name, error = %err.message, "MCP tools/call protocol error");
            }
            Ok(_) => {}
        }
        result
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tool_router.get(name).cloned()
    }
}

/// Build the Streamable HTTP Tower service for `/mcp`.
///
/// Host and Origin allowlists are enforced by our dedicated
/// [`crate::auth::dns_rebinding_middleware`] (supporting `:*` port wildcards),
/// so `rmcp`'s built-in host/origin checks are disabled here.
///
/// SSE priming events (`sse_retry`) are disabled on both the transport config
/// and the session manager because some remote MCP clients (e.g. Gemini Web)
/// reject empty-data `retry: 3000` priming frames in `POST /mcp` SSE streams.
#[must_use]
pub fn build_mcp_service(
    repo: NotesRepository,
    cancellation_token: CancellationToken,
) -> StreamableHttpService<SphinxNotesMcp, LocalSessionManager> {
    let mut session_manager = LocalSessionManager::default();
    session_manager.session_config.sse_retry = None;

    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(true)
        .with_sse_retry(None)
        .with_cancellation_token(cancellation_token)
        .disable_allowed_hosts()
        .disable_allowed_origins();

    StreamableHttpService::new(
        move || Ok(SphinxNotesMcp::new(repo.clone())),
        session_manager.into(),
        config,
    )
}
