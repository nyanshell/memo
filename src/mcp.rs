//! Official `rmcp` Streamable HTTP MCP server exposing the 6 note/Git tools.

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::error::AppError;
use crate::git_ops::NotesRepository;

fn default_history_limit() -> usize {
    10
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
    message: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DeleteNoteParams {
    /// Relative path to the Markdown note to delete.
    path: String,
    /// Optional Git commit message.
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GitHistoryParams {
    /// Maximum number of recent commits to return (1..=50, default 10).
    #[serde(default = "default_history_limit")]
    limit: usize,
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

fn tool_error(err: &AppError) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(err.to_string())])
}

#[tool_router]
impl SphinxNotesMcp {
    /// Create a new MCP handler bound to `repo`.
    #[must_use]
    pub fn new(repo: NotesRepository) -> Self {
        Self {
            repo,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "List all Markdown notes in the repository.")]
    fn list_notes(&self) -> CallToolResult {
        match self.repo.list_notes() {
            Ok(notes) => {
                let blocks = notes.into_iter().map(ContentBlock::text).collect();
                CallToolResult::success(blocks)
            }
            Err(err) => tool_error(&err),
        }
    }

    #[tool(description = "Read a Markdown note by relative path.")]
    fn read_note(&self, Parameters(params): Parameters<ReadNoteParams>) -> CallToolResult {
        match self.repo.read_note(&params.path) {
            Ok((_, content)) => CallToolResult::success(vec![ContentBlock::text(content)]),
            Err(err) => tool_error(&err),
        }
    }

    #[tool(description = "Create or update a Markdown note and commit the change to Git.")]
    async fn write_note(
        &self,
        Parameters(params): Parameters<WriteNoteParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match self
            .repo
            .write_note(&params.path, &params.content, params.message.as_deref())
            .await
        {
            Ok(res) => match serde_json::to_string(&res) {
                Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                Err(err) => Err(ErrorData::internal_error(
                    format!("Serialization error: {err}"),
                    None,
                )),
            },
            Err(err) => Ok(tool_error(&err)),
        }
    }

    #[tool(description = "Delete a Markdown note and commit the deletion to Git.")]
    async fn delete_note(
        &self,
        Parameters(params): Parameters<DeleteNoteParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match self
            .repo
            .delete_note(&params.path, params.message.as_deref())
            .await
        {
            Ok(res) => match serde_json::to_string(&res) {
                Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                Err(err) => Err(ErrorData::internal_error(
                    format!("Serialization error: {err}"),
                    None,
                )),
            },
            Err(err) => Ok(tool_error(&err)),
        }
    }

    #[tool(description = "Return recent Git commits for auditing or rollback.")]
    fn git_history(
        &self,
        Parameters(params): Parameters<GitHistoryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.repo.git_history(params.limit) {
            Ok(entries) => {
                let mut blocks = Vec::with_capacity(entries.len());
                for entry in entries {
                    match serde_json::to_string(&entry) {
                        Ok(json_str) => {
                            blocks.push(ContentBlock::text(json_str));
                        }
                        Err(err) => {
                            return Err(ErrorData::internal_error(
                                format!("Serialization error: {err}"),
                                None,
                            ));
                        }
                    }
                }
                Ok(CallToolResult::success(blocks))
            }
            Err(err) => Ok(tool_error(&err)),
        }
    }

    #[tool(description = "Revert a specific Git commit by hash.")]
    async fn rollback_commit(
        &self,
        Parameters(params): Parameters<RollbackCommitParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.repo.rollback_commit(&params.commit_hash).await {
            Ok(res) => match serde_json::to_string(&res) {
                Ok(json_str) => Ok(CallToolResult::success(vec![ContentBlock::text(json_str)])),
                Err(err) => Err(ErrorData::internal_error(
                    format!("Serialization error: {err}"),
                    None,
                )),
            },
            Err(err) => Ok(tool_error(&err)),
        }
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "Async ServerHandler methods are generated by rmcp::tool_handler macro"
)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for SphinxNotesMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "sphinx-notes",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Self-hosted Sphinx Markdown knowledge base with atomic Git commits and rollbacks.",
            )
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
