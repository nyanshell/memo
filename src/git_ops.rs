//! Path validation and in-process `libgit2` (`git2`) repository operations.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Once};

use git2::build::{CheckoutBuilder, TreeUpdateBuilder};
use git2::{ErrorCode, FileMode, Repository, Signature, Sort};
use jiff::Timestamp;
use jiff::tz::Offset;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::config::Settings;
use crate::error::AppError;

/// Maximum number of commits returned by `git_history`.
pub const MAX_HISTORY_LIMIT: usize = 50;

static LIBGIT2_INIT: Once = Once::new();

/// Configure global `libgit2` options once before spawning worker tasks.
///
/// Disables repository owner validation (equivalent to Git `safe.directory=*`)
/// so container bind mounts work regardless of host/container UID mismatch.
pub fn init_libgit2() {
    LIBGIT2_INIT.call_once(|| {
        #[expect(
            unsafe_code,
            reason = "libgit2 global option is toggled once at startup via Once before worker threads open repositories"
        )]
        unsafe {
            let _ = git2::opts::set_verify_owner_validation(false);
        }
    });
}

/// Result returned when creating or updating a Markdown note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteNoteResult {
    /// Normalized POSIX relative path inside `docs_dir`.
    pub path: String,
    /// Short Git commit hash, or `"no-change"` when content was identical.
    pub commit: String,
}

/// Result returned when deleting a Markdown note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteNoteResult {
    /// Normalized POSIX relative path that was removed.
    pub deleted: String,
    /// Short Git commit hash, or `"no-change"` if the file was untracked.
    pub commit: String,
}

/// Summary entry from `git_history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitEntry {
    /// Abbreviated commit hash.
    pub commit: String,
    /// Commit date formatted as `YYYY-MM-DD`.
    pub date: String,
    /// First line of the commit message.
    pub message: String,
}

/// Result returned when reverting a Git commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResult {
    /// Commit hash requested by the caller.
    pub reverted: String,
    /// Abbreviated hash of the newly created revert commit.
    pub new_commit: String,
}

/// Async-locked, in-process `git2` wrapper over a Markdown notes directory.
#[derive(Debug, Clone)]
pub struct NotesRepository {
    docs_dir: PathBuf,
    author_name: String,
    author_email: String,
    write_lock: Arc<Mutex<()>>,
}

impl NotesRepository {
    /// Create a new repository handle backed by `settings.docs_dir`.
    #[must_use]
    pub fn new(settings: &Settings) -> Self {
        if settings.disable_git_owner_check {
            init_libgit2();
        }
        let docs_dir =
            fs::canonicalize(&settings.docs_dir).unwrap_or_else(|_| settings.docs_dir.clone());
        Self {
            docs_dir,
            author_name: settings.git_author_name.clone(),
            author_email: settings.git_author_email.clone(),
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Return the resolved root directory for Markdown notes.
    #[must_use]
    pub fn docs_dir(&self) -> &Path {
        &self.docs_dir
    }

    /// Validate and normalize a caller-supplied relative note path.
    ///
    /// # Errors
    /// Returns [`AppError::BadRequest`] if the path is empty, absolute,
    /// attempts directory traversal, targets `.git`, or escapes via a symlink.
    pub fn resolve_note_path(&self, rel_path: &str) -> Result<(PathBuf, String), AppError> {
        let trimmed = rel_path.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.starts_with('\\')
            || trimmed.contains('\0')
            || trimmed.contains('\\')
        {
            return Err(AppError::BadRequest("Invalid path".to_owned()));
        }

        let with_ext = if Path::new(trimmed)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
            trimmed.to_owned()
        } else {
            format!("{trimmed}.md")
        };

        let mut segments: Vec<String> = Vec::new();
        for component in Path::new(&with_ext).components() {
            match component {
                Component::Normal(part) => {
                    let s = part
                        .to_str()
                        .ok_or_else(|| AppError::BadRequest("Invalid path".to_owned()))?;
                    if s == ".git" {
                        return Err(AppError::BadRequest("Invalid path".to_owned()));
                    }
                    segments.push(s.to_owned());
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(AppError::BadRequest("Invalid path".to_owned()));
                }
            }
        }

        if segments.is_empty() {
            return Err(AppError::BadRequest("Invalid path".to_owned()));
        }

        let canonical_root =
            fs::canonicalize(&self.docs_dir).unwrap_or_else(|_| self.docs_dir.clone());
        let mut current = canonical_root.clone();
        for segment in &segments {
            current.push(segment);
            if current.exists() || current.symlink_metadata().is_ok() {
                let resolved = fs::canonicalize(&current)
                    .map_err(|_| AppError::BadRequest("Invalid path".to_owned()))?;
                if !resolved.starts_with(&canonical_root) || resolved == canonical_root {
                    return Err(AppError::BadRequest("Invalid path".to_owned()));
                }
                if resolved.strip_prefix(&canonical_root).is_ok_and(|rel| {
                    rel.components()
                        .any(|c| matches!(c, Component::Normal(p) if p == ".git"))
                }) {
                    return Err(AppError::BadRequest("Invalid path".to_owned()));
                }
                current = resolved;
            }
        }

        if !current.starts_with(&canonical_root) || current == canonical_root {
            return Err(AppError::BadRequest("Invalid path".to_owned()));
        }

        let rel_posix = segments.join("/");
        Ok((current, rel_posix))
    }

    /// List all Markdown notes relative to `docs_dir`, sorted lexicographically.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] if reading the notes directory fails.
    pub fn list_notes(&self) -> Result<Vec<String>, AppError> {
        let mut results = Vec::new();
        let mut stack = vec![self.docs_dir.clone()];

        while let Some(dir) = stack.pop() {
            let entries = fs::read_dir(&dir).map_err(|err| {
                AppError::Internal(format!("Failed to list directory {}: {err}", dir.display()))
            })?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    AppError::Internal(format!("Failed to read directory entry: {err}"))
                })?;
                let file_name = entry.file_name();
                if file_name == ".git" {
                    continue;
                }
                let path = entry.path();
                let file_type = entry.file_type().map_err(|err| {
                    AppError::Internal(format!("Failed to inspect entry {}: {err}", path.display()))
                })?;
                if file_type.is_dir() {
                    stack.push(path);
                } else if file_type.is_file()
                    && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                    && let Ok(rel) = path.strip_prefix(&self.docs_dir)
                {
                    let posix = rel
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(p) => p.to_str(),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("/");
                    results.push(posix);
                }
            }
        }

        results.sort();
        Ok(results)
    }

    /// Read a Markdown note and return `(normalized_rel_path, content)`.
    ///
    /// # Errors
    /// Returns [`AppError::BadRequest`] on unsafe paths, [`AppError::NotFound`]
    /// if the file does not exist, or [`AppError::Internal`] on read failure.
    pub fn read_note(&self, path: &str) -> Result<(String, String), AppError> {
        let (target, rel) = self.resolve_note_path(path)?;
        if !target.is_file() {
            return Err(AppError::NotFound(format!("Note not found: {path}")));
        }
        let content = fs::read_to_string(&target).map_err(|err| {
            AppError::Internal(format!("Failed to read note {}: {err}", target.display()))
        })?;
        Ok((rel, content))
    }

    /// Create or update a Markdown note and commit the isolated file change.
    ///
    /// # Errors
    /// Returns [`AppError::BadRequest`] on unsafe paths or [`AppError::Internal`]
    /// on filesystem/Git failure.
    pub async fn write_note(
        &self,
        path: &str,
        content: &str,
        message: Option<&str>,
    ) -> Result<WriteNoteResult, AppError> {
        let (target, rel) = self.resolve_note_path(path)?;
        let commit_message = message.map_or_else(|| format!("update: {rel}"), ToOwned::to_owned);
        let content_owned = content.to_owned();
        let docs_dir = self.docs_dir.clone();
        let author_name = self.author_name.clone();
        let author_email = self.author_email.clone();

        let _guard = self.write_lock.lock().await;
        let rel_clone = rel.clone();
        let commit = tokio::task::spawn_blocking(move || {
            write_and_commit_sync(
                &docs_dir,
                &target,
                &rel_clone,
                &content_owned,
                &commit_message,
                &author_name,
                &author_email,
            )
        })
        .await
        .map_err(|err| AppError::Internal(format!("Git task failed: {err}")))??;

        Ok(WriteNoteResult { path: rel, commit })
    }

    /// Delete a Markdown note and commit the isolated deletion when tracked.
    ///
    /// # Errors
    /// Returns [`AppError::BadRequest`] on unsafe paths, [`AppError::NotFound`]
    /// if missing, or [`AppError::Internal`] on filesystem/Git failure.
    pub async fn delete_note(
        &self,
        path: &str,
        message: Option<&str>,
    ) -> Result<DeleteNoteResult, AppError> {
        let (target, rel) = self.resolve_note_path(path)?;
        let commit_message = message.map_or_else(|| format!("delete: {rel}"), ToOwned::to_owned);
        let raw_path = path.to_owned();
        let docs_dir = self.docs_dir.clone();
        let author_name = self.author_name.clone();
        let author_email = self.author_email.clone();

        let _guard = self.write_lock.lock().await;
        let rel_clone = rel.clone();
        let commit = tokio::task::spawn_blocking(move || {
            delete_and_commit_sync(
                &docs_dir,
                &target,
                &rel_clone,
                &raw_path,
                &commit_message,
                &author_name,
                &author_email,
            )
        })
        .await
        .map_err(|err| AppError::Internal(format!("Git task failed: {err}")))??;

        Ok(DeleteNoteResult {
            deleted: rel,
            commit,
        })
    }

    /// Return recent Git commits for auditing or rollback.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] if `docs_dir` is not a Git repository or
    /// walking history fails.
    pub fn git_history(&self, limit: usize) -> Result<Vec<CommitEntry>, AppError> {
        let safe_limit = limit.clamp(1, MAX_HISTORY_LIMIT);
        let repo = Repository::open(&self.docs_dir)
            .map_err(|err| AppError::Internal(format!("Git log failed: {err}")))?;

        if head_commit_optional(&repo)?.is_none() {
            return Ok(Vec::new());
        }

        let mut revwalk = repo
            .revwalk()
            .map_err(|err| AppError::Internal(format!("Git log failed: {err}")))?;
        revwalk
            .set_sorting(Sort::TOPOLOGICAL | Sort::TIME)
            .map_err(|err| AppError::Internal(format!("Git log failed: {err}")))?;
        revwalk
            .push_head()
            .map_err(|err| AppError::Internal(format!("Git log failed: {err}")))?;

        let mut entries = Vec::new();
        for oid_res in revwalk.take(safe_limit) {
            let oid =
                oid_res.map_err(|err| AppError::Internal(format!("Git log failed: {err}")))?;
            let commit = repo
                .find_commit(oid)
                .map_err(|err| AppError::Internal(format!("Git log failed: {err}")))?;
            let short = short_commit_id(&commit)?;
            let date = format_git_date(commit.time());
            let message = commit.summary().ok().flatten().unwrap_or("").to_owned();
            entries.push(CommitEntry {
                commit: short,
                date,
                message,
            });
        }
        Ok(entries)
    }

    /// Atomically revert a specific Git commit by hash using an in-memory index.
    ///
    /// # Errors
    /// Returns [`AppError::BadRequest`] on invalid hash format, or
    /// [`AppError::Conflict`] when the commit is missing or conflicts occur.
    pub async fn rollback_commit(&self, commit_hash: &str) -> Result<RollbackResult, AppError> {
        if !is_valid_commit_hash(commit_hash) {
            return Err(AppError::BadRequest(
                "Invalid commit hash format".to_owned(),
            ));
        }

        let hash_owned = commit_hash.to_owned();
        let docs_dir = self.docs_dir.clone();
        let author_name = self.author_name.clone();
        let author_email = self.author_email.clone();

        let _guard = self.write_lock.lock().await;
        let hash_clone = hash_owned.clone();
        let new_commit = tokio::task::spawn_blocking(move || {
            revert_commit_sync(&docs_dir, &hash_clone, &author_name, &author_email)
        })
        .await
        .map_err(|err| AppError::Internal(format!("Git task failed: {err}")))??;

        Ok(RollbackResult {
            reverted: hash_owned,
            new_commit,
        })
    }
}

fn is_valid_commit_hash(hash: &str) -> bool {
    (4..=40).contains(&hash.len()) && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn short_commit_id(commit: &git2::Commit<'_>) -> Result<String, AppError> {
    let buf = commit
        .as_object()
        .short_id()
        .map_err(|err| AppError::Internal(format!("Failed to abbreviate commit id: {err}")))?;
    Ok(buf.as_str().unwrap_or_default().to_owned())
}

fn format_git_date(git_time: git2::Time) -> String {
    let offset_secs = git_time.offset_minutes().saturating_mul(60);
    let offset = Offset::from_seconds(offset_secs).unwrap_or(Offset::UTC);
    Timestamp::from_second(git_time.seconds()).map_or_else(
        |_| "1970-01-01".to_owned(),
        |ts| offset.to_datetime(ts).date().to_string(),
    )
}

fn head_commit_optional(repo: &Repository) -> Result<Option<git2::Commit<'_>>, AppError> {
    match repo.head() {
        Ok(reference) => {
            let commit = reference
                .peel_to_commit()
                .map_err(|err| AppError::Internal(format!("Failed to resolve HEAD: {err}")))?;
            Ok(Some(commit))
        }
        Err(err) if err.code() == ErrorCode::UnbornBranch || err.code() == ErrorCode::NotFound => {
            Ok(None)
        }
        Err(err) => Err(AppError::Internal(format!("Failed to read HEAD: {err}"))),
    }
}

fn empty_tree(repo: &Repository) -> Result<git2::Tree<'_>, AppError> {
    let oid = repo
        .treebuilder(None)
        .and_then(|builder| builder.write())
        .map_err(|err| AppError::Internal(format!("Failed to build empty tree: {err}")))?;
    repo.find_tree(oid)
        .map_err(|err| AppError::Internal(format!("Failed to load empty tree: {err}")))
}

fn write_and_commit_sync(
    docs_dir: &Path,
    target: &Path,
    rel_path: &str,
    content: &str,
    message: &str,
    author_name: &str,
    author_email: &str,
) -> Result<String, AppError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            AppError::Internal(format!(
                "Failed to create directory {}: {err}",
                parent.display()
            ))
        })?;
    }
    fs::write(target, content.as_bytes()).map_err(|err| {
        AppError::Internal(format!("Failed to write note {}: {err}", target.display()))
    })?;

    let repo = Repository::open(docs_dir)
        .map_err(|err| AppError::Internal(format!("Git open failed: {err}")))?;
    let blob_oid = repo
        .blob(content.as_bytes())
        .map_err(|err| AppError::Internal(format!("Git blob write failed: {err}")))?;

    let head = head_commit_optional(&repo)?;
    let base_tree = match &head {
        Some(commit) => commit
            .tree()
            .map_err(|err| AppError::Internal(format!("Failed to load HEAD tree: {err}")))?,
        None => empty_tree(&repo)?,
    };

    // Detect no-change against HEAD's version of this specific path only.
    if let Ok(existing) = base_tree.get_path(Path::new(rel_path))
        && existing.id() == blob_oid
    {
        return Ok("no-change".to_owned());
    }

    // Update the real index for this path so `git status` stays clean.
    let mut index = repo
        .index()
        .map_err(|err| AppError::Internal(format!("Failed to open Git index: {err}")))?;
    index
        .add_path(Path::new(rel_path))
        .map_err(|err| AppError::Internal(format!("Failed to stage {rel_path}: {err}")))?;
    index
        .write()
        .map_err(|err| AppError::Internal(format!("Failed to write Git index: {err}")))?;

    // Build an isolated tree containing ONLY this path update on top of HEAD.
    let mut updater = TreeUpdateBuilder::new();
    updater.upsert(rel_path, blob_oid, FileMode::Blob);
    let new_tree_oid = updater
        .create_updated(&repo, &base_tree)
        .map_err(|err| AppError::Internal(format!("Failed to update Git tree: {err}")))?;
    let new_tree = repo
        .find_tree(new_tree_oid)
        .map_err(|err| AppError::Internal(format!("Failed to load updated Git tree: {err}")))?;

    let sig = Signature::now(author_name, author_email)
        .map_err(|err| AppError::Internal(format!("Failed to create Git signature: {err}")))?;
    let parents: Vec<&git2::Commit<'_>> = head.iter().collect();
    let commit_oid = repo
        .commit(Some("HEAD"), &sig, &sig, message, &new_tree, &parents)
        .map_err(|err| AppError::Internal(format!("Git commit failed: {err}")))?;
    let commit = repo
        .find_commit(commit_oid)
        .map_err(|err| AppError::Internal(format!("Failed to load new commit: {err}")))?;
    short_commit_id(&commit)
}

fn delete_and_commit_sync(
    docs_dir: &Path,
    target: &Path,
    rel_path: &str,
    raw_path: &str,
    message: &str,
    author_name: &str,
    author_email: &str,
) -> Result<String, AppError> {
    if !target.is_file() {
        return Err(AppError::NotFound(format!("Note not found: {raw_path}")));
    }

    let repo = Repository::open(docs_dir)
        .map_err(|err| AppError::Internal(format!("Git open failed: {err}")))?;
    let head = head_commit_optional(&repo)?;
    let in_head = match &head {
        Some(commit) => commit
            .tree()
            .ok()
            .and_then(|t| t.get_path(Path::new(rel_path)).ok())
            .is_some(),
        None => false,
    };

    fs::remove_file(target).map_err(|err| {
        AppError::Internal(format!("Failed to delete note {}: {err}", target.display()))
    })?;

    let mut index = repo
        .index()
        .map_err(|err| AppError::Internal(format!("Failed to open Git index: {err}")))?;
    if index.get_path(Path::new(rel_path), 0).is_some() {
        index.remove_path(Path::new(rel_path)).map_err(|err| {
            AppError::Internal(format!("Failed to unstage deleted {rel_path}: {err}"))
        })?;
        index
            .write()
            .map_err(|err| AppError::Internal(format!("Failed to write Git index: {err}")))?;
    }

    if !in_head {
        return Ok("no-change".to_owned());
    }

    let Some(head_commit) = head else {
        return Ok("no-change".to_owned());
    };
    let head_tree = head_commit
        .tree()
        .map_err(|err| AppError::Internal(format!("Failed to load HEAD tree: {err}")))?;

    let mut updater = TreeUpdateBuilder::new();
    updater.remove(rel_path);
    let new_tree_oid = updater
        .create_updated(&repo, &head_tree)
        .map_err(|err| AppError::Internal(format!("Failed to update Git tree: {err}")))?;
    let new_tree = repo
        .find_tree(new_tree_oid)
        .map_err(|err| AppError::Internal(format!("Failed to load updated Git tree: {err}")))?;

    let sig = Signature::now(author_name, author_email)
        .map_err(|err| AppError::Internal(format!("Failed to create Git signature: {err}")))?;
    let commit_oid = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            message,
            &new_tree,
            &[&head_commit],
        )
        .map_err(|err| AppError::Internal(format!("Git commit failed: {err}")))?;
    let commit = repo
        .find_commit(commit_oid)
        .map_err(|err| AppError::Internal(format!("Failed to load new commit: {err}")))?;
    short_commit_id(&commit)
}

fn revert_commit_sync(
    docs_dir: &Path,
    commit_hash: &str,
    author_name: &str,
    author_email: &str,
) -> Result<String, AppError> {
    let repo = Repository::open(docs_dir)
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;
    let target = repo
        .revparse_single(commit_hash)
        .and_then(|obj| obj.peel_to_commit())
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;
    let head_commit = repo
        .head()
        .and_then(|r| r.peel_to_commit())
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;

    let mut reverted_index = repo
        .revert_commit(&target, &head_commit, 0, None)
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;
    if reverted_index.has_conflicts() {
        return Err(AppError::Conflict(
            "Git revert failed: merge conflicts detected".to_owned(),
        ));
    }

    let new_tree_oid = reverted_index
        .write_tree_to(&repo)
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;
    let new_tree = repo
        .find_tree(new_tree_oid)
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;

    let summary = target.summary().ok().flatten().unwrap_or("");
    let revert_msg = format!(
        "Revert \"{summary}\"\n\nThis reverts commit {}.",
        target.id()
    );
    let sig = Signature::now(author_name, author_email)
        .map_err(|err| AppError::Internal(format!("Failed to create Git signature: {err}")))?;

    let new_oid = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            &revert_msg,
            &new_tree,
            &[&head_commit],
        )
        .map_err(|err| AppError::Conflict(format!("Git revert failed: {err}")))?;

    // Sync tracked files and index to the new HEAD without touching untracked files.
    let mut checkout = CheckoutBuilder::new();
    checkout.force();
    repo.checkout_head(Some(&mut checkout))
        .map_err(|err| AppError::Internal(format!("Failed to sync working tree: {err}")))?;

    let new_commit = repo
        .find_commit(new_oid)
        .map_err(|err| AppError::Internal(format!("Failed to load revert commit: {err}")))?;
    short_commit_id(&new_commit)
}
