//! Unit tests for in-process `git2` repository operations.

mod common;

use std::fs;
use std::path::Path;

use git2::Repository;
use sphinx_notes::config::Settings;
use sphinx_notes::git_ops::{MAX_HISTORY_LIMIT, NotesRepository};

use common::{TestResult, init_docs_repo};

fn make_repo(docs_dir: &Path) -> NotesRepository {
    let settings = Settings {
        docs_dir: docs_dir.to_path_buf(),
        api_token: "tok".to_owned(),
        ..Settings::default()
    };
    NotesRepository::new(&settings)
}

#[test]
fn docs_dir_and_list_notes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let repo = make_repo(tmp.path());

    assert_eq!(repo.docs_dir(), fs::canonicalize(tmp.path())?);
    assert_eq!(repo.list_notes()?, vec!["index.md", "notes/welcome.md"]);
    Ok(())
}

#[test]
fn resolve_note_path_normalizes_extension_and_nested_dirs() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let repo = make_repo(tmp.path());

    let (abs1, rel1) = repo.resolve_note_path("notes/sub/item")?;
    let (abs2, rel2) = repo.resolve_note_path("notes/sub/item.md")?;
    assert_eq!(abs1, abs2);
    assert_eq!(rel1, "notes/sub/item.md");
    assert_eq!(rel2, "notes/sub/item.md");
    Ok(())
}

#[test]
fn resolve_note_path_rejects_unsafe_inputs_and_symlink_escape() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    init_docs_repo(&docs_dir, true)?;

    let outside = tmp.path().join("secret.md");
    fs::write(&outside, "secret")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, docs_dir.join("notes/escape.md"))?;

    let repo = make_repo(&docs_dir);
    for bad in [
        "../escape.md",
        "notes/../../escape.md",
        "/etc/passwd",
        "\\abs\\path.md",
        ".git/config",
        "notes/.git/hook.md",
        "",
        "   ",
        "notes/bad\0name.md",
    ] {
        let err = repo.resolve_note_path(bad);
        assert!(err.is_err(), "expected rejection for {bad:?}");
    }

    #[cfg(unix)]
    assert!(repo.resolve_note_path("notes/escape.md").is_err());
    Ok(())
}

#[test]
fn read_note_missing_returns_error() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let repo = make_repo(tmp.path());

    let err = repo.read_note("notes/does_not_exist.md");
    assert!(err.is_err());
    Ok(())
}

#[tokio::test]
async fn write_delete_dash_prefixed_untracked_and_isolated_commit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let repo = make_repo(tmp.path());

    // Pre-stage an unrelated file in the Git index; isolated note commits must
    // NOT sweep unrelated staged changes into the note commit.
    let unrelated = tmp.path().join("notes/unrelated-staged.md");
    fs::write(&unrelated, "# Unrelated\n")?;
    {
        let git_repo = Repository::open(tmp.path())?;
        let mut idx = git_repo.index()?;
        idx.add_path(Path::new("notes/unrelated-staged.md"))?;
        idx.write()?;
    }

    let created = repo
        .write_note("notes/-leading-dash", "# Dash\n", Some("add dash note"))
        .await?;
    assert_eq!(created.path, "notes/-leading-dash.md");
    assert_ne!(created.commit, "no-change");

    // Verify HEAD tree does NOT contain the unrelated staged file.
    {
        let git_repo = Repository::open(tmp.path())?;
        let head_tree = git_repo.head()?.peel_to_commit()?.tree()?;
        assert!(
            head_tree
                .get_path(Path::new("notes/-leading-dash.md"))
                .is_ok()
        );
        assert!(
            head_tree
                .get_path(Path::new("notes/unrelated-staged.md"))
                .is_err()
        );
    }

    // Re-writing identical content returns no-change despite dirty repo.
    let dup = repo
        .write_note("notes/-leading-dash.md", "# Dash\n", Some("dup"))
        .await?;
    assert_eq!(dup.commit, "no-change");

    let (rel, content) = repo.read_note("notes/-leading-dash")?;
    assert_eq!(rel, "notes/-leading-dash.md");
    assert_eq!(content, "# Dash\n");

    let deleted = repo.delete_note("notes/-leading-dash.md", None).await?;
    assert_eq!(deleted.deleted, "notes/-leading-dash.md");
    assert_ne!(deleted.commit, "no-change");

    // Deleting an untracked file removes it on disk and reports no-change.
    let untracked = tmp.path().join("notes/untracked.md");
    fs::write(&untracked, "# Untracked\n")?;
    let del_untracked = repo.delete_note("notes/untracked.md", None).await?;
    assert_eq!(del_untracked.deleted, "notes/untracked.md");
    assert_eq!(del_untracked.commit, "no-change");
    assert!(!untracked.exists());

    // Deleting again returns NotFound error.
    assert!(repo.delete_note("notes/untracked.md", None).await.is_err());
    Ok(())
}

#[tokio::test]
async fn git_history_handles_unborn_repo_clamping_pipes_and_non_git() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let unborn_dir = tmp.path().join("unborn");
    init_docs_repo(&unborn_dir, false)?;
    let unborn_repo = make_repo(&unborn_dir);

    assert_eq!(unborn_repo.git_history(10)?, Vec::new());

    let res = unborn_repo
        .write_note("notes/pipe.md", "# Pipe\n", Some("docs: a | b | c"))
        .await?;
    assert_ne!(res.commit, "no-change");

    let history = unborn_repo.git_history(0)?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].message, "docs: a | b | c");
    assert_eq!(history[0].date.len(), 10);

    assert_eq!(unborn_repo.git_history(MAX_HISTORY_LIMIT + 100)?.len(), 1);

    let plain_dir = tmp.path().join("plain");
    fs::create_dir_all(&plain_dir)?;
    let plain_repo = make_repo(&plain_dir);
    assert!(plain_repo.git_history(10).is_err());
    Ok(())
}

#[tokio::test]
async fn rollback_conflict_aborts_cleanly_in_memory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let repo = make_repo(tmp.path());

    let first = repo
        .write_note("notes/conflict.md", "line 1\n", Some("v1"))
        .await?;
    repo.write_note("notes/conflict.md", "line 1 modified\n", Some("v2"))
        .await?;

    let err = repo.rollback_commit(&first.commit).await;
    assert!(err.is_err());
    assert!(!tmp.path().join(".git/REVERT_HEAD").exists());
    assert_eq!(
        fs::read_to_string(tmp.path().join("notes/conflict.md"))?,
        "line 1 modified\n"
    );
    Ok(())
}
