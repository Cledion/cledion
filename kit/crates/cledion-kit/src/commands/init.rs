//! `init`: the audit folder, owner-only, with `audit.toml`, the key and the encrypted store.

use std::path::{Path, PathBuf};

use cledion_engine::{CONSENT_TEXT, FILE_CONSENT_TEXT};
use serde_json::json;

use crate::acl::owner_only;
use crate::cli::InitArgs;
use crate::config::{content_line, header, AuditConfig, CONFIG_FILE};
use crate::failure::{cannot_read, cannot_write, refused, usage, Failure, Outcome};
use crate::folder::{
    create_audit_dir, is_key, link_refused, new_key, no_link_in_path, AuditDir, Write, KEY_ENV,
    KEY_FILE, LOCK_FILE, STORE_FILE, STORE_FILES,
};
use crate::Done;

/// Whether `root` is absent, empty, or holds only what an init that stopped part-way left.
fn empty_or_ours(root: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return std::fs::symlink_metadata(root).is_err();
    };
    entries.flatten().all(|e| {
        let name = e.file_name();
        name == LOCK_FILE || name == KEY_FILE || STORE_FILES.iter().any(|s| name == *s)
    })
}

fn not_empty() -> Failure {
    refused(
        "folder_not_empty",
        "init makes a new audit folder: name a folder that is empty or does not exist",
    )
}

fn check_empty(root: &Path) -> Outcome<()> {
    if root.join(CONFIG_FILE).exists() {
        return Err(refused(
            "audit_exists",
            "this folder is an audit folder already",
        ));
    }
    if !empty_or_ours(root) {
        return Err(not_empty());
    }
    Ok(())
}

/// Where the store key comes from; a new key file only goes in a folder read back as owner-only.
fn key_source(folder: &AuditDir, protected: bool) -> Outcome<&'static str> {
    let key_file = std::fs::symlink_metadata(folder.path(KEY_FILE)).is_ok();
    if std::env::var_os(KEY_ENV).is_some() {
        if key_file {
            return Err(refused(
                "key_exists",
                "the folder holds a key file and CLEDION_AUDIT_KEY is set: keep one of them",
            ));
        }
        return Ok("environment");
    }
    if key_file {
        folder.no_link(KEY_FILE)?;
        let path = folder.path(KEY_FILE);
        if !owner_only(&path) {
            return Err(refused(
                "key_permissions",
                "the key file an earlier init left can be reached by others",
            ));
        }
        let text = zeroize::Zeroizing::new(
            std::fs::read_to_string(&path).map_err(cannot_read("the key file"))?,
        );
        if !is_key(&text) {
            return Err(refused(
                "key_invalid",
                "the key file does not hold 64 hex characters",
            ));
        }
        return Ok("file");
    }
    if std::fs::symlink_metadata(folder.path(STORE_FILE)).is_ok() {
        return Err(refused(
            "store_without_key",
            "an earlier init left a store without its key: remove the folder and start again",
        ));
    }
    if !protected {
        return Err(refused(
            "owner_only_unavailable",
            "the folder could not be made owner-only, so no key file is written: set \
             CLEDION_AUDIT_KEY (64 hex characters) and run init again",
        ));
    }
    let key = new_key();
    folder.write(
        &folder.path(KEY_FILE),
        key.as_bytes(),
        Write::New,
        "the key file",
    )?;
    if !owner_only(&folder.path(KEY_FILE)) {
        // By name in the folder held open, never through a folder swapped for a link.
        if let Ok(root) = folder.held_root() {
            let _ = root.remove_file(KEY_FILE);
        }
        return Err(refused(
            "owner_only_unavailable",
            "the key file could not be made owner-only and was removed: set CLEDION_AUDIT_KEY",
        ));
    }
    Ok("file")
}

pub fn run(global_dir: Option<&Path>, args: &InitArgs) -> Outcome<Done> {
    let root: PathBuf = match (&args.folder, global_dir) {
        (Some(a), Some(b)) if a != b => {
            return Err(usage(
                "two_folders",
                "give the folder once: as the argument or as --dir",
            ))
        }
        (Some(a), _) => a.clone(),
        (None, Some(b)) => b.to_path_buf(),
        (None, None) => {
            return Err(usage(
                "folder_missing",
                "name the folder to make: cledion-audit init <dir>",
            ))
        }
    };
    let mut config = AuditConfig::new(
        &args.name,
        args.window_days,
        args.privacy,
        args.content,
        &args.region,
    );
    config.window_end = args.window_end.clone();
    config.check()?;
    // A trailing `/` or `/.` makes the system follow a link at the root: they are dropped first.
    let root: PathBuf = root.components().collect();
    // A link would hand the target's mode and lock to init; refused before anything is changed.
    if std::fs::symlink_metadata(&root).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(link_refused(&root.display().to_string()));
    }
    no_link_in_path(&root)?;
    // Checked before the folder is touched, and again once it is held.
    check_empty(&root)?;
    let made = create_audit_dir(&root);
    if let (Err(e), false) = (&made, root.is_dir()) {
        return Err(cannot_write("the audit folder")(std::io::Error::from(
            e.kind(),
        )));
    }
    let folder = AuditDir::hold(&root)?;
    check_empty(folder.root())?;
    let protected = made.is_ok() && owner_only(folder.root());

    let key = key_source(&folder, protected)?;
    folder.engine(&config)?;
    let text = toml::to_string(&config).map_err(|_| Failure::Unexpected { kind: "toml" })?;
    let text = format!("{}{text}", header(CONSENT_TEXT, FILE_CONSENT_TEXT));
    folder
        .write(
            &folder.path(CONFIG_FILE),
            text.as_bytes(),
            Write::New,
            "audit.toml",
        )
        .map_err(|e| match e.code() {
            "file_exists" => refused("audit_exists", "this folder is an audit folder already"),
            _ => e,
        })?;

    let mut files = vec![CONFIG_FILE, STORE_FILE];
    if key == "file" {
        files.insert(1, KEY_FILE);
    }
    let protection = if protected { "owner_only" } else { "not_set" };
    let mut lines = vec![
        format!("audit folder made: {}", files.join(", ")),
        match (key, protected) {
            ("file", _) => "key: in the key file; the folder is owner-only".to_string(),
            (_, true) => "key: from CLEDION_AUDIT_KEY; the folder is owner-only".to_string(),
            _ => "key: from CLEDION_AUDIT_KEY; the folder could NOT be made owner-only".to_string(),
        },
    ];
    lines.push(content_line(config.content));
    lines.push(
        "next: add each source to audit.toml (see its header), then cledion-audit read".to_string(),
    );
    Ok(Done {
        result: json!({
            "name": config.name,
            "window_days": config.window_days,
            "window_end": config.window_end,
            "privacy": config.privacy,
            "content": config.content,
            "region": config.region,
            "key": key,
            "protection": protection,
            "files": files,
            "consent_text": CONSENT_TEXT,
            "file_consent_text": FILE_CONSENT_TEXT,
        }),
        lines,
    })
}
