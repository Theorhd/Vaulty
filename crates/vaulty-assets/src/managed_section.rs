use std::path::Path;

use crate::error::AssetError;

const START_PREFIX: &str = "<!-- vaulty:managed id=\"";
const END_PREFIX: &str = "<!-- /vaulty:managed id=\"";
const END_SUFFIX: &str = "\" -->";

fn start_marker(asset_id: &str, sha256: &str) -> String {
    format!("{START_PREFIX}{asset_id}\" sha256=\"{sha256}\" -->")
}

fn end_marker(asset_id: &str) -> String {
    format!("{END_PREFIX}{asset_id}{END_SUFFIX}")
}

fn is_start_line_for(line: &str, asset_id: &str) -> bool {
    let trimmed = line.trim();
    let prefix = format!("{START_PREFIX}{asset_id}\" ");
    trimmed.starts_with(&prefix) && trimmed.ends_with(" -->")
}

fn is_end_line_for(line: &str, asset_id: &str) -> bool {
    line.trim() == end_marker(asset_id)
}

/// Finds the unique `(start_line_idx, end_line_idx)` for `asset_id` in `lines`.
fn locate_section(
    lines: &[&str],
    asset_id: &str,
    path: &Path,
) -> Result<Option<(usize, usize)>, AssetError> {
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if is_start_line_for(line, asset_id) {
            starts.push(idx);
        } else if is_end_line_for(line, asset_id) {
            ends.push(idx);
        }
    }
    match (starts.as_slice(), ends.as_slice()) {
        ([], []) => Ok(None),
        ([s], [e]) if s < e => Ok(Some((*s, *e))),
        _ => Err(AssetError::MalformedManagedSection {
            path: path.to_path_buf(),
            asset_id: asset_id.to_string(),
        }),
    }
}

/// Extracts the inner content of a managed section for `asset_id`, if present.
pub fn extract_managed_section(
    existing: &str,
    asset_id: &str,
    path: &Path,
) -> Result<Option<String>, AssetError> {
    let lines: Vec<&str> = existing.lines().collect();
    let Some((start, end)) = locate_section(&lines, asset_id, path)? else {
        return Ok(None);
    };
    let inner = lines[start + 1..end].join("\n");
    let normalized = if inner.is_empty() {
        String::new()
    } else {
        format!("{inner}\n")
    };
    Ok(Some(normalized))
}

/// Inserts or updates the managed section for `asset_id` while preserving all surrounding text.
pub fn upsert_managed_section(
    existing: &str,
    asset_id: &str,
    sha256: &str,
    content: &str,
    path: &Path,
) -> Result<String, AssetError> {
    if !vaulty_core::config::is_valid_asset_id(asset_id) {
        return Err(AssetError::InvalidAssetId(asset_id.to_string()));
    }
    if sha256.is_empty() || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AssetError::InvalidInput(
            "managed section sha256 must be hexadecimal".into(),
        ));
    }
    if content.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("<!-- vaulty:managed ") || t.starts_with("<!-- /vaulty:managed ")
    }) {
        return Err(AssetError::InvalidInput(
            "content must not contain vaulty managed-section markers".into(),
        ));
    }
    let block = render_block(asset_id, sha256, content);
    if existing.trim().is_empty() {
        return Ok(format!("{block}\n"));
    }

    let lines: Vec<&str> = existing.lines().collect();
    if let Some((start, end)) = locate_section(&lines, asset_id, path)? {
        let mut out_lines: Vec<String> = Vec::new();
        for l in &lines[..start] {
            out_lines.push((*l).to_string());
        }
        out_lines.push(block);
        for l in &lines[end + 1..] {
            out_lines.push((*l).to_string());
        }
        return Ok(format!("{}\n", out_lines.join("\n")));
    }

    let trimmed_end = existing.trim_end_matches('\n');
    Ok(format!("{trimmed_end}\n\n{block}\n"))
}

/// Removes the managed section for `asset_id`. Returns `Ok(None)` if the file becomes completely empty.
pub fn remove_managed_section(
    existing: &str,
    asset_id: &str,
    path: &Path,
) -> Result<Option<String>, AssetError> {
    let lines: Vec<&str> = existing.lines().collect();
    let Some((start, end)) = locate_section(&lines, asset_id, path)? else {
        return Ok(Some(existing.to_string()));
    };

    let mut before: Vec<&str> = lines[..start].to_vec();
    let mut after: Vec<&str> = lines[end + 1..].to_vec();

    while before.last().is_some_and(|l| l.trim().is_empty()) {
        before.pop();
    }
    while after.first().is_some_and(|l| l.trim().is_empty()) {
        after.remove(0);
    }

    if before.is_empty() && after.is_empty() {
        return Ok(None);
    }

    let mut combined = String::new();
    if !before.is_empty() {
        combined.push_str(&before.join("\n"));
    }
    if !before.is_empty() && !after.is_empty() {
        combined.push_str("\n\n");
    }
    if !after.is_empty() {
        combined.push_str(&after.join("\n"));
    }
    combined.push('\n');
    Ok(Some(combined))
}

fn render_block(asset_id: &str, sha256: &str, content: &str) -> String {
    let body = content.trim_end_matches('\n');
    if body.is_empty() {
        format!(
            "{}\n{}",
            start_marker(asset_id, sha256),
            end_marker(asset_id)
        )
    } else {
        format!(
            "{}\n{}\n{}",
            start_marker(asset_id, sha256),
            body,
            end_marker(asset_id)
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn managed_section_upsert_extract_update_and_remove_preserve_user_content() {
        let p = Path::new("AGENTS.md");
        let base = "# My Manual Instructions\n\nKeep code clean.\n";

        let with_one =
            upsert_managed_section(base, "rust-rules", "a1", "Use cargo clippy.\n", p).unwrap();
        assert!(with_one.contains("# My Manual Instructions"));
        assert_eq!(
            extract_managed_section(&with_one, "rust-rules", p)
                .unwrap()
                .as_deref(),
            Some("Use cargo clippy.\n")
        );

        let with_two =
            upsert_managed_section(&with_one, "git-rules", "b2", "Conventional commits.\n", p)
                .unwrap();
        assert_eq!(
            extract_managed_section(&with_two, "rust-rules", p)
                .unwrap()
                .as_deref(),
            Some("Use cargo clippy.\n")
        );
        assert_eq!(
            extract_managed_section(&with_two, "git-rules", p)
                .unwrap()
                .as_deref(),
            Some("Conventional commits.\n")
        );

        // Idempotent update of first section
        let updated = upsert_managed_section(
            &with_two,
            "rust-rules",
            "a1b",
            "Use cargo clippy --all-targets.\n",
            p,
        )
        .unwrap();
        assert_eq!(
            extract_managed_section(&updated, "rust-rules", p)
                .unwrap()
                .as_deref(),
            Some("Use cargo clippy --all-targets.\n")
        );
        assert_eq!(
            extract_managed_section(&updated, "git-rules", p)
                .unwrap()
                .as_deref(),
            Some("Conventional commits.\n")
        );

        // Remove first, second + manual remain intact
        let after_rm1 = remove_managed_section(&updated, "rust-rules", p)
            .unwrap()
            .unwrap();
        assert!(extract_managed_section(&after_rm1, "rust-rules", p)
            .unwrap()
            .is_none());
        assert!(after_rm1.contains("# My Manual Instructions"));
        assert!(after_rm1.contains("Conventional commits."));

        // Removing the sole section from a managed-only file yields None
        let solo = upsert_managed_section("", "only", "ab", "Hello\n", p).unwrap();
        assert!(remove_managed_section(&solo, "only", p).unwrap().is_none());
    }

    #[test]
    fn rejects_malformed_managed_markers() {
        let p = Path::new("AGENTS.md");
        let broken = "<!-- vaulty:managed id=\"broken\" sha256=\"abc\" -->\nno closing tag\n";
        assert!(matches!(
            upsert_managed_section(broken, "broken", "def", "new", p),
            Err(AssetError::MalformedManagedSection { .. })
        ));
    }
}
