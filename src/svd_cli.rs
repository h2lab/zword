use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use zword::{annotations, store, svd};

const MAX_ELF: u64 = 256 << 20;
const MAX_SVD: u64 = 32 << 20;

#[derive(clap::Args)]
pub(super) struct ExplainArgs {
    elf: PathBuf,
    /// Address of the selected function, in hexadecimal.
    #[arg(value_parser = super::parse_address)]
    entry: u64,
    #[arg(long)]
    svd: PathBuf,
    /// Also save the JSON report. Never replace a different existing file.
    #[arg(long, value_name = "FILE")]
    export: Option<PathBuf>,
    /// Append evidence at each transfer instruction, preserving existing comments.
    #[arg(long)]
    pub(super) comments: bool,
    #[arg(long, default_value = ".zword", value_name = "DIR")]
    store: PathBuf,
}

fn open_input(path: &Path, root: &Path) -> Result<(PathBuf, File)> {
    let absolute = std::path::absolute(path)?;
    let volume = absolute.ancestors().last().context("missing volume root")?;
    store::ImportRootAnchor::for_path_open(volume)?.resolve_file_outside_store(&absolute, root)
}

fn read_bounded(file: File, max: u64) -> Result<Vec<u8>> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= max,
        "expected a regular file of at most {max} bytes"
    );
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "input exceeds {max} bytes");
    Ok(data)
}

impl ExplainArgs {
    // Check the user-selected store before the bootstrap dispatcher can
    // substitute its native lease. Both roots must be excluded.
    pub(super) fn check_paths(&self, root: &Path) -> Result<()> {
        let destination = self
            .export
            .as_deref()
            .map(|output| {
                ensure!(output.file_name().is_some(), "export path must name a file");
                super::canonical_export_destination(output)
            })
            .transpose()?;
        if let (Some(output), Some(state)) = (&destination, store::trust::state_directory())
            && let Ok(state) = state.canonicalize()
        {
            ensure!(
                !output.starts_with(state),
                "export must be outside zword private state"
            );
        }
        if root.try_exists()? {
            let root = root.canonicalize()?;
            for path in [&self.elf, &self.svd] {
                ensure!(
                    !path.canonicalize()?.starts_with(&root),
                    "input must be outside the store"
                );
            }
            if let Some(output) = destination {
                ensure!(
                    !output.starts_with(root),
                    "export must be outside the store"
                );
            }
        } else if let Some(output) = destination
            && root.file_name().is_some()
            && let Ok(reserved) = super::canonical_export_destination(root)
        {
            ensure!(
                output != reserved,
                "export would replace the store location"
            );
        }
        Ok(())
    }

    pub(super) fn run(self) -> Result<()> {
        let (source, elf) = open_input(&self.elf, &self.store).context("opening ELF input")?;
        let (_, description) = open_input(&self.svd, &self.store).context("opening SVD input")?;
        let description = read_bounded(description, MAX_SVD)?;
        let (elf, id) = if self.comments {
            let snapshot = store::snapshot_input_from_file_reusing_verified(
                &source,
                elf,
                &self.store,
                MAX_ELF,
            )?;
            (File::open(snapshot.path)?, Some(snapshot.binary_id))
        } else {
            (elf, None)
        };
        let doc = svd::explain(&read_bounded(elf, MAX_ELF)?, self.entry, &description)?;
        let json = if let Some(path) = &self.export {
            self.check_paths(&self.store)?;
            let mut json = serde_json::to_vec(&doc)?;
            json.push(b'\n');
            export(path, &self.store, &json)
                .with_context(|| format!("exporting {}", path.display()))?;
            Some(json)
        } else {
            None
        };
        if let Some(id) = id {
            append_comments(
                &self.store,
                &id,
                doc["records"].as_array().context("missing SVD records")?,
            )?;
        }
        let mut stdout = std::io::BufWriter::new(std::io::stdout().lock());
        if let Some(json) = json {
            stdout.write_all(&json)?;
        } else {
            serde_json::to_writer(&mut stdout, &doc)?;
            stdout.write_all(b"\n")?;
        }
        stdout.flush()?;
        Ok(())
    }
}

fn export(path: &Path, store: &Path, json: &[u8]) -> Result<()> {
    ensure!(path.file_name().is_some(), "export path must name a file");
    #[cfg(target_os = "macos")]
    let _parent = zword::macos_path_trust::admit_output_parent(path, "SVD export directory")?;
    #[cfg(windows)]
    let (_directory, _pin) =
        zword::windows_path_trust::windows_profile::preflight_output_directory(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
    let path = super::canonical_export_destination(path)?;
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        ensure!(
            metadata.is_file() && metadata.len() == json.len() as u64,
            "export destination exists and differs"
        );
        let (_, file) = open_input(&path, store)?;
        ensure!(
            read_bounded(file, json.len() as u64)? == json,
            "export destination exists and differs"
        );
        return Ok(());
    }
    #[cfg(windows)]
    let mut file =
        zword::windows_path_trust::windows_profile::create_private_generated_file(&path)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.write(true).create_new(true).open(path)?
    };
    file.write_all(json)?;
    file.sync_all()?;
    Ok(())
}

fn append_comments(root: &Path, id: &str, records: &[Value]) -> Result<()> {
    let set = annotations::load_stored(root, id)?;
    let mut changes = BTreeMap::new();
    let kind = annotations::ADDRESS_COMMENT;
    for record in records {
        let key = record["site"]
            .as_str()
            .context("missing transfer address")?;
        let previous = set
            .get(kind, key)
            .and_then(|entry| entry.value.as_str())
            .unwrap_or("");
        let note = svd::render(record);
        let current = changes.get(key).map(String::as_str).unwrap_or(previous);
        if !current.lines().any(|line| line == note) {
            let value = changes.entry(key).or_insert_with(|| previous.to_owned());
            if !value.is_empty() && !value.ends_with('\n') {
                value.push('\n');
            }
            value.push_str(&note);
        }
    }
    if changes.is_empty() {
        return Ok(());
    }
    let edits = changes
        .into_iter()
        .map(|(key, value)| annotations::Edit::set(kind, key, value))
        .collect();
    let options = annotations::WriteOptions {
        by: annotations::Source::Agent,
        author: Some("svd-explain"),
        expected_revision: Some(set.revision()),
    };
    match annotations::apply_owned(root, id, edits, &options)? {
        annotations::Applied::Applied { .. } | annotations::Applied::Unchanged { .. } => Ok(()),
        annotations::Applied::Conflict { .. } => {
            bail!("annotations changed concurrently; no comments were applied")
        }
        annotations::Applied::Rejected { errors, .. } => {
            bail!("annotation batch rejected: {errors:?}")
        }
    }
}
