pub mod inspector;

pub use inspector::{
    inspect_archive_bytes, inspect_inline_npm_scripts, inspect_tar_gz, inspect_zip,
    ArchiveInspection, ScriptRisk, MAX_ARCHIVE_BYTES, MAX_DECOMPRESSED_BYTES, MAX_ENTRIES,
};
