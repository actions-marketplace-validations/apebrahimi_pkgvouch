pub mod coords;
pub mod shell;

pub use coords::{normalize_pypi_name, parse_coord, Ecosystem, PackageCoord, SourceKind};
pub use shell::{parse_command, ParseOutcome, ShellHazard};
