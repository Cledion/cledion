//! Writes the JSON Schema of every file `cledion-audit` writes; with `CHECK` set, fails on drift.

fn main() -> std::process::ExitCode {
    let dir = std::env::args()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(cledion_kit::schemas::default_dir);
    match cledion_kit::schemas::write_or_check(&dir, std::env::var_os("CHECK").is_some()) {
        Ok(()) => {
            println!("audit schemas: ok ({})", dir.display());
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
