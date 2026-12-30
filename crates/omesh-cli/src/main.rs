//! `omesh` binary entrypoint.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match omesh_cli::cli::run_from_env().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
