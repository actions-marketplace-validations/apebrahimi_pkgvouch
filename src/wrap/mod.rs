use std::process::{Command, Stdio};

use crate::output::{exit_code, Envelope, Status};
use crate::policy::PolicyEngine;

/// Evaluates the wrapped command before invoking the native package manager.
/// Returns `(Envelope, final_exit_code)` where the wrapped binary is executed
/// ONLY when verification returns `Status::Ok` or `Status::Warn`.
pub async fn run_wrapped(
    engine: &PolicyEngine,
    cmd_args: &[String],
    quiet: bool,
) -> (Envelope, i32) {
    if cmd_args.is_empty() {
        let env = Envelope::new(Status::Error, "wrap requires a command after `--`.");
        return (env, 2);
    }

    let joined = shell_join(cmd_args);
    let env = engine.evaluate_shell_command(&joined).await;
    if matches!(env.status, Status::Fail | Status::Error) {
        let code = exit_code(env.status, false);
        return (env, code);
    }

    if !quiet {
        eprintln!("[pkgvouch] {}", env.summary);
    }

    let status = Command::new(&cmd_args[0])
        .args(&cmd_args[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    match status {
        Ok(st) => {
            let code = st.code().unwrap_or(1);
            (env, code)
        }
        Err(err) => {
            let err_env = Envelope::new(
                Status::Error,
                format!("Failed to spawn wrapped command '{}': {err}", cmd_args[0]),
            );
            (err_env, 2)
        }
    }
}

fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.contains(' ') || a.contains('\t') || a.contains(';') {
                format!("'{}'", a.replace('\'', "'\\''"))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
