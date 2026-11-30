//! `flowspecctl`: the command-line front end for the flowspec-agent's unix socket.
//!
//! Operators use it to add, replace, withdraw, dump and flush FlowSpec rules;
//! each invocation builds one newline-delimited JSON request, sends it to the
//! agent's socket and renders the reply.
//!
//! Invariant: the process exit status is the reply's `ok` flag — a rule the
//! agent refused exits non-zero even when the request itself was well formed.

use std::process::ExitCode;

use clap::Parser;
use flowspec_ctl::args::Args;
use flowspec_ctl::client;

fn main() -> ExitCode {
    match run() {
        Ok(output) => {
            print!("{}", output.stdout);
            eprint!("{}", output.stderr);
            if output.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("flowspecctl: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<client::Output> {
    let args = Args::parse();
    let request = args.request()?;
    let response = client::send(&args.socket, &request)?;
    client::render(&request, &response)
}
