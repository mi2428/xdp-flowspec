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
