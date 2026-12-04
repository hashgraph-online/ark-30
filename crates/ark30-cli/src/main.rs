//! Actual ark executable; stdout JSON is exactly one redacted result object.
#![forbid(unsafe_code)]
use ark30_cli::{Application, Cli, CommandResult, Error, TerminalInteraction};
use clap::Parser;
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let json = args.iter().any(|a| a == "--json");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                print!("{error}");
                return;
            }
            if json {
                println!("{}", CommandResult::error_json("parse", Error::Arguments));
            } else {
                eprintln!("{}", Error::Arguments);
            }
            std::process::exit(Error::Arguments.exit_code());
        }
    };
    let json = cli.json;
    let result = (|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .map_err(|_| Error::Worker)?;
        runtime.block_on(async {
            let services = ark30_cli::load_hedera_services(&cli).await?;
            let app = Application::new(
                Box::new(TerminalInteraction::new(cli.password_stdin)),
                services,
                None,
            )?;
            app.execute(cli).await
        })
    })();
    match result {
        Ok(result) => {
            if json {
                println!("{}", result.json());
            } else {
                println!("{}", result.human());
            }
        }
        Err(error) => {
            if json {
                println!("{}", CommandResult::error_json("execute", error));
            } else {
                eprintln!("{error}");
            }
            std::process::exit(error.exit_code());
        }
    }
}
