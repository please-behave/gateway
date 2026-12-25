use std::process::ExitCode;

use anyhow::{Result, bail};

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {
            if let Err(error) = gateway::run().await {
                tracing::error!("{error:#}");
                return Ok(ExitCode::FAILURE);
            }
        }
        [command] if command == "healthcheck" => {
            // A health check reports its failure on a single line.
            if let Err(error) = gateway::healthcheck().await {
                eprintln!("{error:#}");
                return Ok(ExitCode::FAILURE);
            }
        }
        [command, sender] if command == "keygen" => {
            let Some(sender) = sender.to_str() else {
                bail!("sender must be valid UTF-8");
            };
            gateway::keygen(sender)?;
        }
        _ => bail!("usage: gateway [keygen <sender> | healthcheck]"),
    }
    Ok(ExitCode::SUCCESS)
}
