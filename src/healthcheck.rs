use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, ensure};

const TIMEOUT: Duration = Duration::from_secs(2);

/// Asks the instance that listens at the configured port whether it is ready.
pub async fn healthcheck() -> Result<()> {
    let bind_addr = crate::bind_addr()?;
    let loopback = match bind_addr {
        SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
        SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
    };
    let url = format!(
        "http://{}/readyz",
        SocketAddr::new(loopback, bind_addr.port())
    );
    let response = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .build()
        .context("failed to prepare the readiness request")?
        .get(url)
        .send()
        .await
        .context("readiness request failed")?;
    let status = response.status();
    ensure!(status.is_success(), "readiness answered {status}");
    Ok(())
}
