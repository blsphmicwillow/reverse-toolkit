//! Shared HTTP client for every networked feature (model download, updater, recon, threat
//! intel, GitHub). It connects over IPv4 first and falls back to IPv6, each attempt with a
//! connect timeout. Without this, a network where IPv6 resolves but does not route (common
//! at home) hangs forever: the resolver lists IPv6 first and the OS connect never returns.

use std::time::Duration;
use ureq::config::IpFamily;
use ureq::http::Response;
use ureq::{Agent, Body, Error};

const CONNECT: Duration = Duration::from_secs(10);

pub struct Client {
    v4: Agent,
    v6: Agent,
}

fn agent(family: IpFamily, total: Option<Duration>) -> Agent {
    ureq::config::Config::builder()
        .ip_family(family)
        .timeout_connect(Some(CONNECT))
        .timeout_global(total)
        .user_agent("reverse-toolkit")
        .build()
        .into()
}

impl Client {
    /// `total` caps the whole request (None for large downloads, which still get the
    /// connect timeout so a dead route fails instead of hanging).
    pub fn new(total: Option<Duration>) -> Self {
        Client { v4: agent(IpFamily::Ipv4Only, total), v6: agent(IpFamily::Ipv6Only, total) }
    }

    /// Run `req` over IPv4, then over IPv6 if IPv4 could not connect. HTTP status errors
    /// are answers, not connectivity problems, so they are returned without a retry.
    pub fn run(&self, req: impl Fn(&Agent) -> Result<Response<Body>, Error>) -> Result<Response<Body>, Error> {
        match req(&self.v4) {
            Err(e) if !is_answer(&e) => req(&self.v6).map_err(|e6| if is_answer(&e6) { e6 } else { e }),
            r => r,
        }
    }
}

fn is_answer(e: &Error) -> bool {
    matches!(e, Error::StatusCode(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_only_on_connectivity_errors() {
        let c = Client::new(Some(Duration::from_secs(1)));
        let calls = std::cell::Cell::new(0);
        let r = c.run(|_| {
            calls.set(calls.get() + 1);
            Err(Error::StatusCode(404))
        });
        assert!(matches!(r, Err(Error::StatusCode(404))));
        assert_eq!(calls.get(), 1, "a 404 is an answer: no IPv6 retry");

        calls.set(0);
        let r = c.run(|_| {
            calls.set(calls.get() + 1);
            Err(Error::HostNotFound)
        });
        assert!(matches!(r, Err(Error::HostNotFound)));
        assert_eq!(calls.get(), 2, "connectivity failure retries over IPv6");
    }
}
