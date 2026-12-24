// SPDX-License-Identifier: AGPL-3.0-or-later
//! The system's DNS resolver, and TXT lookups for domain verification.

use std::{future::Future, net::IpAddr};

use hickory_resolver::{
    ResolverBuilder, TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::RData,
};

/// A resolver that asks the system's name servers. On macOS hickory refuses the whole configuration for one name server
/// with an interface (`fe80::1%en0`, as routers announce it); then the servers of `/etc/resolv.conf` are taken that can
/// be asked without one.
pub fn system_resolver() -> Result<ResolverBuilder<TokioRuntimeProvider>, String> {
    TokioResolver::builder_tokio().or_else(|error| {
        let servers = name_servers(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
        if servers.is_empty() {
            return Err(error.to_string());
        }
        let servers = servers.into_iter().map(NameServerConfig::udp_and_tcp).collect();
        let config = ResolverConfig::from_parts(None, vec![], servers);
        Ok(TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()))
    })
}

/// The name servers of `/etc/resolv.conf`'s text that can be asked without naming an interface.
fn name_servers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next()?.parse().ok()).flatten()
        })
        .filter(|server| !matches!(server, IpAddr::V6(server) if server.is_unicast_link_local()))
        .collect()
}

/// Looks up TXT records; each record's strings are joined into one value.
pub trait TxtLookup: Send + Sync {
    fn txt(&self, name: &str) -> impl Future<Output = Result<Vec<String>, String>> + Send;
}

/// The system's DNS resolver.
#[derive(Debug, Clone)]
pub struct DnsResolver(TokioResolver);

impl DnsResolver {
    pub fn from_system() -> Result<Self, String> {
        Ok(Self(system_resolver()?.build().map_err(|error| error.to_string())?))
    }
}

impl TxtLookup for DnsResolver {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        let lookup = self.0.txt_lookup(name).await.map_err(|error| format!("{name}: {error}"))?;
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => {
                    Some(txt.txt_data.iter().map(|part| String::from_utf8_lossy(part).into_owned()).collect())
                }
                _ => None,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_servers_that_need_an_interface_are_left_out() {
        let text = "# nameserver 192.0.2.9\nsearch lan\nnameserver fe80::1%en0\nnameserver fe80::1\nnameserver 192.0.2.1\n\
                    nameserver\t2001:db8::1 # home\nnameserver nonsense\nnameserver\n";
        assert_eq!(name_servers(text), ["192.0.2.1", "2001:db8::1"].map(|server| server.parse::<IpAddr>().unwrap()));
        assert!(name_servers("nameserver fe80::1%en0\n").is_empty());
    }
}
