//! Addresses and blocks of addresses, and the names that mean "this machine".

use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;

/// A list longer than this is a firewall, not a list of the places somebody works from.
pub const MAX_NETWORKS: usize = 100;

/// The address as rules compare it: IPv4 however it was carried, and one address for this machine.
pub fn canonical(ip: IpAddr) -> IpAddr {
    let ip = ip.to_canonical();

    if ip.is_loopback() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        ip
    }
}

/// Read the addresses and the CIDR blocks of a text, separated by spaces, commas or line breaks.
/// Fails with the reason, in words.
pub fn parse_list(text: &str) -> Result<Vec<IpNet>, String> {
    let mut networks = Vec::new();

    for entry in text.split(|character: char| character.is_whitespace() || ",;".contains(character)) {
        if entry.is_empty() {
            continue;
        }

        let network = parse(entry).ok_or_else(|| {
            let entry: String = entry.chars().take(60).collect();

            format!("« {entry} » n'est ni une adresse IP ni un bloc comme 203.0.113.0/24.")
        })?;

        if network.prefix_len() == 0 {
            return Err(format!(
                "{network} ouvre le panel à tout le monde. Vide plutôt la liste."
            ));
        }

        if !networks.contains(&network) {
            networks.push(network);
        }

        if networks.len() > MAX_NETWORKS {
            return Err(format!("La liste ne peut pas dépasser {MAX_NETWORKS} adresses."));
        }
    }

    Ok(networks)
}

/// An address, or a block without what is after its prefix: 192.168.1.20/24 is 192.168.1.0/24.
pub fn parse(entry: &str) -> Option<IpNet> {
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some(IpNet::from(canonical(ip)));
    }

    let network: IpNet = entry.parse().ok()?;

    Some(match network.addr() {
        ip if ip.is_loopback() && network.prefix_len() == network.max_prefix_len() => IpNet::from(canonical(ip)),
        // ::ffff:203.0.113.0/120 would never match: the addresses compared to it are IPv4.
        IpAddr::V6(ip) if network.prefix_len() >= 96 && ip.to_ipv4_mapped().is_some() => {
            IpNet::new(ip.to_canonical(), network.prefix_len() - 96).ok()?.trunc()
        }
        _ => network.trunc(),
    })
}

pub fn contain(networks: &[IpNet], ip: IpAddr) -> bool {
    let ip = canonical(ip);

    networks.iter().any(|network| network.contains(&ip))
}

/// As people write it: without "/32" after a lone address.
pub fn describe(network: &IpNet) -> String {
    if network.prefix_len() == network.max_prefix_len() {
        network.addr().to_string()
    } else {
        network.to_string()
    }
}

/// Whether a host name can only mean the machine the browser runs on.
pub fn is_local_name(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();

    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Vec<String> {
        parse_list(text).unwrap().iter().map(describe).collect()
    }

    #[test]
    fn a_list_takes_addresses_and_blocks_of_both_families() {
        assert_eq!(
            read("203.0.113.7\n192.168.1.20/24, 2001:db8::1  2001:db8:1::5/48;203.0.113.7"),
            ["203.0.113.7", "192.168.1.0/24", "2001:db8::1", "2001:db8:1::/48"]
        );
        assert_eq!(read(" \n "), Vec::<String>::new());
        assert_eq!(
            read("::ffff:203.0.113.7 ::ffff:203.0.113.0/120"),
            ["203.0.113.7", "203.0.113.0/24"]
        );
    }

    #[test]
    fn a_list_refuses_what_is_not_an_address_and_what_means_everybody() {
        for text in [
            "maison",
            "203.0.113.300",
            "203.0.113.0/33",
            "0.0.0.0/0",
            "::/0",
            "::ffff:0.0.0.0/96",
            "10.0.0.1/",
        ] {
            assert!(parse_list(text).is_err(), "{text}");
        }

        let long: String = (0..=100).map(|last| format!("10.0.0.{last} ")).collect();
        assert!(parse_list(&long).is_err());
    }

    #[test]
    fn an_address_is_found_however_it_is_carried() {
        let networks = parse_list("203.0.113.0/24 2001:db8::/32 ::1").unwrap();
        let contains = |ip: &str| contain(&networks, ip.parse().unwrap());

        assert!(contains("203.0.113.9") && contains("::ffff:203.0.113.9") && contains("2001:db8:5::1"));
        assert!(contains("127.0.0.1") && contains("::1"));
        assert!(!contains("203.0.114.9") && !contains("2001:db9::1"));
    }

    #[test]
    fn only_the_names_of_this_machine_are_local() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "[::1]", "panel.localhost"] {
            assert!(is_local_name(host), "{host}");
        }

        for host in [
            "localhost.example.com",
            "192.168.1.4",
            "notlocalhost",
            "127.0.0.1.nip.io",
            "",
        ] {
            assert!(!is_local_name(host), "{host}");
        }
    }
}
