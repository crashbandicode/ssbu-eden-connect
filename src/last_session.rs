//! last-host.txt originally contained just the last joined IPv4 endpoint.
use std::net::SocketAddrV4;
use std::num::NonZeroU16;

pub(crate) const DEFAULT_PORT: u16 = 24872;

pub(crate) struct LastSession {
    pub join: Option<SocketAddrV4>,
    pub host_port: u16,
}

impl LastSession {
    pub fn parse(text: &str) -> Self {
        let mut lines = text.lines();
        let join = lines.next().and_then(|line| line.trim().parse().ok());
        let host_port = lines.find_map(|line| line.strip_prefix("host_port="))
            .and_then(|value| value.parse::<NonZeroU16>().ok())
            .map_or(DEFAULT_PORT, NonZeroU16::get);
        Self { join, host_port }
    }

    pub fn encode(&self) -> String {
        let join = self.join.map(|to| to.to_string()).unwrap_or_default();
        format!("{join}\nhost_port={}\n", self.host_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_file_preserves_join_and_defaults_host() {
        let last = LastSession::parse("192.0.2.12:34567\n");
        assert_eq!(last.join.unwrap().port(), 34567);
        assert_eq!(last.host_port, DEFAULT_PORT);
    }

    #[test]
    fn host_port_survives_restart_independently_of_join() {
        let mut last = LastSession::parse("");
        last.host_port = 54321;
        let mut reopened = LastSession::parse(&last.encode());
        assert!(reopened.join.is_none());
        assert_eq!(reopened.host_port, 54321);
        reopened.join = Some("192.0.2.8:12345".parse().unwrap());
        let joined = LastSession::parse(&reopened.encode());
        assert_eq!(joined.host_port, 54321);
        assert_eq!(joined.join, reopened.join);
    }

    #[test]
    fn invalid_host_port_falls_back_without_losing_join() {
        for invalid in ["", "0", "65536", "abc", "-1"] {
            let last = LastSession::parse(&format!("192.0.2.2:44\nhost_port={invalid}"));
            assert_eq!(last.host_port, DEFAULT_PORT);
            assert_eq!(last.join.unwrap().port(), 44);
        }
    }
}
