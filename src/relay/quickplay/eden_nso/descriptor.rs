//! Provisioning for the fixed Yoga companion. No token or private key on disk.
use super::{BoundService, Destination, Role, Routes, ServiceId};
use crate::https::json;
use std::{ffi::CString, io, net::Ipv4Addr, num::NonZeroU32, str::FromStr};

pub const PUBLIC_CA: &str = "trust/companion-ca.pem";
pub struct Descriptor {
    pub routes: Routes,
    pub number: NonZeroU32,
    pub country: [u8; 2],
}

fn invalid() -> io::Error { io::ErrorKind::InvalidData.into() }
fn required<'a>(object: &'a [u8], field: &str) -> io::Result<&'a [u8]> {
    json::field(object, field)?.map(str::as_bytes).ok_or_else(invalid)
}
fn string(value: &[u8]) -> io::Result<String> {
    String::from_utf8(json::string(value)?.bytes().to_vec()).map_err(|_| invalid())
}
fn number<T: FromStr>(object: &[u8], field: &str) -> io::Result<T> {
    let text = std::str::from_utf8(required(object, field)?).map_err(|_| invalid())?;
    text.parse().map_err(|_| invalid())
}

fn destination(input: &[u8]) -> io::Result<Destination> {
    let role = match string(required(input, "role")?)?.as_str() {
        "Auth" => Role::Auth,
        "Secure" => Role::Secure,
        "NatPrimary" => Role::NatPrimary,
        "NatSecondary" => Role::NatSecondary,
        _ => return Err(invalid()),
    };
    let listener = required(input, "listener")?;
    let address = string(required(listener, "address")?)?.parse::<Ipv4Addr>().map_err(|_| invalid())?;
    let tls_name = json::field(input, "tls_name")?.map(|value| {
        CString::new(string(value.as_bytes())?).map_err(|_| invalid())
    }).transpose()?;
    Ok(Destination {
        role, name: string(required(input, "name")?)?.into(),
        guest_port: number(input, "guest_port")?,
        listener: std::net::SocketAddrV4::new(address, number(listener, "port")?), tls_name,
    })
}

impl Descriptor {
    pub fn parse(owner: BoundService, input: &[u8]) -> io::Result<Self> {
        if owner.service != ServiceId::EdenNso || number::<u32>(input, "schema_version")? != 1
            || string(required(input, "service")?)? != "eden-nso"
            || string(required(input, "trust_anchor")?)? != PUBLIC_CA {
            return Err(invalid());
        }
        let destinations = json::elements(required(input, "destinations")?, destination)?;
        let peers = match json::field(input, "allowed_peers")? {
            Some(array) => json::elements(array.as_bytes(), |v| {
                // Any unicast peer, private range or not (operator order 2026-12-20, Ruling 502).
                let ip = string(v)?.parse::<Ipv4Addr>().map_err(|_| invalid())?;
                crate::relay::unicast(ip).then_some(ip).ok_or_else(invalid)
            })?,
            None => Vec::new(),
        };
        let seat = required(input, "seat")?;
        let number: NonZeroU32 = number(seat, "number")?;
        // 13.0.5 Main+249298 constructs its native login with the default
        // NEX string builder. Main+1b3414 selects the unsigned decimal format.
        if string(required(seat, "login_name")?)? != number.to_string()
            || json::field(seat, "token")?.is_some() || json::field(seat, "expires")?.is_some() {
            return Err(invalid());
        }
        let country: [u8; 2] = string(required(seat, "country")?)?.as_bytes()
            .try_into().map_err(|_| invalid())?;
        if !country.iter().all(u8::is_ascii_uppercase) { return Err(invalid()); }
        let encoded = string(required(input, "leaf_sha256")?)?;
        if encoded.len() != 64 || !encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let mut digest = [0; 32];
        for (out, pair) in digest.iter_mut().zip(encoded.as_bytes().as_chunks::<2>().0.iter()) {
            *out = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| invalid())?, 16)
                .map_err(|_| invalid())?;
        }
        let mut routes = Routes::new(owner, destinations.into(), peers.into())?;
        routes.leaf_digest = Some(digest);
        Ok(Self { routes, number, country })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn descriptor_reads_the_declared_roles_and_refuses_persistent_token_or_other_trust() {
        let owner = BoundService { service: ServiceId::EdenNso, generation: NonZeroU32::MIN };
        let mut rows = String::new();
        for (i, role) in ["Auth", "Secure", "NatPrimary", "NatSecondary"].iter().enumerate() {
            if i != 0 { rows.push(','); }
            let tls = if i < 2 { r#","tls_name":"fixture.example""# } else { "" };
            write!(rows, r#"{{"role":"{role}","name":"{role}.example","guest_port":{},"listener":{{"address":"{}","port":{}}}{tls}}}"#,
                i+1, Ipv4Addr::new(10, 0, 0, 1), i+8).unwrap();
        }
        let pin = "ab".repeat(32);
        let source = format!(r#"{{"schema_version":1,"service":"eden-nso","trust_anchor":"{PUBLIC_CA}","leaf_sha256":"{pin}","destinations":[{rows}],"seat":{{"country":"US","number":1,"login_name":"1"}}}}"#);
        let parsed = Descriptor::parse(owner, source.as_bytes()).unwrap();
        assert_eq!(parsed.number, NonZeroU32::MIN);
        assert_eq!(parsed.country, *b"US");
        assert_eq!(parsed.routes.owner, owner);
        assert_eq!(parsed.routes.leaf_digest, Some([0xab; 32]));
        let addr = parsed.routes.entries[0].listener;
        let admitted = parsed.routes.verify_roles(std::sync::Arc::from(&b"CA"[..]), || Some(owner), |_, _| Ok(())).unwrap();
        assert_eq!(admitted.leaf_digest(owner, addr), Some([0xab; 32]));
        let mut fqdn = [0; 256];
        assert!(admitted.resolve_fqdn(owner, "AUTH.EXAMPLE.", &mut fqdn));
        assert_eq!(std::ffi::CStr::from_bytes_until_nul(&fqdn).unwrap().to_bytes(), b"Auth.example");
        assert!(!admitted.resolve_fqdn(owner, "other.example", &mut fqdn));
        assert!(!admitted.resolve_fqdn(owner, "Auth.example", &mut fqdn[..3]));
        for change in [
            source.replace(&pin, "ab"),
            source.replace("leaf_sha256", "absent"),
            source.replace(PUBLIC_CA, "../outside.pem"),
            source.replace(r#""country":"US""#, r#""country":"US","token":false"#),
            source.replace(r#""login_name":"1""#, r#""login_name":"01""#),
            source.replace("NatPrimary", "Secure"),
        ] {
            assert!(Descriptor::parse(owner, change.as_bytes()).is_err());
        }
    }
}
