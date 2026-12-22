use eden_mainline_adapter::*;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

fn run() -> Result<bool, ()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (contact_file, target_file, observation_file, lookup) = match args.as_slice() {
        [contacts, target] => (contacts, target, None, false),
        [contacts, target, mode, state] if mode == "publish" => (contacts, target, Some(Path::new(state)), false),
        [contacts, target, mode, state] if mode == "lookup" => (contacts, target, Some(Path::new(state)), true),
        _ => return Err(()),
    };
    let contacts = std::fs::read_to_string(contact_file).map_err(|_| ())?;
    let target = std::fs::read_to_string(target_file).map_err(|_| ())?;
    let hex = target.trim();
    if hex.len() != 40 || !hex.is_ascii() { return Err(()); }
    let mut key = [0; 20];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|_| ())?;
    }
    let mut seeds = Vec::new();
    let mut seen = HashSet::new();
    for line in contacts.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        if let Ok(addresses) = line.to_socket_addrs() {
            seeds.extend(addresses.filter_map(|address| match address {
                SocketAddr::V4(addr) if seen.insert(addr) => Some(Endpoint::from(addr)),
                _ => None,
            }).take(64_usize.saturating_sub(seeds.len())));
        }
    }
    if seeds.is_empty() { return Err(()); }
    let config = Config {
        version: 1, size: std::mem::size_of::<Config>() as u32,
        bind: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into(), lan: 0, reserved: 0,
    };
    let mut handle = ptr::null_mut();
    if unsafe { eden_dht_start(&config, seeds.as_ptr(), seeds.len() as u32, &mut handle) } != 0 {
        return Err(());
    }

    let trace = (|| {
        let status = if lookup {
            unsafe { eden_dht_lookup(handle, key.as_ptr(), 1) }
        } else {
            unsafe { eden_dht_announce(handle, key.as_ptr(), 1, 0, 1) }
        };
        if status != 0 { return Err(()); }
        let start = Instant::now();
        let mut events: [Event; 64] = std::array::from_fn(|_| Event::default());
        let mut values = [Endpoint::default(); 128];
        let mut raw = [0; 512];
        let mut summary = Poll::default();
        let mut first_token = None;
        let mut first_send = None;
        let mut first_ack = None;
        let mut issuers = HashSet::new();
        let mut sends = 0;
        let mut observed = HashMap::new();
        let mut published = HashSet::new();
        let mut first_value = None;
        let mut first_exact_match = None;
        let mut received_values = HashMap::new();
        while start.elapsed() < Duration::from_secs(8) {
            let result = unsafe { eden_dht_poll(handle, events.as_mut_ptr(), 64, values.as_mut_ptr(),
                128, raw.as_mut_ptr(), 512, &mut summary) };
            if !matches!(result, 0 | 4) { return Err(()); }
            for event in events.iter().take(summary.event_count as usize) {
                let issuer = (event.node_id, SocketAddrV4::from(event.issuer));
                match event.kind {
                    1 if !lookup && observation_file.is_some() => {
                        observed.insert(issuer, SocketAddrV4::from(event.observed));
                    }
                    2 if lookup => {
                        first_value.get_or_insert(event.time_ms);
                        let offset = event.value_offset as usize;
                        for value in &values[offset..offset + event.value_count as usize] {
                            received_values.entry(SocketAddrV4::from(*value)).or_insert(event.time_ms);
                        }
                    }
                    4 => { first_token.get_or_insert(event.time_ms); }
                    5 => { first_send.get_or_insert(event.time_ms); sends += 1; }
                    6 => {
                        first_ack.get_or_insert(event.time_ms);
                        issuers.insert(issuer);
                        if let (Some(path), Some(endpoint)) = (observation_file, observed.get(&issuer)) {
                            if published.insert(*endpoint) { write_observations(path, &published)?; }
                        }
                    }
                    _ => {}
                }
            }
            if lookup {
                if let Some(text) = observation_file.and_then(|path| std::fs::read_to_string(path).ok()) {
                    first_exact_match = text.lines().filter_map(|line| line.parse().ok())
                        .filter_map(|endpoint: SocketAddrV4| received_values.get(&endpoint).copied()).min();
                    if first_exact_match.is_some() { break; }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if lookup {
            println!("first_value_ms={first_value:?} first_exact_match_ms={first_exact_match:?} dropped_events={}",
                summary.dropped_events);
            return Ok(first_exact_match.is_some());
        }
        println!("first_token_ms={first_token:?} first_announce_ms={first_send:?} first_ack_ms={first_ack:?}");
        println!("announces={sends} unique_ack_issuers={} dropped_events={}", issuers.len(), summary.dropped_events);
        Ok(first_ack.is_some())
    })();
    if unsafe { eden_dht_stop(&mut handle) } != 0 { return Err(()); }
    trace
}

fn write_observations(path: &Path, endpoints: &HashSet<SocketAddrV4>) -> Result<(), ()> {
    use std::io::Write;
    let temporary = path.with_extension("writing");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary).map_err(|_| ())?;
    for endpoint in endpoints {
        writeln!(file, "{endpoint}").map_err(|_| ())?;
    }
    std::fs::rename(temporary, path).map_err(|_| ())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::from(1),
        Err(()) => {
            eprintln!("publication runner setup or runtime failure");
            std::process::ExitCode::from(2)
        }
    }
}
