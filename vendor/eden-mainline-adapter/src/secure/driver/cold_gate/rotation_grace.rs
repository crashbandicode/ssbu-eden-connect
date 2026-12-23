use super::*;

// A deliberately short fixture lease makes a stopped publication disappear
// within grace without waiting for the public DHT's longer issuer leases.
const REPLICA_TTL: u64 = 45_000;
const ROTATION_UTC: u64 = 39_480;
const INVITE: [u8; 8] = [b'1'; 8];

struct Fixture {
    wire: Arc<Mutex<Network>>,
    seeds: Vec<SocketAddrV4>,
    origin: Instant,
    utc: u64,
    next_entropy: u8,
    _restore: RestoreClock,
}

impl Fixture {
    fn new(utc: u64) -> Self {
        let (wire, seeds) = network(Shape::WanLanOff, 6);
        wire.lock().unwrap().replica_ttl = Some(REPLICA_TTL);
        Self { wire, seeds, origin: Instant::now(), utc, next_entropy: 1, _restore: RestoreClock }
    }

    fn room(&mut self, side: Side, now: u64) -> Box<SecureRendezvous> {
        mainline::eden_set_test_time(Some(self.origin + Duration::from_millis(now)));
        let seat = usize::from(matches!(side, Side::Guest));
        let socket = Socket(self.wire.clone(), seat);
        let dht = Rendezvous::new(socket, &self.seeds).unwrap();
        let utc = self.utc + now / 1_000;
        let mut clock = WorkerClock::new(now);
        clock.fixed = Some(now);
        let mut room = SecureRendezvous::new_timed(
            dht, side, RoomCode::parse(INVITE).unwrap(), None, utc, clock,
            &mut |out: &mut [u8]| entropy(&mut self.next_entropy, out),
        ).unwrap();
        room.routing_start(RoutingStart::Cold, &[], utc).unwrap();
        room
    }

    fn advance(&self, now: u64) {
        mainline::eden_set_test_time(Some(self.origin + Duration::from_millis(now)));
        self.wire.lock().unwrap().advance(now);
    }

    fn tick(&mut self, room: &mut SecureRendezvous, now: u64) {
        room.tick(self.utc + now / 1_000, now, &mut |out: &mut [u8]| {
            entropy(&mut self.next_entropy, out)
        }).unwrap();
        // The fixture never needs to retain the trace ring between ticks.
        while let Some(entry) = room.next_mark() {
            assert_ne!(entry.step, mark::OVERFLOW);
        }
    }

    fn start_host(&mut self) -> (Box<SecureRendezvous>, u64) {
        let mut host = self.room(Side::Host, 0);
        self.wire.lock().unwrap().shared = host.routes.peer;
        for now in (0..4_000).step_by(STEP as usize) {
            self.advance(now);
            self.tick(&mut host, now);
            if let Some(deadline) = host.rotation.as_ref().unwrap().display_until {
                return (host, deadline);
            }
        }
        panic!("initial public display did not become ready")
    }
}

fn entropy(next: &mut u8, out: &mut [u8]) -> io::Result<()> {
    out.fill(*next);
    *next = next.wrapping_add(1);
    Ok(())
}

fn most_recent_host_write(net: &Network, key: [u8; 20]) -> Option<u64> {
    net.published.iter().filter(|((_, target), _)| *target == key)
        .flat_map(|(_, values)| values)
        .filter_map(|replica| (replica.endpoint == net.public_endpoint(0)).then_some(replica.written))
        .max()
}

#[test]
fn both_public_epochs_refresh_the_previous_code_through_grace() {
    let mut fixture = Fixture::new(ROTATION_UTC);
    let (mut host, display_end) = fixture.start_host();
    let initial = host.routes.main;
    let adjacent = host.rotation.as_ref().unwrap().edge.as_ref().unwrap().routes.main;
    let grace_end = display_end + GRACE_MS;
    let opened = display_end - DISPLAY_MS;
    let mut last = {
        let net = fixture.wire.lock().unwrap();
        (net.sent[0], net.announces[0])
    };
    let mut minutes = Vec::new();
    for now in (opened + STEP..=grace_end).step_by(STEP as usize) {
        fixture.advance(now);
        fixture.tick(&mut host, now);
        let net = fixture.wire.lock().unwrap();
        if now <= display_end && (now - opened).is_multiple_of(60_000) {
            let next = (net.sent[0], net.announces[0]);
            minutes.push([next.0[0] - last.0[0], next.1 - last.1, next.0[1] - last.0[1]]);
            last = next;
        }
        if (display_end..grace_end).contains(&now) {
            for key in [initial, adjacent] {
                assert!(most_recent_host_write(&net, key).is_some(),
                    "a previous public key lost every replica at relative grace ms {}", now - display_end);
            }
        }
        if now + STEP == grace_end {
            for key in [initial, adjacent] {
                assert!(most_recent_host_write(&net, key).is_some_and(|at| at > display_end),
                    "a previous public key was never renewed during grace");
            }
        }
    }
    assert_eq!(minutes.len(), 5);
    assert!(host.rotation.as_ref().unwrap().grace.is_none());
    println!("idle DHT / announce (subset) / private packets per display minute: {minutes:?}");
}

#[test]
fn public_joins_cross_rotation_and_use_the_grace_deadline() {
    for (relative_to_display_end, hold_ms, ingress_open) in [
        (-100, 0, false),
        (48_000, 11_000, false),
        (59_000, 0, true),
    ] {
        let mut fixture = Fixture::new(ROTATION_UTC);
        let (mut host, display_end) = fixture.start_host();
        let join_at = display_end.checked_add_signed(relative_to_display_end).unwrap();
        let cutoff = display_end + GRACE_MS;
        let mut guest = None;
        let mut confirmed = false;
        for now in (display_end - DISPLAY_MS + STEP..cutoff).step_by(STEP as usize) {
            fixture.advance(now);
            if now == join_at {
                guest = Some(fixture.room(Side::Guest, now));
                let mut net = fixture.wire.lock().unwrap();
                net.open[1] = true;
                net.suppress_values_until[1] = now + hold_ms;
                // The last second only guarantees admission when a proof can
                // arrive in time. Open WAN ingress for this arm, while still
                // requiring the guest to discover the old value over the DHT.
                net.reached[0][1] = ingress_open;
            }
            fixture.tick(&mut host, now);
            if let Some(guest) = &mut guest {
                fixture.tick(guest, now);
                if now + STEP == display_end && relative_to_display_end < 0 {
                    assert!(fixture.wire.lock().unwrap().sent[1][1] > 0);
                }
                if guest.progress().handoff_ready {
                    let guest = guest.take_handoff().unwrap().authenticated;
                    let host = host.take_handoff().unwrap().authenticated;
                    assert!(host.session_key() == guest.session_key());
                    assert!(now >= display_end && now >= join_at + hold_ms);
                    println!("public join at {relative_to_display_end:+} ms: confirmed in {} ms", now - join_at);
                    confirmed = true;
                    break;
                }
            }
        }
        assert!(confirmed,
            "public join at {relative_to_display_end:+} ms did not confirm by cutoff");
    }
}

#[test]
fn a_guest_at_grace_minus_12_seconds_keeps_its_full_join_window() {
    let mut fixture = Fixture::new(ROTATION_UTC);
    let (mut host, display_end) = fixture.start_host();
    let cutoff = display_end + GRACE_MS;
    let join_at = cutoff - JOIN_WINDOW_MS;
    let mut guest = None;
    for now in (display_end - DISPLAY_MS + STEP..=cutoff).step_by(STEP as usize) {
        fixture.advance(now);
        if now == join_at {
            guest = Some(fixture.room(Side::Guest, now));
            let mut net = fixture.wire.lock().unwrap();
            net.open[1] = true;
            net.suppress_values_until[1] = cutoff + STEP;
        }
        fixture.tick(&mut host, now);
        if let Some(guest) = &mut guest {
            fixture.tick(guest, now);
            assert!(!guest.progress().handoff_ready);
            assert_eq!(guest.availability(now) == Availability::Open, now < cutoff);
        }
    }
}
