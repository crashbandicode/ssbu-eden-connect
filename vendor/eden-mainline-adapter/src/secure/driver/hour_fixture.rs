//! The full hour while a code is on the screen: a player at home finds the host by its address in the LAN words alone,
//! and looks for them under the hour its own clock shows when it starts.
use super::*;

/// 11:00:00, and the seconds before and after it.
const HOUR: u64 = 39_600;

fn random(out: &mut [u8]) -> io::Result<()> { out.fill(0x53); Ok(()) }

fn seat(side: Side, utc: u64) -> Box<SecureRendezvous> {
    let dht = Rendezvous(crate::room::Room::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), &[], false).unwrap());
    let own = Ipv4Addr::new(192, 168, 1, if matches!(side, Side::Host) { 2 } else { 3 });
    let lan = LanConfig::new(own, Ipv4Addr::new(255, 255, 255, 0)).map(LanConfig::without_broadcast);
    let mut clock = WorkerClock::new(0);
    clock.fixed = Some(0);
    SecureRendezvous::new_timed(dht, side, RoomCode::parse([b'1'; 8]).unwrap(), lan, utc, clock, &mut random).unwrap()
}

/// How many of the three words a player looks for are published.
fn found(host: &SecureRendezvous, guest: &SecureRendezvous) -> usize {
    let targets = host.dht.0.fixture_targets().1;
    guest.routes.peer_lan.iter().filter(|id| targets.contains(&(mainline::Id::from(**id), true))).count()
}

/// A Switch opened a room at 10:59:58; 3 of 3 joins at home failed after the full hour (2027-01-01).
#[test]
fn a_player_at_home_finds_the_host_on_both_sides_of_the_full_hour() {
    // What a player looks for depends on the hour of its clock only.
    let guests = [seat(Side::Guest, HOUR - 1), seat(Side::Guest, HOUR)];
    let mut missed = Vec::new();
    for opened in [-10_i64, 5] {
        // Seconds the clocks of the host and the player are ahead of the true time, up to 30 apart.
        for (ahead, guest_ahead) in [(0, 0), (30, 0), (-30, 0), (0, 30), (0, -30), (15, -15), (-15, 15)] {
            let utc = |at: i64| HOUR.checked_add_signed(at + ahead).unwrap();
            let mut host = seat(Side::Host, utc(opened));
            host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
            for at in opened..opened + 200 {
                let now = (at - opened) as u64 * 1_000;
                host.clock.fixed = Some(now);
                host.tick(utc(at), now, &mut random).unwrap();
                // The code has to be read and typed.
                if at < opened + 2 { continue; }
                let guest = &guests[usize::from(at + guest_ahead >= 0)];
                if found(&host, guest) != 3 { missed.push((opened, ahead, guest_ahead, at)); }
                // One more set than in the middle of an hour, and only around the change.
                let sets = guests.iter().map(|guest| found(&host, guest)).sum::<usize>() / 3;
                assert!(sets == 1 || sets == 2 && (at + ahead).abs() <= 61, "{sets} sets, {at} s, host {ahead} s ahead");
            }
        }
    }
    let first: Vec<_> = missed.iter().take(4).collect();
    assert!(missed.is_empty(), "{} starts without the address (opened, host ahead, player ahead, at): {first:?}", missed.len());
}

/// The address at home can change in that minute: both hours name the new one.
#[test]
fn a_new_address_at_home_goes_out_under_both_hours() {
    let guests = [seat(Side::Guest, HOUR - 1), seat(Side::Guest, HOUR)];
    let mut host = seat(Side::Host, HOUR - 10);
    host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
    // The last two bytes of the address, masked.
    let word = |host: &SecureRendezvous, guest: &SecureRendezvous| host.dht.0.fixture_publication(guest.routes.peer_lan[1].into());
    let tick = |host: &mut SecureRendezvous, now: u64| {
        host.clock.fixed = Some(now);
        host.tick(HOUR - 10 + now / 1_000, now, &mut random).unwrap();
    };
    for now in [0, 1_000, 2_000] { tick(&mut host, now); }
    let before = guests.each_ref().map(|guest| word(&host, guest));
    assert!(before.iter().all(Option::is_some), "{before:?}");
    assert!(host.lan_now(LanConfig::new(Ipv4Addr::new(192, 168, 1, 9), Ipv4Addr::new(255, 255, 255, 0)).unwrap()));
    tick(&mut host, 3_000);
    for (guest, before) in guests.iter().zip(before) {
        assert_eq!(word(&host, guest).map(|after| after ^ 2 ^ 9), before);
    }
}
