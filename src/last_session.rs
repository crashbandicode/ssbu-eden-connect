//! last-host.txt originally contained just the last joined IPv4 endpoint.
use crate::{model::RoomSeats, proxy::Profile};
use crate::menu_model::{ConnectBy, RoomType, Service, SignInVia};
use crate::game_integration::smash::new_code_input::RefreshButton;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::net::SocketAddrV4;
use std::num::NonZeroU16;

pub(crate) const DEFAULT_PORT: u16 = 24872;

pub(crate) struct LastSession {
    pub join: Option<SocketAddrV4>,
    pub host_port: u16,
    pub host_seats: RoomSeats,
    pub private_join: Option<SocketAddrV4>,
    pub private_port: u16,
    pub host_profile: Profile,
    pub join_profile: Profile,
    /// 0.3.2 menu (Ruling 1315). Files before it have none of these keys: Connect by is Room
    /// Code, the room type follows the last joined room's players (OpenSmash: the Yuzu room),
    /// volunteering stays off, Online Settings shows OpenSmash signing in by QR code.
    pub connect_by: ConnectBy,
    pub room_type: RoomType,
    pub volunteering: bool,
    pub settings_service: Service,
    pub sign_in_via: SignInVia,
    /// 0.3.4: the host's button for a new room code; L3 in a file without it.
    pub refresh_button: RefreshButton,
}

impl LastSession {
    pub fn parse(text: &str) -> Self {
        let mut lines = text.lines();
        let join = lines.next().and_then(|line| line.trim().parse().ok());
        let mut last = Self { join, private_join:None, private_port:crate::relay::PORT, host_port: DEFAULT_PORT, host_seats: RoomSeats::MAX, join_profile: Profile::Eden, host_profile: Profile::Eden,
            connect_by: ConnectBy::Code, room_type: RoomType::Eden, volunteering: false, settings_service: Service::OpenSmash, sign_in_via: SignInVia::Qr, refresh_button: RefreshButton::L3 };
        let mut room_type = None;
        for line in lines {
            match line.split_once('=') {
                Some(("private_join",v)) => last.private_join=v.parse::<SocketAddrV4>().ok().filter(|to|to.port()!=0),
                Some(("private_port",v)) => last.private_port=v.parse::<NonZeroU16>().map_or(crate::relay::PORT,NonZeroU16::get),
                Some(("host_seats", v)) => last.host_seats = v.parse().ok().and_then(RoomSeats::new).unwrap_or(RoomSeats::MAX),
                Some(("host_port", v)) => last.host_port = v.parse::<NonZeroU16>().map_or(DEFAULT_PORT, NonZeroU16::get),
                Some(("join_players", "OpenSmash")) => last.join_profile = Profile::OpenSmash,
                Some(("host_players", "OpenSmash")) => last.host_profile = Profile::OpenSmash,
                Some(("connect_by", "ip")) => last.connect_by = ConnectBy::Ip,
                Some(("room_type", v)) => room_type = RoomType::from_key(v),
                Some(("volunteering", "on")) => last.volunteering = true,
                Some(("settings_service", "pando")) => last.settings_service = Service::Pando,
                Some(("refresh_code_button", v)) => last.refresh_button = RefreshButton::from_key(v).unwrap_or_default(),
                Some(("sign_in_via", "email")) => last.sign_in_via = SignInVia::Email,
                _ => (),
            }
        }
        last.room_type = room_type.unwrap_or(if last.join_profile == Profile::OpenSmash { RoomType::YuzuRoom } else { RoomType::Eden });
        last
    }

    pub fn encode(&self) -> String {
        let join = self.join.map(|to| to.to_string()).unwrap_or_default();
        format!("{join}\nhost_port={}\njoin_players={}\nhost_players={}\nprivate_join={}\nprivate_port={}\nhost_seats={}\nconnect_by={}\nroom_type={}\nvolunteering={}\nsettings_service={}\nsign_in_via={}\nrefresh_code_button={}\n",
            self.host_port, self.join_profile.name(), self.host_profile.name(), self.private_join.map(|to|to.to_string()).unwrap_or_default(),self.private_port,self.host_seats.get(),
            match self.connect_by { ConnectBy::Code => "code", ConnectBy::Ip => "ip" }, self.room_type.key(),
            if self.volunteering { "on" } else { "off" },
            match self.settings_service { Service::OpenSmash => "opensmash", Service::Pando => "pando" },
            match self.sign_in_via { SignInVia::Qr => "qr", SignInVia::Email => "email" }, self.refresh_button.key())
    }
}

// The serialized session is below 200 bytes. Leave room for older releases'
// ignored optional fields without allocating from an untrusted SD file size.
fn read_settings(path: &std::path::Path) -> std::io::Result<LastSession> {
    use std::io::{ErrorKind, Read};
    const LIMIT: usize = 4096;
    let mut text = String::new();
    std::fs::File::open(path)?.take(LIMIT as u64 + 1).read_to_string(&mut text)?;
    if text.len() > LIMIT { return Err(ErrorKind::InvalidData.into()); }
    Ok(LastSession::parse(&text))
}

// Skyline's std create_new checks existence before calling CreateFile and
// discards the latter's result. Reserve the staging name in one checked call.
#[cfg(target_os = "switch")]
fn reserve(path: &Path, size: usize) -> io::Result<()> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    match unsafe { skyline::nn::fs::CreateFile(path.as_ptr().cast(), size as i64) } as u32 {
        0 => Ok(()),
        0x402 => Err(io::ErrorKind::AlreadyExists.into()),
        other => Err(io::Error::from_raw_os_error(other as i32)),
    }
}

#[cfg(not(target_os = "switch"))]
fn reserve(path: &Path, _size: usize) -> io::Result<()> {
    fs::File::create_new(path).map(drop)
}

// Skyline's SD rename calls nn::fs::RenameFile and maps 0x402 to AlreadyExists.
// A hard link provides the same no-replace publication on the host filesystem.
#[cfg(target_os = "switch")]
use fs::rename as publish;
#[cfg(not(target_os = "switch"))]
use fs::hard_link as publish;

fn migrate(new: &Path, settings: &str) -> io::Result<bool> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    #[cfg(target_os = "switch")]
    let stamp = unsafe { skyline::nn::os::GetSystemTick() } as u64;
    #[cfg(not(target_os = "switch"))]
    let stamp = u64::from(std::process::id());
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    let temp = new.with_extension(format!("{stamp:x}-{sequence:x}.tmp"));
    reserve(&temp, settings.len())?;
    let result = (|| {
        let mut file = fs::OpenOptions::new().write(true).open(&temp)?;
        file.write_all(settings.as_bytes())?;
        file.sync_all()?;
        drop(file);
        publish(&temp, new)
    })();
    // A successful native rename consumed our staging name.
    let cleanup = if result.is_err() || !cfg!(target_os = "switch") {
        fs::remove_file(&temp)
    } else { Ok(()) };
    match result {
        Ok(()) => cleanup.map(|()| true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => cleanup.map(|()| false),
        Err(e) => Err(e),
    }
}

/// Read the active settings first. Only a missing destination consults the old file.
pub(crate) fn load<'a>(
    new: &std::path::Path, present: bool,
    legacy: impl FnOnce() -> std::io::Result<Option<&'a std::path::Path>>,
) -> std::io::Result<LastSession> {
    if present { return read_settings(new); }
    let Some(old) = legacy()? else { return Ok(LastSession::parse("")); };
    let last = read_settings(old)?;
    if migrate(new, &last.encode())? { Ok(last) } else { read_settings(new) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carry_over_once() {
        let dir = std::env::temp_dir().join(format!("smash-switch-migration-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old");
        let new = dir.join("new");
        for text in ["192.0.2.3:5000", "192.0.2.3:5000\nhost_port=5001\n"] {
            std::fs::write(&old, text).unwrap();
            load(&new, false, || Ok(Some(&old))).unwrap();
            let reopened = load(&new, true, || panic!("read legacy after migration")).unwrap();
            assert_eq!(reopened.encode(), LastSession::parse(text).encode());
            assert_eq!(std::fs::read_to_string(&new).unwrap(), LastSession::parse(text).encode());
            assert_eq!(std::fs::read_to_string(&old).unwrap(), text);
            std::fs::remove_file(&new).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_created_during_legacy_lookup_win() {
        let dir = std::env::temp_dir().join(format!("ssc-migration-race-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let old = dir.join("legacy");
        let new = dir.join("active");
        let foreign_temp = new.with_extension("tmp");
        fs::write(&old, "192.0.2.1:3000").unwrap();
        fs::write(&foreign_temp, "unrelated file").unwrap();
        let newer = "192.0.2.2:4000\nhost_port=4001\n";
        let loaded = load(&new, false, || {
            fs::write(&new, newer)?;
            Ok(Some(&old))
        }).unwrap();
        assert_eq!(loaded.encode(), LastSession::parse(newer).encode());
        assert_eq!(fs::read_to_string(&new).unwrap(), newer);
        assert_eq!(fs::read_to_string(&old).unwrap(), "192.0.2.1:3000");
        assert_eq!(fs::read_to_string(&foreign_temp).unwrap(), "unrelated file");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_settings_do_not_migrate_or_override_existing_settings() {
        let dir = std::env::temp_dir().join(format!("ssc-oversized-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old");
        let new = dir.join("new");
        std::fs::write(&old, vec![b'x'; 4097]).unwrap();
        let error = load(&new, false, || Ok(Some(&old))).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!new.exists());
        std::fs::rename(&old, &new).unwrap();
        let error = load(&new, true, || panic!("consulted legacy for present destination")).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::metadata(&new).unwrap().len(), 4097);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn host_seat_control_and_settings() {
        let mut saved = LastSession::parse("192.0.2.1:4000\nhost_port=5000\n");
        assert_eq!(saved.host_seats.get(), 8);
        assert_eq!(saved.host_seats.step(true).get(), 8);
        for n in (2..8).rev() {
            saved.host_seats = saved.host_seats.step(false);
            assert_eq!(saved.host_seats.get(), n);
            assert_eq!(LastSession::parse(&saved.encode()).host_seats, saved.host_seats);
            assert_eq!(saved.host_seats.step(true).get(), n + 1);
        }
        assert_eq!(saved.host_seats.step(false).get(), 2);
        for invalid in ["0", "1", "9", "256", "", "x"] {
            let loaded = LastSession::parse(&format!("192.0.2.1:4000\nhost_seats={invalid}\nhost_port=5000"));
            assert_eq!(loaded.host_seats.get(), 8);
            assert_eq!(loaded.host_port, 5000);
            assert_eq!(loaded.join.unwrap().port(), 4000);
        }
    }

    #[test]
    fn remembered_players_are_separate() {
        for (join, host) in [(Profile::Eden,Profile::OpenSmash),(Profile::OpenSmash,Profile::Eden)] {
            let mut saved = LastSession::parse("192.0.2.1:24872\nhost_port=24874\n");
            assert_eq!((saved.join_profile,saved.host_profile),(Profile::Eden,Profile::Eden));
            saved.join_profile = join;
            saved.host_profile = host;
            let next = LastSession::parse(&saved.encode());
            assert_eq!((next.join_profile,next.host_profile),(join,host));
        }
    }
    #[test]
    fn private_settings_are_independent() {
        let mut last=LastSession::parse("192.0.2.1:31000\nhost_port=31001\nprivate_port=0");
        assert_eq!(last.private_port,crate::relay::PORT);
        last.private_join=Some("192.0.2.2:41000".parse().unwrap());last.private_port=41001;
        let read=LastSession::parse(&last.encode());
        assert_eq!((read.join,read.host_port,read.private_join,read.private_port),(last.join,31001,last.private_join,41001));
    }
    /// 0.3.2: the menu's values round-trip; a file without them (every earlier release) maps to
    /// the defaults, its last joined players giving the room type; unknown words are defaults.
    #[test]
    fn menu_settings_carry_over_and_round_trip() {
        let old = LastSession::parse("192.0.2.1:24872\nhost_port=24874\njoin_players=OpenSmash\nhost_seats=4\n");
        assert_eq!((old.connect_by, old.room_type, old.volunteering, old.settings_service, old.sign_in_via),
                   (ConnectBy::Code, RoomType::YuzuRoom, false, Service::OpenSmash, SignInVia::Qr));
        assert_eq!(LastSession::parse("").room_type, RoomType::Eden);
        let mut last = LastSession::parse("192.0.2.1:24872\n");
        last.connect_by = ConnectBy::Ip;
        last.room_type = RoomType::OpenSmash;
        last.volunteering = true;
        last.settings_service = Service::Pando;
        last.sign_in_via = SignInVia::Email;
        let read = LastSession::parse(&last.encode());
        assert_eq!((read.connect_by, read.room_type, read.volunteering, read.settings_service, read.sign_in_via),
                   (ConnectBy::Ip, RoomType::OpenSmash, true, Service::Pando, SignInVia::Email));
        assert_eq!((read.join, read.host_port), (last.join, last.host_port));
        let odd = LastSession::parse("\nconnect_by=x\nroom_type=wii\nvolunteering=yes\nsettings_service=nintendo\nsign_in_via=fax\n");
        assert_eq!((odd.connect_by, odd.room_type, odd.volunteering, odd.settings_service, odd.sign_in_via),
                   (ConnectBy::Code, RoomType::Eden, false, Service::OpenSmash, SignInVia::Qr));
        assert!(last.encode().len() < 400);
    }

    /// Each choice survives a restart; a file of an earlier version and an unknown word give L3.
    #[test]
    fn the_refresh_button_round_trips_and_is_l3_without_a_choice() {
        for button in RefreshButton::ALL {
            let mut last = LastSession::parse("192.0.2.1:24872\n");
            last.refresh_button = button;
            let text = last.encode();
            assert!(text.contains(&format!("\nrefresh_code_button={}\n", button.key())), "{text}");
            assert_eq!(LastSession::parse(&text).refresh_button, button);
        }
        for text in ["", "192.0.2.1:24872\nvolunteering=on\n", "\nrefresh_code_button=zr\n", "\nrefresh_code_button=\n"] {
            assert_eq!(LastSession::parse(text).refresh_button, RefreshButton::L3);
        }
    }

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
