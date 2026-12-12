//! Dispatch bodies for the observed SDK calls. Native output pointers belong to the
//! original function; only the selected backend gets access to the output buffer.
use crate::ldn::{Control, Ip, Network};

pub enum Hooks<'a> {
    Native,
    Room(&'a mut Control),
}
impl Hooks<'_> {
    pub fn get_state(&self, native: impl FnOnce() -> u32) -> u32 {
        match self {
            Self::Native => native(),
            Self::Room(c) => c.state() as u32,
        }
    }
    pub fn initialize(&mut self, native: impl FnOnce() -> u32) -> u32 {
        match self {
            Self::Native => native(),
            Self::Room(c) => {
                c.initialize();
                0
            }
        }
    }
    pub fn open_station(&mut self, native: impl FnOnce() -> u32) -> u32 {
        match self {
            Self::Native => native(),
            Self::Room(c) => status(c.open_station()),
        }
    }
    pub fn close_station(&mut self, native: impl FnOnce() -> u32) -> u32 {
        match self {
            Self::Native => native(),
            Self::Room(c) => status(c.close_station()),
        }
    }
    pub fn open_access_point(&mut self, native: impl FnOnce() -> u32) -> u32 {
        match self {
            Self::Native => native(),
            Self::Room(c) => status(c.open_ap()),
        }
    }
    pub fn create_network(
        &mut self,
        record: impl FnOnce() -> Network,
        native: impl FnOnce() -> u32,
    ) -> u32 {
        match self {
            Self::Native => native(),
            Self::Room(c) => status(c.create(&record())),
        }
    }
    pub fn get_network_info(
        &self,
        out: &mut Network,
        native: impl FnOnce(&mut Network) -> u32,
    ) -> u32 {
        match self {
            Self::Native => native(out),
            Self::Room(c) => match c.network() {
                Ok(n) => {
                    *out = *n;
                    0
                }
                Err(rc) => rc,
            },
        }
    }
    pub fn get_ipv4_address(
        &self,
        out: &mut u32,
        mask: &mut u32,
        room_mask: Ip,
        native: impl FnOnce(&mut u32, &mut u32) -> u32,
    ) -> u32 {
        match self {
            Self::Native => native(out, mask),
            Self::Room(c) => {
                *out = u32::from_be_bytes(c.ip());
                *mask = u32::from_be_bytes(room_mask);
                0
            }
        }
    }
    pub fn get_disconnect_reason(&self, native: impl FnOnce() -> i16) -> i16 {
        // No connected-station transitions in this control plane. Opening AP/station resets to None.
        match self {
            Self::Native => native(),
            Self::Room(_) => 0,
        }
    }
}
fn status(value: Result<(), u32>) -> u32 {
    value.err().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_return_and_output_are_untouched() {
        let mut h = Hooks::Native;
        let mut out = [0xa5; 0x480];
        assert_eq!(h.initialize(|| 13), 13);
        assert_eq!(h.open_station(|| 19), 19);
        assert_eq!(
            h.create_network(|| panic!("inactive virtual backend"), || 73),
            73
        );
        assert_eq!(
            h.get_network_info(&mut out, |p| {
                p[5] = 8;
                91
            }),
            91
        );
        assert_eq!((out[4], out[5]), (0xa5, 8));
    }
    #[test]
    fn room_outputs_written_only_on_success() {
        let mut state = Control::new([192, 168, 1, 2]);
        let mut h = Hooks::Room(&mut state);
        let mut out = [0xa5; 0x480];
        let (mut ip, mut mask) = (0, 0);
        assert_eq!(h.initialize(|| panic!()), 0);
        assert_eq!(
            h.get_network_info(&mut out, |_| panic!()),
            crate::ldn::BAD_STATE
        );
        assert_eq!(out, [0xa5; 0x480]);
        assert_eq!(
            h.get_ipv4_address(&mut ip, &mut mask, [255, 255, 0, 0], |_, _| panic!()),
            0
        );
        assert_eq!((ip, mask), (0xc0a80102, 0xffff0000));
        assert_eq!(h.open_access_point(|| panic!()), 0);
        assert_eq!(h.create_network(|| [7; 0x480], || panic!()), 0);
        assert_eq!(h.get_network_info(&mut out, |_| panic!()), 0);
        assert_eq!(out, [7; 0x480]);
    }
}
