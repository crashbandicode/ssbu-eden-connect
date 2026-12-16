//! Stable destination and visit identity shared by the native Online adapters.
use std::num::NonZeroU32;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceId {
    Nintendo,
    OpenSmash,
    Internal,
    InternalSecondary,
    EdenRooms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundService {
    pub service: ServiceId,
    pub generation: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceScope {
    Stock,
    Closed,
    Private(BoundService),
}

pub struct Descriptor {
    pub id: ServiceId,
    pub banner: &'static str,
    pub solo: bool,
    pub battle_arenas: bool,
    pub rating: bool,
    pub rooms: bool,
}

impl Descriptor {
    const fn native(id: ServiceId, banner: &'static str) -> Self {
        Self { id, banner, solo: true, battle_arenas: true, rating: true, rooms: false }
    }
}

// Credentials and settings are resolved by the selected service's worker only.
// This table contains no addresses or account material.
pub const SERVICES: [Descriptor; 5] = [
    Descriptor::native(ServiceId::Nintendo, "Nintendo Online"),
    Descriptor::native(ServiceId::OpenSmash, "OpenSmash Online"),
    Descriptor::native(ServiceId::Internal, "OpenSmash Internal"),
    Descriptor::native(ServiceId::InternalSecondary, "OpenSmash Internal 2"),
    Descriptor {
        id: ServiceId::EdenRooms, banner: "Eden Rooms",
        solo: false, battle_arenas: false, rating: false, rooms: true,
    },
];

impl ServiceId {
    pub fn descriptor(self) -> &'static Descriptor { &SERVICES[self as usize] }

    /// Resolve availability once on the explicit selection. Never retry an
    /// admitted action against the next service if its original one fails.
    pub fn next_native(self, mut available: impl FnMut(ServiceId) -> bool) -> Self {
        let index = self as usize;
        for step in 1..SERVICES.len() {
            let entry = &SERVICES[(index + step) % SERVICES.len()];
            if entry.solo && (entry.id == Self::Nintendo || available(entry.id)) {
                return entry.id;
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selecting_cycles_configured_native_services_only() {
        use ServiceId::*;
        let configured = |id| matches!(id, Internal | InternalSecondary);
        for (current, next) in [(Nintendo, Internal), (Internal, InternalSecondary),
                                (InternalSecondary, Nintendo)] {
            assert_eq!(current.next_native(configured), next);
        }
        assert_eq!(Nintendo.next_native(|_| false), Nintendo);
        assert!(EdenRooms.descriptor().rooms);
        assert!(!EdenRooms.descriptor().battle_arenas);
        for item in &SERVICES { assert_eq!(item.id.descriptor().id, item.id); }
    }

    #[test]
    fn a_private_completion_belongs_to_one_service_and_generation() {
        let bind = |service, key| ServiceScope::Private(BoundService {
            service, generation: NonZeroU32::new(key).unwrap(),
        });
        let old = bind(ServiceId::Internal, 7);
        for stale in [ServiceScope::Stock, ServiceScope::Closed,
                      bind(ServiceId::InternalSecondary, 7), bind(ServiceId::Internal, 8)] {
            assert_ne!(old, stale);
        }
    }
}
