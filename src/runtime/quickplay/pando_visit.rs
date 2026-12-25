//! Opening and publishing a Pando visit (stage P2, C7). Editor thread only; never a game hook.
//! Unreachable until Pando's descriptor is private (C13). The rules live in
//! `relay::quickplay::pando::visit`; no line here names a host, account or address.
use super::{BoundService, ServiceId};
use crate::https::pando::live::{Fresh, Outcome};
use crate::relay::quickplay::pando::{visit::{OpenFailure, Stage}, RouteSet};
use std::io;

/// What the open verified, kept until the private image attaches.
pub(in crate::runtime) struct Prepared {
    fresh: Fresh,
    routes: RouteSet,
}

impl Prepared {
    /// The routes carried from the selection, then the account jobs inside the Pando account
    /// visit, then the private image. Any failure ends the attempt.
    pub(super) fn open(bound: BoundService, key: u64) -> Result<Box<Self>, OpenFailure> {
        let routes = super::pando::take_routes(super::super::dashboard::tick()).ok_or(OpenFailure::NoRoutes)?;
        if !super::PANDO_ATTEMPT.begin(key) { return Err(OpenFailure::Closed); }
        let opened = open_in_attempt(bound, key, routes);
        if opened.is_err() { super::PANDO_ATTEMPT.end(key); }
        opened
    }
}

fn open_in_attempt(bound: BoundService, key: u64, routes: RouteSet) -> Result<Box<Prepared>, OpenFailure> {
    // The serial first: a sign-out after this read ends the jobs below.
    let serial = super::super::https_probe::trial_serial();
    let visit = super::pando_account_visit().ok_or(OpenFailure::Closed)?;
    let Outcome::Fresh(fresh) = super::super::https_probe::pando_visit_refresh(visit, serial) else {
        return Err(OpenFailure::Jobs);
    };
    if super::preparing_service(key) != Some(bound) { return Err(OpenFailure::Closed); }
    let mut attempt = [0; 8];
    crate::entropy::fill(&mut attempt).map_err(|_| OpenFailure::Save)?;
    let image = crate::relay::quickplay::private_image::Binding::pando(bound, fresh.account, routes.auth, attempt)
        .map_err(|_| OpenFailure::Save)?;
    super::save_view::open(key, image).map_err(|_| OpenFailure::Save)?;
    Ok(Box::new(Prepared { fresh, routes }))
}

/// The entry's Pando arm. Once the private image attaches: the routes and the envelope,
/// published once. A failure has already unwound what was published, and closes the visit;
/// nothing retries it.
#[inline(never)]
pub(super) fn service(bound: BoundService, key: u64, stage: &mut Stage<Box<Prepared>>) -> io::Result<Option<ServiceId>> {
    if super::preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
    if stage.is_published() { return Ok(None); }
    if !stage.pending() { return Err(io::ErrorKind::NotConnected.into()); }
    if !super::save_view::attached(bound)? { return Ok(None); }
    let prepared = stage.take().ok_or(io::ErrorKind::NotConnected)?;
    super::account::publish_pando_visit(bound, &prepared.fresh, prepared.routes)?;
    // From here a failure leaves the visit published; the entry's retirement withdraws it.
    if super::preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
    super::switch::publish_ready(key)?;
    stage.published();
    Ok(Some(bound.service))
}
