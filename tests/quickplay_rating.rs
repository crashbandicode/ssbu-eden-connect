#![cfg(not(target_os = "switch"))]

#[path = "../src/runtime/quickplay/rating.rs"]
mod rating;

#[path = "../src/site_guard.rs"]
mod site_guard;
