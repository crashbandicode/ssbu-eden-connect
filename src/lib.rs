#[cfg(any(test, target_os = "switch"))]
mod entropy;
pub mod https;
pub mod model;
pub mod main_image;
pub mod ldn;
pub mod discovery;
pub mod control_hooks;
pub mod client;
pub mod reliable;
pub mod server;
pub mod proxy;
pub mod datagram;
pub mod outbox;
pub mod wake;
pub mod imports;
pub mod completion;
pub mod station;
pub mod thread_gate;
pub mod state_event;
#[cfg(any(test, target_os = "switch"))]
mod verbs;
#[cfg(target_os = "switch")]
mod runtime;
#[cfg(any(test, target_os = "switch"))]
mod site_guard;
/// SSC's version line on the title screen (Ruling 1016 A).
#[cfg(any(test, target_os = "switch"))]
mod title_version;
pub mod session_record;
pub mod incoming;
pub mod socket_book;
pub mod action_queue;
#[cfg(test)] mod contention_tests;
#[cfg(test)] mod enet_resend_tests;

pub mod dashboard_layout;
#[cfg(any(target_os = "switch", test))]
mod mode_state;
#[cfg(any(target_os = "switch", test))]
mod net_state;
#[cfg(any(target_os = "switch", test))]
mod form_state;
#[cfg(any(target_os = "switch", test))]
mod lan_qr;
pub mod kept_room;
pub mod turn_back;
pub mod local_mode;

pub mod closing;
#[cfg(any(test, target_os = "switch"))]
mod socket_loss;
#[cfg(any(test, target_os = "switch"))]
mod last_session;
#[cfg(any(test, target_os = "switch"))]
mod account;
#[cfg(any(test, target_os = "switch"))]
mod account_birthday;
#[cfg(any(test, target_os = "switch"))]
mod signin_page;
#[cfg(any(test, target_os = "switch"))]
mod stun;
#[cfg(any(test, target_os = "switch"))]
mod form_input;
#[cfg(any(test, target_os = "switch"))]
mod menu_model;
#[cfg(any(test, target_os = "switch"))]
mod service_notice;
pub mod relay;
#[cfg(any(test, target_os = "switch"))]
mod log_pace;
#[cfg(any(test, target_os = "switch"))]
mod p2p;
/// The Bridge's take exports: their pure half (Ruling 1328).
#[cfg(any(test, target_os = "switch"))]
mod take;
// Game integration (Smash on the Switch): what `p2p` asks of a title, kept out of it.
#[cfg(any(test, target_os = "switch"))]
mod game_integration;
#[cfg(any(test, target_os = "switch"))]
mod helper;
/// The worker's and readiness waiter's cores (C15 placement).
#[cfg(any(test, target_os = "switch"))]
mod thread_cores;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/event_log.rs"]
mod event_log;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/enum_udp.rs"]
mod enum_udp;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/enum_serial.rs"]
mod enum_serial;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/tcp_boundary.rs"]
mod tcp_boundary;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/udp_gate.rs"]
mod udp_gate;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/default_image.rs"]
mod default_image;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/save_writer_abi.rs"]
mod save_writer_abi;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/save_view/phase.rs"]
mod save_phase;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/teardown.rs"]
mod teardown;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/recovery_lease.rs"]
mod recovery_lease;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/retail_tcp/recovery_fd.rs"]
mod recovery_fd;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/retail_tcp/websockets.rs"]
mod websocket_owners;
#[cfg(all(test, not(target_os = "switch")))]
#[path = "runtime/quickplay/account/mod.rs"]
mod native_account;
#[cfg(all(test, not(target_os = "switch")))]
// The rating table and penalty history lending; its native half stays on the Switch.
#[allow(dead_code, unused_imports)]
#[path = "runtime/quickplay/rating.rs"]
mod rating;
#[cfg(any(test, target_os = "switch"))]
pub mod compatibility;
