use super::*;
use crate::helper::Runner;
use std::{cell::RefCell, fs};

const BEARER_A: &[u8] = b"fixture-bearer-aaaaaaaaaaaaaaaa";
const BEARER_B: &[u8] = b"fixture-bearer-bbbbbbbbbbbbbbbb";
const GRANT: &str =
    r#"{"access_token":"fixture-access","refresh_token":"fixture-next","expires_in":3600,"user":{"id":"fixture-user"}}"#;

fn pando(bearer: &[u8]) -> Scratch {
    pando::Session { origin: pando::ORIGIN.as_bytes(), device: b"0123456789abcdef0123456789abcdef", bearer }.encode().unwrap()
}
fn root(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("ssc-ending-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    root
}
fn reply(status: u16, body: &str) -> io::Result<Response> {
    Ok(Response { status, json_content: !body.is_empty(), body: Scratch::concat(&[body.as_bytes()]) })
}
/// Runs one ending against `answers`; the requests it sent and how it went.
fn sent(ending: &Ending, answers: impl IntoIterator<Item = io::Result<Response>>) -> (Vec<String>, Ended) {
    let (seen, mut answers) = (RefCell::new(Vec::new()), answers.into_iter());
    let ended = ending.run(|request| {
        seen.borrow_mut().push(std::str::from_utf8(request.bytes()).unwrap().to_owned());
        answers.next().expect("no request beyond the ones answered")
    });
    (seen.into_inner(), ended)
}
fn values(queue: &Queue) -> Vec<Vec<u8>> { queue.lock().iter().map(|e| e.value.bytes().to_vec()).collect() }
fn only(queue: &Queue) -> Ending {
    let mut queue = queue.lock();
    assert_eq!(queue.len(), 1, "one sign-in to end");
    queue.remove(0)
}

#[test]
fn sign_out_of_pando_erases_here_and_revokes_the_bearer_there() {
    let (root, queue) = (root("pando"), Queue::default());
    let mut store = Store::<store::Pando>::default();
    store.rotated(&root, 0, pando(BEARER_A).bytes()).unwrap();
    sign_out(&mut store, &root, &queue).unwrap();
    assert!(!root.join("session.bin").exists() && store.load(&root).unwrap().is_none());
    let ending = only(&queue);
    assert_eq!(ending.host().to_str().unwrap(), pando::ORIGIN);
    let (seen, ended) = sent(&ending, [reply(200, "{}")]);
    assert_eq!(seen, [format!("POST /api/oauth/revoke HTTP/1.1\r\nHost: pandoproject.net\r\nConnection: close\r\n\
Accept-Encoding: identity\r\nAccept: application/json\r\nUser-Agent: SmashSwitchConnect/{}\r\n\
Authorization: Bearer fixture-bearer-aaaaaaaaaaaaaaaa\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
        env!("CARGO_PKG_VERSION"))]);
    assert_eq!(ended, Ended::Yes);
    // Nobody signed in: nothing to end.
    sign_out(&mut store, &root, &queue).unwrap();
    assert!(values(&queue).is_empty());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn sign_out_of_opensmash_renews_once_and_ends_only_this_sign_in() {
    let (root, queue) = (root("opensmash"), Queue::default());
    let mut store = Store::<store::OpenSmash>::default();
    store.rotated(&root, 0, b"fixture-refresh").unwrap();
    sign_out(&mut store, &root, &queue).unwrap();
    assert!(!root.join("session.bin").exists());
    let ending = only(&queue);
    assert_eq!(ending.host(), official::SDK_ORIGIN);
    let (seen, ended) = sent(&ending, [reply(200, GRANT), reply(204, "")]);
    assert_eq!(seen.len(), 2);
    assert!(seen[0].starts_with("POST /auth/v1/token?grant_type=refresh_token HTTP/1.1\r\n") && seen[0].contains("fixture-refresh"));
    assert!(seen[1].starts_with("POST /auth/v1/logout?scope=local HTTP/1.1\r\n"), "{}", seen[1]);
    assert!(seen[1].contains("\r\napikey: ") && seen[1].contains("\r\nAuthorization: Bearer fixture-access\r\n") && seen[1].ends_with("\r\n\r\n{}"));
    assert!(seen.iter().all(|r| r.contains(&format!("\r\nHost: {}\r\n", official::ORIGIN))));
    assert_eq!(ended, Ended::Yes);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn an_unreachable_or_unwilling_service_is_asked_once_and_the_sign_out_stands() {
    let (root, queue) = (root("unreachable"), Queue::default());
    let mut store = Store::<store::Pando>::default();
    for (answer, class) in [
        (Err(io::ErrorKind::TimedOut.into()), Ended::Unconfirmed), (reply(500, ""), Ended::Unconfirmed),
        (reply(403, ""), Ended::Unconfirmed), (reply(401, ""), Ended::Gone),
    ] {
        store.rotated(&root, store.generation(), pando(BEARER_A).bytes()).unwrap();
        sign_out(&mut store, &root, &queue).unwrap();
        let (seen, ended) = sent(&only(&queue), [answer]);
        assert_eq!((seen.len(), ended), (1, class));
        assert!(store.load(&root).unwrap().is_none() && !root.join("session.bin").exists());
    }
    // OpenSmash: without a renewal there is nothing to send a sign-out with.
    let end = || store::OpenSmash::ending(Scratch::concat(&[b"fixture-refresh"]));
    for (answer, class) in [(Err(io::ErrorKind::TimedOut.into()), Ended::Unconfirmed), (reply(503, ""), Ended::Unconfirmed),
        (reply(400, "{}"), Ended::Gone), (reply(401, "{}"), Ended::Gone)] {
        let (seen, ended) = sent(&end(), [answer]);
        assert_eq!((seen.len(), ended), (1, class));
    }
    assert_eq!(sent(&end(), [reply(200, GRANT), Err(io::ErrorKind::TimedOut.into())]).1, Ended::Unconfirmed);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_new_pando_sign_in_ends_the_one_it_replaces() {
    let (root, queue) = (root("replaced"), Queue::default());
    let mut store = Store::<store::Pando>::default();
    let first = keep(&mut store, &root, 0, pando(BEARER_A).bytes(), Ok(()), &queue).unwrap();
    assert_eq!(first, store.generation());
    assert!(values(&queue).is_empty(), "nothing was there before");
    let second = keep(&mut store, &root, first, pando(BEARER_B).bytes(), Ok(()), &queue).unwrap();
    assert!(second != first && store.load(&root).unwrap().unwrap().bytes() == pando(BEARER_B).bytes());
    assert_eq!(values(&queue), [pando(BEARER_A).bytes()]);
    queue.lock().clear();
    // The service gave the same bearer again: ending it would end the new sign-in.
    keep(&mut store, &root, second, pando(BEARER_B).bytes(), Ok(()), &queue).unwrap();
    assert!(values(&queue).is_empty());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_pando_sign_in_that_arrives_after_sign_out_or_back_is_ended_not_kept() {
    let (root, queue) = (root("late"), Queue::default());
    let mut store = Store::<store::Pando>::default();
    let started = store.generation();
    // Back: the visit is over.
    assert!(keep(&mut store, &root, started, pando(BEARER_A).bytes(), Err(io::ErrorKind::Interrupted.into()), &queue).is_err());
    // Sign Out between the last look and the save.
    sign_out(&mut store, &root, &queue).unwrap();
    assert!(keep(&mut store, &root, started, pando(BEARER_B).bytes(), Ok(()), &queue).is_err());
    assert_eq!(values(&queue), [pando(BEARER_A).bytes(), pando(BEARER_B).bytes()]);
    assert!(store.load(&root).unwrap().is_none());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_sign_in_the_card_did_not_take_is_still_used_and_not_ended() {
    let (parent, queue) = (root("card"), Queue::default());
    fs::write(&parent, b"a file where the folder should be").unwrap();
    let mut store = Store::<store::Pando>::default();
    let error = keep(&mut store, &parent.join("pando"), 0, pando(BEARER_A).bytes(), Ok(()), &queue).unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::Interrupted);
    assert!(values(&queue).is_empty());
    fs::remove_file(parent).unwrap();
}

#[test]
fn a_sign_in_the_service_turns_down_is_erased_and_ended() {
    let (root, queue) = (root("turned-down"), Queue::default());
    let mut store = Store::<store::Pando>::default();
    let generation = keep(&mut store, &root, 0, pando(BEARER_A).bytes(), Ok(()), &queue).unwrap();
    // A sign-out was first: it already ended it.
    turned_down(&mut store, &root, generation.wrapping_sub(1), &queue).unwrap();
    assert!(values(&queue).is_empty() && root.join("session.bin").exists());
    turned_down(&mut store, &root, generation, &queue).unwrap();
    assert_eq!(values(&queue), [pando(BEARER_A).bytes()]);
    assert!(store.load(&root).unwrap().is_none() && !root.join("session.bin").exists());

    // OpenSmash: what the store holds by then is the renewed credential.
    let queue = Queue::default();
    let mut store = Store::<store::OpenSmash>::default();
    store.rotated(&root, 0, b"fixture-next").unwrap();
    turned_down(&mut store, &root, 0, &queue).unwrap();
    assert_eq!(values(&queue), [b"fixture-next"]);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn an_opensmash_credential_that_was_never_saved_is_ended() {
    let (root, queue) = (root("unsaved"), Queue::default());
    let mut store = Store::<store::OpenSmash>::default();
    let browser = Scratch::concat(&[b"fixture-browser"]);
    let interrupted = || io::Error::from(io::ErrorKind::Interrupted);
    // Back before the renewal left, or no answer to it.
    Unsaved::new(&browser).ended(&interrupted(), &queue);
    assert_eq!(values(&queue), [b"fixture-browser"]);
    queue.lock().clear();
    // The issuer itself no longer takes it.
    Unsaved::new(&browser).ended(&io::ErrorKind::PermissionDenied.into(), &queue);
    // Saved: the store holds it from here on.
    let mut unsaved = Unsaved::new(&browser);
    unsaved.rotated(&mut store, &root, 0, b"fixture-next", Ok(())).unwrap();
    unsaved.ended(&interrupted(), &queue);
    // A resumed sign-in is the store's already.
    Unsaved::default().ended(&interrupted(), &queue);
    assert!(values(&queue).is_empty());
    // Sign Out before the save: the store's older one, then the renewed one.
    let mut unsaved = Unsaved::new(&browser);
    sign_out(&mut store, &root, &queue).unwrap();
    unsaved.rotated(&mut store, &root, 0, b"fixture-late", Ok(())).unwrap_err();
    unsaved.ended(&interrupted(), &queue);
    assert_eq!(values(&queue), [&b"fixture-next"[..], b"fixture-late"]);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn expired_pando_page_ends_the_late_answer_not_the_saved_one() {
    let (root, queue) = (root("expired"), Queue::default());
    let mut store = Store::<store::Pando>::default();
    for previous in [false, true] {
        if previous { store.rotated(&root, 0, pando(BEARER_A).bytes()).unwrap(); }
        let generation = store.generation();
        let late = pando(BEARER_B);
        let error = keep(&mut store, &root, generation, late.bytes(), Err(io::ErrorKind::TimedOut.into()), &queue).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(values(&queue), [late.bytes()]);
        queue.lock().clear();
        assert_eq!(store.load(&root).unwrap().as_ref().map(Scratch::bytes), previous.then_some(pando(BEARER_A).bytes()));
        if previous {
            let same = pando(BEARER_A);
            keep(&mut store, &root, generation, same.bytes(), Err(io::ErrorKind::TimedOut.into()), &queue).unwrap_err();
            assert!(values(&queue).is_empty(), "do not end the still-saved sign-in");
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn back_during_first_renewal_does_not_sign_the_player_in() {
    use crate::https::{login::Login, Visit};
    use std::{cell::Cell, num::NonZeroU64};
    let (root, queue) = (root("back"), Queue::default());
    let mut store = Store::<store::OpenSmash>::default();
    let visit = Visit { scene: NonZeroU64::MIN, admission: NonZeroU64::MIN };
    let mut login = Login::default();
    let attempt = login.begin(visit, 53211, [7; 24]).unwrap();
    let page = Cell::new(Some(visit));
    let browser = Scratch::concat(&[b"fixture-browser"]);
    let mut unsaved = Unsaved::new(&browser);
    let result = attempt.redeem_saving(browser, || login.scope(page.get()), official::PUBLIC_CLIENT_KEY, 0,
        |_| { page.set(None); reply(200, GRANT) },
        |new| unsaved.rotated(&mut store, &root, 0, new, page.get().map(|_| ()).ok_or(io::ErrorKind::Interrupted.into())));
    let error = result.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    unsaved.ended(&error, &queue);
    assert!(store.load(&root).unwrap().is_none(), "Back left a new account signed in");
    assert_eq!(values(&queue), [b"fixture-next"]);
    queue.lock().clear();
    store.rotated(&root, 0, b"fixture-existing").unwrap();
    let mut renewal = Unsaved::default();
    renewal.rotated(&mut store, &root, 0, b"fixture-renewed", Err(io::ErrorKind::Interrupted.into())).unwrap();
    renewal.ended(&error, &queue);
    assert_eq!(store.load(&root).unwrap().unwrap().bytes(), b"fixture-renewed");
    assert!(values(&queue).is_empty());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn endings_run_one_at_a_time_on_the_accounts_helper_and_a_sign_in_waits_for_them() {
    let mut turns = Turns::<u32>::default();
    let mut helper: Runner<&'static str> = Runner::new();
    let done = Arc::new(Mutex::new(Vec::new()));
    assert_eq!(turns.hold(7), Some(7), "nothing to end: the sign-in starts at once");
    for value in [&b"fixture-one"[..], b"fixture-two"] {
        turns.queue().push(store::OpenSmash::ending(Scratch::concat(&[value])));
    }
    assert_eq!(turns.hold(8), None);
    assert!(turns.waiting() && !turns.ending());
    let mut started = None;
    while started.is_none() {
        if helper.is_finished() {
            helper.join();
            assert!(turns.finished(), "an ending has no result to show");
        }
        if helper.is_some() { std::thread::yield_now(); continue; }
        match turns.next() {
            Next::End(ending) => {
                let done = done.clone();
                assert!(turns.ending() && turns.hold(9).is_none());
                assert!(helper.start("test-ending", None, move || {
                    done.lock().unwrap().push(ending.value.bytes().to_vec());
                    "ended"
                }));
            }
            Next::SignIn(visit) => started = Some(visit),
            Next::Nothing => panic!("the sign-in was lost"),
        }
    }
    assert_eq!(started, Some(9), "the last sign-in asked for");
    assert_eq!(*done.lock().unwrap(), [b"fixture-one", b"fixture-two"]);
    assert!(!turns.finished() && !turns.waiting());
    // Another job without a result (`relay::releases`) holds a sign-in back in the same way.
    turns.occupy();
    assert!(turns.ending() && turns.hold(11).is_none() && turns.finished());
    assert!(matches!(turns.next(), Next::SignIn(11)));
    // Sign Out drops a sign-in that waits.
    turns.queue().push(store::OpenSmash::ending(Scratch::concat(&[b"fixture-three"])));
    assert_eq!(turns.hold(10), None);
    turns.cancel();
    assert!(matches!(turns.next(), Next::End(_)) && turns.finished() && matches!(turns.next(), Next::Nothing));
}

#[test]
fn the_log_line_is_a_class_only() {
    for ending in [store::Pando::ending(pando(BEARER_A)), store::OpenSmash::ending(Scratch::concat(&[b"fixture"]))] {
        for ended in [Ended::Yes, Ended::Gone, Ended::Unconfirmed] {
            let line = ending.line(ended);
            assert!(line.len() < 48 && line.bytes().all(|b| b.is_ascii_lowercase() || b"_-= ".contains(&b)), "{line}");
            assert!(!line.contains("fixture") && !line.contains("refus"), "{line}");
        }
    }
}

/// EACCES and EPERM have the kind of the service's own no. They must not end a sign-in.
#[test]
fn a_socket_error_is_not_the_services_answer() {
    let denied = io::Error::from_raw_os_error(13);
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    assert!(!service_said_no(&denied) && service_said_no(&io::ErrorKind::PermissionDenied.into()));
    let queue = Queue::default();
    Unsaved::new(&Scratch::concat(&[b"fixture-browser"])).ended(&denied, &queue);
    assert_eq!(values(&queue), [b"fixture-browser"]);
    assert_eq!(sent(&only(&queue), [Err(io::Error::from_raw_os_error(13))]).1, Ended::Unconfirmed);
}

/// Both accounts sign out through here, and an ending is one bounded pass with no second try.
#[test]
fn both_accounts_end_their_sign_ins_through_the_one_bounded_path() {
    for account in [include_str!("../../runtime/https_probe/trial.rs"), include_str!("../../runtime/https_probe/pando_account.rs")] {
        assert_eq!(account.matches("ending::sign_out(").count(), 1);
        assert_eq!(account.matches("ending::turned_down(").count(), 1);
        assert_eq!(account.matches("super::end(&ending)").count(), 1);
        assert!(!account.contains(".clear(Path::new("), "no erase that leaves the sign-in open");
    }
    let probe = include_str!("../../runtime/https_probe.rs");
    let end = &probe[probe.find("fn end(").unwrap()..];
    let end = &end[..end.find("\n}\n").unwrap()];
    assert!(end.contains("}, 12);") && !end.contains("loop") && !end.contains("for ") && end.matches("ending.run(").count() == 1);
}
