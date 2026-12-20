//! Exercise the production publication and action inbox across retirement.
use crate::{action_queue,ldn::{State,CONNECTION_FAILED},session_record::Store};
use std::num::NonZeroU32;

#[test]
fn terminal_room_with_queued_work_never_reappears() {
    let views=Store::new();
    views.admit(NonZeroU32::MIN,[192,168,1,1],false);
    let (queue,mut worker)=action_queue::channel();
    let slot=queue.reserve(22).unwrap();
    let seq=views.change(1,|v|{
        v.issued+=1;v.state=State::AccessPoint;
        Ok(v.issued)
    }).unwrap();
    // The worker lost its transport while the producer was preempted.
    views.retire();views.admit(NonZeroU32::new(2).unwrap(),[192,168,1,2],false);
    slot.publish(1,seq,22);
    assert_eq!(worker.take(2),Some((true,22)));
    assert!(views.get(1).is_none());
    assert_eq!(views.get(2).unwrap().state,State::None);
    assert_eq!(views.change(1,|_|Ok(())),Err(CONNECTION_FAILED));
}

#[test]
fn failed_apply_ends_session_independently_of_newer_actions() {
    let views=Store::new();views.admit(NonZeroU32::MIN,[192,168,1,1],false);
    let (queue,mut worker)=action_queue::channel();
    for (seq,index) in [(1,0),(2,22)]{
        let slot=queue.reserve(index).unwrap();
        views.change(1,|v|{
            v.state=action_queue::transition(index,v.state)?;
            v.issued=seq;Ok(())
        }).unwrap();
        slot.publish(1,seq,index);
    }
    assert_eq!(worker.take(1),Some((false,0)));
    views.retire();
    assert!(views.assigned().is_none());assert!(views.get(1).is_none());
    assert_eq!(worker.take(0),Some((true,22)));
}

#[test]
fn closes_and_finalize_remain_admissible_after_fifo_fills() {
    let (q,_worker)=action_queue::channel::<usize>();
    let mut ordinary=Vec::new();
    while let Some(slot)=q.reserve(24){ordinary.push(slot);}
    let station=q.reserve(9).unwrap();let ap=q.reserve(23).unwrap();
    let finalize=q.reserve(1).unwrap();
    drop((station,ap,finalize));
}

#[test]
fn network_and_epoch_share_the_state_commit(){
    let views=Store::new();views.admit(NonZeroU32::MIN,[192,168,1,1],false);
    std::thread::scope(|scope|{
        scope.spawn(||{for n in 1..200u8{
            views.change(1,|v|{v.state=State::Created;v.network.fill(n);Ok(())}).unwrap();
        }});
        for _ in 0..200{
            if let Some(v)=views.get(1){
                if v.state==State::Created {
                    assert_ne!(v.network[0],0);
                    assert!(v.network.iter().all(|b|*b==v.network[0]));
                }
            }
        }
    });
}
