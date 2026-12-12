//! Exercise the same submission, state projection and socket paths used by the
//! import dispatcher while the worker cannot take its model or receive lock.
use crate::{action_queue,datagram::{Plane,Tag},incoming::{Incoming,Producer},ldn::{Control,State},network_snapshot::Snapshot,outbox,socket_book::Book,thread_gate::*};
use std::sync::Mutex;
fn queued(index:usize,start:State,end:State){
    let live=Mutex::new(Control::new([192,168,1,2]));
    let (tx,mut worker)=action_queue::channel();
    tx.observe(0,start);
    let held=live.lock().unwrap();
    tx.submit(index,index).unwrap();
    assert_eq!(tx.state(),end as u32);
    drop(held);
    assert_eq!(worker.take(),Some(index));assert_eq!(worker.take(),None);
}
macro_rules! queued_case {($name:ident,$i:expr,$from:ident,$to:ident)=>{#[test]fn $name(){queued($i,State::$from,State::$to);}};}
queued_case!(initialize,0,None,Initialized);
queued_case!(finalize,1,Connected,None);
queued_case!(open_station,8,Initialized,Station);
queued_case!(close_station,9,Connected,Initialized);
queued_case!(disconnect,12,Connected,Station);
queued_case!(open_access_point,22,Initialized,AccessPoint);
queued_case!(close_access_point,23,AccessPoint,Initialized);
queued_case!(set_advertise_data,24,Created,Created);
queued_case!(create_network,25,AccessPoint,Created);
queued_case!(destroy_network,26,Created,AccessPoint);
#[test]fn restrict(){let lock=Mutex::new(Control::new([0;4]));let _held=lock.lock().unwrap();let t=Threads::new();t.observe(RESTRICTION_RETURN,2);t.observe(OPEN_STATION_RETURN,3);assert!(t.station_call(SCAN_RETURN,3));}
fn station_wait(index:usize){
    use crate::{completion::{Notify,SCAN_BOUND},station::{Input,Service,Ticket}};
    use std::{sync::Arc,time::{Duration,Instant}};
    struct Bell;
    impl Notify for Bell{fn signal(&self){}fn wait(&self,_:Duration){panic!("unexpected wait after publication")}}
    let now=Instant::now();let guest=[192,168,1,2];
    let model=Mutex::new(Service::new(1,guest,Bell));let mut held=model.lock().unwrap();
    held.worker.control.initialize();held.worker.control.open_station().unwrap();
    let (tx,mut rx)=action_queue::channel();tx.observe(0,State::Station);
    let ticket=Arc::new(Ticket::new(Bell));ticket.arm(1,7,now+SCAN_BOUND).unwrap();
    tx.submit(index,ticket.clone()).unwrap();drop(held);
    let mut w=model.lock().unwrap();let pending=rx.take().unwrap();
    if index==10{
        w.accept(Input::Scan(&[0;96]),now,7,pending).unwrap();w.complete(now+Duration::from_secs(1));
        assert_eq!(ticket.scan_output().unwrap().len(),0);
    }else{
        let mut host=Control::new([192,168,1,1]);host.initialize();host.open_ap().unwrap();let mut cfg=[0;32];cfg[18]=8;
        host.create_from_config(&cfg,&[0;68],&[0;48],[1;16]).unwrap();
        w.accept(Input::Connect{network:host.network().unwrap(),user:&[0;48],version:1},now,7,pending).unwrap();
        let (buf,n)=w.take_wire().unwrap();host.host_request(&crate::ldn::Message::read(&buf[..n]).unwrap());
        host.host_updates(|m|w.worker.control.station_update(now,&m).unwrap());w.complete(now);
    }
    assert_eq!(ticket.wait(),0);
}
#[test]fn scan(){station_wait(10);}
#[test]fn connect(){station_wait(11);}
fn read_projection(f:impl FnOnce(&crate::ldn::Network)){
    let live=Mutex::new(Control::new([0;4]));let _held=live.lock().unwrap();let snapshot=Snapshot::new();
    let mut n=[0;0x480];n[0]=3;n[16]=5;n[0x66]=8;snapshot.publish(11,&n);f(&snapshot.get(11).unwrap());
}
#[test]fn get_network_config(){read_projection(|n|assert_eq!(Control::network_config_from(n)[18],8));}
#[test]fn get_security_parameter(){read_projection(|n|assert_eq!(Control::security_parameter_from(n)[16],5));}
#[test]fn get_network_info(){read_projection(|n|assert_eq!(n[0],3));}
#[test]fn get_state(){let l=Mutex::new(Control::new([0;4]));let _held=l.lock().unwrap();let(tx,_)=action_queue::channel::<()>();tx.observe(0,State::Connected);assert_eq!(tx.state(),State::Connected as u32);}
fn socket(f:impl FnOnce(&Book,Tag)){
    let plane=Mutex::new(Plane::default());let _held=plane.lock().unwrap();let book=Book::new();let tag={book.admit(1);book.open_with(1,||6,|_|panic!()).unwrap()};f(&book,tag);
}
#[test]fn open_socket(){socket(|b,t|assert_eq!(b.tag(),Some(t)));}
#[test]fn bind(){socket(|b,t|{assert!(b.bind(t,777));assert!(!b.bind(t,778));assert_eq!(b.options(t),Some(777));});}
#[test]fn set_sock_opt(){socket(|b,t|{assert!(b.broadcast(t,true));assert_eq!(b.options(t),Some(crate::socket_book::BROADCAST));});}
#[test]fn close(){socket(|b,t|{assert!(b.close(t));b.admit(2);let next=b.open_with(2,||t.fd,|_|panic!()).unwrap();assert!(!b.close(t));assert_eq!(b.tag(),Some(next));});}
#[test]fn recv_from(){socket(|_,t|{
    let q=Incoming::default();let mut worker=Producer::default();let peer="192.168.1.1:42".parse().unwrap();
    assert!(worker.deliver(&q,t.generation,peer,b"abc"));let mut dst=[0;2];
    assert_eq!(q.receive(t.generation,&mut dst,true),Some((peer,3)));assert_eq!(&dst,b"ab");
    assert_eq!(q.receive(t.generation,&mut dst,false),Some((peer,3)));assert_eq!(q.receive(t.generation,&mut dst,false),None);
});}
#[test]fn send_to(){socket(|_,t|{
    let (tx,mut rx)=outbox::channel();let addr="192.168.1.1:55".parse().unwrap();let route=crate::proxy::Route{from:addr,to:addr,broadcast:false};
    std::thread::scope(|scope|{for _ in 0..4{scope.spawn(||assert!(tx.send(t,route,b"game")));}});
    for _ in 0..4{assert!(rx.next(t.session,t.generation,&mut [0;128]).unwrap().is_some());}
});}
