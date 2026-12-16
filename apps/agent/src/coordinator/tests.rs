use super::*;
use inputshare_core::{Bus, Device, Input};
use tokio::sync::mpsc;

type Fake = (Agent, mpsc::Receiver<Action>, mpsc::Sender<Event>);

fn mouse() -> Device {
    Device {
        key: [7; 16],
        id: 7,
        kind: DeviceKind::Mouse,
        name: "Mouse".into(),
        bus: Bus::Usb,
        access: Access::Available,
    }
}

async fn setup(dir: &std::path::Path, name: &str) -> Result<Fake> {
    let (worker, commands, events) = Worker::simulated();
    let mut agent = Agent::new(Store::at(dir.join(name))?, worker, name.into());
    let mut keyboard = mouse();
    keyboard.id = 9;
    keyboard.key = [9; 16];
    keyboard.kind = DeviceKind::Keyboard;
    agent.state = State::Unlocking;
    agent.event(Event::Inventory(vec![mouse(), keyboard]))?;
    agent.command(Command::Share(7, true)).await?;
    Ok((agent, commands, events))
}

#[tokio::test]
async fn settings_survive_restart_without_restoring_a_session() -> Result<()> {
    use inputshare_ipc::{Preferences, Theme};

    let root = tempfile::tempdir()?;
    let (mut agent, _, _) = setup(root.path(), "a").await?;
    let prefs = Preferences {
        name: "Office PC".into(),
        theme: Theme::Dark,
    };
    assert!(
        agent
            .command(Command::Configure(prefs.clone()))
            .await
            .is_err()
    );
    agent.close();
    agent.state = State::Idle;
    agent.command(Command::Configure(prefs.clone())).await?;
    assert_eq!(agent.snapshot().name, "Office PC");
    for name in ["bad\nname".to_owned(), "x".repeat(49)] {
        assert!(
            agent
                .command(Command::Configure(Preferences {
                    name,
                    theme: Theme::Light
                }))
                .await
                .is_err()
        );
    }
    let (worker, _, _) = Worker::simulated();
    let mut restarted = Agent::new(Store::at(root.path().join("a"))?, worker, "Default".into());
    restarted.event(Event::Inventory(vec![mouse()]))?;
    let snapshot = restarted.snapshot();
    assert_eq!(snapshot.state, State::Idle);
    assert_eq!(snapshot.preferences, prefs);
    assert_eq!(snapshot.name, "Office PC");
    assert_eq!(snapshot.rows[0].stage, Stage::Private);
    restarted
        .command(Command::Configure(Preferences::default()))
        .await?;
    assert_eq!(restarted.snapshot().name, "Default");
    Ok(())
}

#[tokio::test]
async fn pairing_is_explicit_and_persistent() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, _, _) = setup(root.path(), "a").await?;
    let (mut b, _, _) = setup(root.path(), "b").await?;
    a.state = State::Idle;
    b.state = State::Idle;
    let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    a.command(Command::Pair { addr, listen: true }).await?;
    b.command(Command::Pair {
        addr,
        listen: false,
    })
    .await?;
    let (left, right) = tokio::join!(a.jobs.join_next(), b.jobs.join_next());
    a.job(left.unwrap()??)?;
    b.job(right.unwrap()??)?;
    assert!(a.command(Command::Trust("bad".into())).await.is_err());
    assert!(a.store.pin.is_none());
    a.command(Command::Trust(b.snapshot().identity)).await?;
    b.command(Command::Trust(a.snapshot().identity)).await?;
    let restored = Store::at(root.path().join("a"))?;
    assert_eq!(restored.pin.as_ref(), Some(&b.store.identity.cert));
    assert_eq!(restored.identity.cert, a.store.identity.cert);
    Ok(())
}

#[tokio::test]
async fn consent_and_pool_loss() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut agent, _, _) = setup(root.path(), "a").await?;
    let request = Control::Request {
        route: Route { id: 9, revision: 0 },
        forward: true,
    };
    assert!(agent.incoming(Message::Control(request)).is_err());
    assert!(agent.event(Event::Inventory(vec![mouse()]))?);
    assert!(agent.event(Event::Inventory(vec![])).is_err());
    Ok(())
}

async fn next(agent: &mut Agent) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(2), agent.next()).await??;
    Ok(())
}

async fn action(rx: &mut mpsc::Receiver<Action>) -> Result<Action> {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await?
        .context("No helper")
}

#[tokio::test]
async fn bidirectional_routes_over_quic() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, mut ah, _a_events) = setup(root.path(), "a").await?;
    let (mut b, mut bh, _b_events) = setup(root.path(), "b").await?;
    a.store.trust(b.store.identity.cert.clone())?;
    b.store.trust(a.store.identity.cert.clone())?;
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    a.command(Command::Listen(addr)).await?;
    b.command(Command::Connect(addr)).await?;
    tokio::try_join!(next(&mut a), next(&mut b))?;
    for (agent, helper) in [(&mut a, &mut ah), (&mut b, &mut bh)] {
        assert!(matches!(action(helper).await?, Action::Arm));
        agent.event(Event::Armed)?;
        agent.event(Event::Pulse(10))?;
    }
    for _ in 0..2 {
        tokio::try_join!(next(&mut a), next(&mut b))?;
    }
    assert!(matches!(action(&mut ah).await?, Action::Renew(10)));
    assert!(matches!(action(&mut bh).await?, Action::Renew(10)));

    // Both devices have the same numerical ID. One user can switch both ways.
    let r = Route { id: 7, revision: 0 };
    a.command(Command::Route {
        host: Side::Local,
        route: r,
        target: Side::Peer,
    })
    .await?;
    a.command(Command::Route {
        host: Side::Peer,
        route: r,
        target: Side::Local,
    })
    .await?;
    // Race a request from B against A's already committed revision.
    b.command(Command::Route {
        host: Side::Peer,
        route: r,
        target: Side::Local,
    })
    .await?;
    next(&mut b).await?;
    next(&mut b).await?;
    next(&mut a).await?;
    next(&mut a).await?;
    let r = Route { id: 7, revision: 1 };
    for (agent, helper) in [(&mut a, &mut ah), (&mut b, &mut bh)] {
        assert!(
            matches!(action(helper).await?, Action::Prepare(route,DeviceKind::Mouse) if route==r)
        );
        agent.event(Event::Prepared(r))?;
    }
    tokio::try_join!(next(&mut a), next(&mut b))?;
    for (agent, helper) in [(&mut a, &mut ah), (&mut b, &mut bh)] {
        assert!(matches!(action(helper).await?, Action::Grab(route) if route==r));
        agent.event(Event::Grabbed(r))?;
    }
    tokio::try_join!(next(&mut a), next(&mut b))?;
    let motion = Input::Motion { x: 15, y: -9 };
    for agent in [&mut a, &mut b] {
        assert_eq!(agent.pool.row(Side::Local, 7)?.target(), Side::Peer);
        assert_eq!(agent.pool.row(Side::Peer, 7)?.target(), Side::Local);
        agent.event(Event::Report(r, vec![motion]))?;
    }
    tokio::try_join!(next(&mut a), next(&mut b))?;
    for helper in [&mut ah, &mut bh] {
        assert!(
            matches!(action(helper).await?, Action::Inject(route, events) if route==r && events==[motion])
        );
    }
    b.command(Command::Route {
        host: Side::Peer,
        route: r,
        target: Side::Peer,
    })
    .await?;
    next(&mut a).await?;
    assert!(matches!(action(&mut ah).await?, Action::Release(route) if route==r));
    a.event(Event::Released(r))?;
    next(&mut b).await?;
    assert!(matches!(action(&mut bh).await?, Action::Remove(route) if route==r));
    b.incoming(Message::Input(Report {
        route: r,
        events: vec![motion],
        pulse: 1,
    }))?;
    assert!(bh.try_recv().is_err());
    a.close();
    assert!(next(&mut b).await.is_err());
    Ok(())
}

#[tokio::test]
async fn helper_stop_tracks_release_confirmation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut agent, _, _) = setup(root.path(), "a").await?;
    assert!(agent.event(Event::Stopped("Peer timeout".into())).is_err());
    assert!(agent.release_confirmed);
    agent.close();
    assert!(!agent.release_confirmed);
    assert!(
        agent
            .event(Event::Stopped(
                "Peer timeout. Could not confirm input release: failed".into()
            ))
            .is_err()
    );
    assert!(!agent.release_confirmed);
    Ok(())
}

#[tokio::test]
async fn sustained_input_burst_does_not_overflow_control_queue() -> Result<()> {
    let a = inputshare_transport::Identity::generate()?;
    let b = inputshare_transport::Identity::generate()?;
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let hello = || Control::Hello {
        name: "test".into(),
        devices: vec![],
    };
    let (listener, client) = tokio::join!(biased;
        inputshare_transport::open(&a, &b.cert, addr, true, hello()),
        inputshare_transport::open(&b, &a.cert, addr, false, hello()));
    let (mut server, _) = listener?;
    let (client, _) = client?;

    let route = Route { id: 1, revision: 1 };
    for i in 0..600u32 {
        client.send(Message::Input(Report {
            route,
            events: vec![Input::Motion { x: 1, y: 0 }],
            pulse: u64::from(i),
        }))?;
    }
    client.send(Message::Control(Control::Ping(777)))?;

    let mut saw_ping = false;
    let mut received_inputs = 0u32;
    for _ in 0..601 {
        match tokio::time::timeout(Duration::from_secs(5), server.next()).await?? {
            Message::Control(Control::Ping(777)) => saw_ping = true,
            Message::Input(_) => received_inputs += 1,
            _ => {}
        }
    }
    assert!(saw_ping);
    assert_eq!(received_inputs, 600);
    Ok(())
}

fn group() -> inputshare_core::Layout {
    use inputshare_core::{Edge, Layout, Member};
    Layout {
        revision: 0,
        edge: Some(Edge::Right),
        members: [7, 9]
            .into_iter()
            .map(|id| Member {
                host: Side::Local,
                key: [id; 16],
            })
            .collect(),
    }
}

#[tokio::test]
async fn saved_group_matches_new_session_ids_but_never_grants_sharing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, _, _) = setup(root.path(), "a").await?;
    let layout = group();
    assert!(a.command(Command::SetLayout(layout.clone())).await.is_err());
    assert!(layout.resolve(&a.pool.rows).is_none());
    a.command(Command::Share(9, true)).await?;
    assert_eq!(layout.resolve(&a.pool.rows).unwrap().len(), 2);
    let mut duplicate = a.pool.rows[0].clone();
    duplicate.device.id = 8;
    a.pool.rows.push(duplicate);
    assert!(layout.resolve(&a.pool.rows).is_none());
    let mut devices = a.pool.rows[..2]
        .iter()
        .map(|row| row.device.clone())
        .collect::<Vec<_>>();
    for device in &mut devices {
        device.id += 1000;
    }
    a.store
        .trust(inputshare_transport::Identity::generate()?.cert)?;
    a.store.save_layout(layout.clone())?;
    let mut store = Store::at(root.path().join("a"))?;
    assert_eq!(store.layout, layout);
    a.close();
    assert_eq!(a.snapshot().layout, inputshare_core::Layout::default());
    a.state = State::Unlocking;
    a.event(Event::Inventory(devices))?;
    assert!(layout.resolve(&a.pool.rows).is_none());
    a.command(Command::Share(1007, true)).await?;
    a.command(Command::Share(1009, true)).await?;
    assert_eq!(layout.resolve(&a.pool.rows).unwrap()[0].device.id, 1007);
    store.forget()?;
    assert_eq!(
        Store::at(root.path().join("a"))?.layout,
        inputshare_core::Layout::default()
    );
    Ok(())
}

#[tokio::test]
async fn group_crosses_and_returns_home_over_quic() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, mut ah, _a_events) = setup(root.path(), "a").await?;
    let (mut b, mut bh, _b_events) = setup(root.path(), "b").await?;
    a.command(Command::Share(9, true)).await?;
    a.store.trust(b.store.identity.cert.clone())?;
    b.store.trust(a.store.identity.cert.clone())?;
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    a.command(Command::Listen(addr)).await?;
    b.command(Command::Connect(addr)).await?;
    tokio::try_join!(next(&mut a), next(&mut b))?;
    for (agent, helper) in [(&mut a, &mut ah), (&mut b, &mut bh)] {
        assert!(matches!(action(helper).await?, Action::Arm));
        agent.event(Event::Armed)?;
    }
    let mut keyboard_only = group();
    keyboard_only.members.remove(0);
    assert!(a.command(Command::SetLayout(keyboard_only)).await.is_err());
    a.command(Command::SetLayout(group())).await?;
    next(&mut b).await?;
    assert_eq!(a.snapshot().layout.clone().mirror(), b.snapshot().layout);
    assert_eq!(b.snapshot().layout.edge, Some(inputshare_core::Edge::Left));
    let (left, left_entry, _left_events) = cursor::Monitor::simulated();
    let (right, right_entry, _right_events) = cursor::Monitor::simulated();
    a.handoff.monitor = Some(left);
    b.handoff.monitor = Some(right);
    for agent in [&mut a, &mut b] {
        agent.cursor_event(cursor::Event::Ready)?;
    }
    tokio::try_join!(next(&mut a), next(&mut b))?;
    assert!(!b.cursor_event(cursor::Event::Cross(1))?);

    // A busy keyboard cancels the entire group. A retry gets fresh revisions.
    for revision in 1..=2 {
        assert!(a.cursor_event(cursor::Event::Cross(32768))?);
        assert!(!a.cursor_event(cursor::Event::Cross(2))?);
        next(&mut b).await?;
        next(&mut a).await?;
        let routes = [Route { id: 7, revision }, Route { id: 9, revision }];
        for route in routes {
            next(&mut b).await?;
            assert!(matches!(action(&mut bh).await?, Action::Prepare(r, _) if r == route));
            b.event(Event::Prepared(route))?;
            next(&mut a).await?;
            if route.id == 7 {
                assert!(ah.try_recv().is_err());
            }
        }
        assert!(matches!(action(&mut ah).await?, Action::GrabGroup(rs) if rs == routes));
        if revision == 1 {
            a.event(Event::GroupBusy(DeviceKind::Keyboard))?;
        } else {
            for r in routes {
                a.event(Event::Grabbed(r))?;
            }
        }
        for _ in 0..3 {
            next(&mut b).await?;
        }
        if revision == 1 {
            assert_eq!(right_entry(), None);
            for route in routes {
                assert!(matches!(action(&mut bh).await?, Action::Remove(r) if r == route));
                assert_eq!(a.pool.exact(Side::Local, route)?.stage, Stage::Home);
            }
        }
    }
    assert_eq!(right_entry(), Some(32768));
    b.pulses.push_back((1, 10, Instant::now()));
    b.incoming(Message::Input(Report {
        pulse: 1,
        route: Route { id: 7, revision: 2 },
        events: vec![Input::Motion { x: 12, y: 1 }],
    }))?;
    assert!(bh.try_recv().is_err());
    b.cursor_event(cursor::Event::Placed)?;
    assert!(matches!(action(&mut bh).await?, Action::Inject(_, _)));
    assert_eq!(b.pool.row(Side::Local, 7)?.stage, Stage::Home);
    assert_eq!(b.pool.row(Side::Peer, 7)?.target(), Side::Local);
    assert_eq!(b.pool.row(Side::Peer, 9)?.target(), Side::Local);
    assert!(!a.cursor_event(cursor::Event::Cross(4))?);

    // Both devices belong to A. The user crosses B's left edge back to A.
    assert!(b.cursor_event(cursor::Event::Cross(12000))?);
    next(&mut a).await?;
    next(&mut b).await?;
    next(&mut a).await?;
    assert_eq!(left_entry(), Some(12000));
    a.cursor_event(cursor::Event::Placed)?;
    for id in [7, 9] {
        let route = Route { id, revision: 2 };
        assert!(matches!(action(&mut ah).await?, Action::Release(r) if r == route));
        a.event(Event::Released(route))?;
        next(&mut b).await?;
        assert!(matches!(action(&mut bh).await?, Action::Remove(r) if r == route));
        assert_eq!(b.pool.exact(Side::Peer, route)?.stage, Stage::Home);
    }
    b.command(Command::SetLayout(inputshare_core::Layout {
        revision: 1,
        ..Default::default()
    }))
    .await?;
    next(&mut a).await?;
    assert!(a.handoff.monitor.is_none() && b.handoff.monitor.is_none());
    assert!(!a.cursor_event(cursor::Event::Cross(0))?);
    Ok(())
}
