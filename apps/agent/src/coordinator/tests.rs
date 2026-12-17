use super::*;
use crate::discovery::{LanPeerCandidate, tailscale::ProviderPeer};
use inputshare_core::{Bus, Device, Input, InterfaceKind, NetAddr, NetInterface, NetRoute};
use inputshare_protocol::ALPN;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

struct Harness {
    agent: Agent,
    actions: Arc<Mutex<Vec<mpsc::Receiver<Action>>>>,
    #[allow(dead_code)]
    events: Arc<Mutex<Vec<mpsc::Sender<Event>>>>,
    platform_tx: mpsc::Sender<PlatformEvent>,
    desktop: Arc<Mutex<DesktopStatus>>,
    network: Arc<Mutex<NetworkSnapshot>>,
    lan_tx: mpsc::Sender<LanEvent>,
    ts_state: Arc<Mutex<ProviderSnapshot>>,
}

fn unlocked() -> DesktopStatus {
    DesktopStatus {
        active_unlocked: true,
        sleeping: false,
        locked: false,
        display_off: false,
        can_receive: true,
        session_key: "1000:sess-1".into(),
    }
}

fn lan_net(last_octet: u8) -> NetworkSnapshot {
    NetworkSnapshot {
        interfaces: vec![NetInterface {
            index: 2,
            name: "wlan0".into(),
            kind: InterfaceKind::Wifi,
            up: true,
            addrs: vec![NetAddr {
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, last_octet)),
                prefix_len: 24,
            }],
        }],
        routes: vec![NetRoute {
            iface_index: 2,
            destination: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)),
            prefix_len: 24,
            gateway: None,
        }],
    }
}

fn mouse(id: u32) -> Device {
    Device {
        key: [7; 16],
        id,
        kind: DeviceKind::Mouse,
        name: "Mouse".into(),
        bus: Bus::Usb,
        access: Access::Available,
    }
}

fn keyboard(id: u32) -> Device {
    Device {
        key: [9; 16],
        id,
        kind: DeviceKind::Keyboard,
        name: "Keyboard".into(),
        bus: Bus::Usb,
        access: Access::Available,
    }
}

fn trackpad(id: u32) -> Device {
    Device {
        key: [5; 16],
        id,
        kind: DeviceKind::Trackpad,
        name: "Trackpad".into(),
        bus: Bus::Internal,
        access: Access::Available,
    }
}

fn make_harness(dir: &std::path::Path, name: &str, store: Option<Store>) -> Result<Harness> {
    let store = match store {
        Some(s) => s,
        None => Store::at(dir.join(name))?,
    };
    let (worker, cmd_rx, ev_tx) = Worker::simulated();
    let actions = Arc::new(Mutex::new(vec![cmd_rx]));
    let events = Arc::new(Mutex::new(vec![ev_tx]));
    let (platform, platform_tx, desktop, network) =
        PlatformWatcher::simulated(unlocked(), lan_net(10));
    let (lan, lan_tx, _, _) = LanManager::simulated();
    let (ts, ts_state) = TailscaleProvider::fake(ProviderSnapshot::not_installed());

    let mut agent = Agent::with_backends(store, worker, name.into(), platform, lan, ts);
    agent.conn.fixed_jitter_pm = Some(1000);
    agent.now_override = Some(10_000);
    // Keep timer baselines on the same simulated clock, even in a freshly booted VM.
    agent.conn.last_boottime_ms = agent.now_ms();
    agent.conn.last_sanity_check_ms = agent.now_ms();
    let act_ref = actions.clone();
    let ev_ref = events.clone();
    agent.test_worker_factory = Some(Box::new(move |_access| {
        let (w, rx, tx) = Worker::simulated();
        act_ref.lock().unwrap().push(rx);
        ev_ref.lock().unwrap().push(tx);
        Ok(w)
    }));

    Ok(Harness {
        agent,
        actions,
        events,
        platform_tx,
        desktop,
        network,
        lan_tx,
        ts_state,
    })
}

async fn setup_manual(dir: &std::path::Path, name: &str) -> Result<Harness> {
    let mut h = make_harness(dir, name, None)?;
    h.agent.conn.test_allow_loopback = true;
    h.agent.resume.worker_has_access = true;
    h.agent.resume.pool_phase = PoolPhase::WaitingWorker;
    h.agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
            (7, true),
            (9, true),
        ])))?;
    h.agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![
            mouse(7),
            keyboard(9),
        ])))?;
    h.agent.command(Command::Share(7, true)).await?;
    Ok(h)
}

async fn next_step(agent: &mut Agent) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(3), agent.next()).await??;
    Ok(())
}

async fn recv_action(actions: &Arc<Mutex<Vec<mpsc::Receiver<Action>>>>) -> Result<Action> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            {
                let mut list = actions.lock().unwrap();
                if let Some(rx) = list.last_mut()
                    && let Ok(act) = rx.try_recv()
                {
                    return act;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("Timed out waiting for helper action")
}

async fn complete_v3_pool_arming(a: &mut Harness, b: &mut Harness) -> Result<()> {
    // Wait until both sides have selected transport and sent PoolOffer / PoolReady / Action::Arm.
    for _ in 0..16 {
        let _ = tokio::time::timeout(Duration::from_millis(40), a.agent.next()).await;
        let _ = tokio::time::timeout(Duration::from_millis(40), b.agent.next()).await;
        if matches!(a.agent.resume.pool_phase, PoolPhase::Arming { .. })
            && matches!(b.agent.resume.pool_phase, PoolPhase::Arming { .. })
        {
            break;
        }
    }
    assert!(
        matches!(a.agent.resume.pool_phase, PoolPhase::Arming { .. }),
        "a phase={:?} notice={:?} link={} b phase={:?} notice={:?} link={}",
        a.agent.resume.pool_phase,
        a.agent.notice,
        a.agent.link.is_some(),
        b.agent.resume.pool_phase,
        b.agent.notice,
        b.agent.link.is_some(),
    );
    assert!(
        matches!(b.agent.resume.pool_phase, PoolPhase::Arming { .. }),
        "b phase={:?} notice={:?}",
        b.agent.resume.pool_phase,
        b.agent.notice
    );
    assert!(matches!(recv_action(&a.actions).await?, Action::Arm));
    assert!(matches!(recv_action(&b.actions).await?, Action::Arm));

    a.agent.worker_event(WorkerEvent::Event(Event::Armed))?;
    b.agent.worker_event(WorkerEvent::Event(Event::Armed))?;
    a.agent.worker_event(WorkerEvent::Event(Event::Pulse(10)))?;
    b.agent.worker_event(WorkerEvent::Event(Event::Pulse(10)))?;

    // Model the desktop subscription. Reading the live agent directly would
    // hide a transition that never reaches the watch channel.
    let (a_tx, a_ui) = tokio::sync::watch::channel(a.agent.snapshot());
    let (b_tx, b_ui) = tokio::sync::watch::channel(b.agent.snapshot());
    for _ in 0..8 {
        if a_ui.borrow().state == State::Connected && b_ui.borrow().state == State::Connected {
            break;
        }
        for (agent, tx) in [(&mut a.agent, &a_tx), (&mut b.agent, &b_tx)] {
            if let Ok(change) = tokio::time::timeout(Duration::from_millis(40), agent.next()).await
                && change?
            {
                crate::publish_status(agent, tx);
            }
        }
    }
    assert_eq!(a.agent.derive_state(), State::Connected);
    assert_eq!(b.agent.derive_state(), State::Connected);
    for ui in [a_ui, b_ui] {
        let status = ui.borrow();
        assert_eq!(status.state, State::Connected, "{}", status.notice);
        assert_eq!(status.input_state, InputState::Active);
        assert!(status.notice.is_empty());
    }
    assert!(matches!(recv_action(&a.actions).await?, Action::Renew(10)));
    assert!(matches!(recv_action(&b.actions).await?, Action::Renew(10)));
    Ok(())
}

#[tokio::test]
async fn settings_survive_restart_without_restoring_a_session() -> Result<()> {
    use inputshare_ipc::{Preferences, Theme};

    let root = tempfile::tempdir()?;
    let mut h = setup_manual(root.path(), "a").await?;
    let prefs = Preferences {
        name: "Office PC".into(),
        theme: Theme::Dark,
    };
    h.agent.command(Command::Configure(prefs.clone())).await?;
    assert_eq!(h.agent.snapshot().name, "Office PC");
    for name in ["bad\nname".to_owned(), "x".repeat(49)] {
        assert!(
            h.agent
                .command(Command::Configure(Preferences {
                    name,
                    theme: Theme::Light
                }))
                .await
                .is_err()
        );
    }
    let mut restarted = make_harness(root.path(), "a", Some(Store::at(root.path().join("a"))?))?;
    restarted
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![mouse(7)])))?;
    let snapshot = restarted.agent.snapshot();
    assert_eq!(snapshot.state, State::Idle);
    assert_eq!(snapshot.preferences, prefs);
    assert_eq!(snapshot.name, "Office PC");
    assert_eq!(snapshot.rows[0].stage, Stage::Private);
    assert!(!snapshot.auto_reconnect);
    assert_eq!(snapshot.scope, NetworkScope::LanOnly);
    restarted
        .agent
        .command(Command::Configure(Preferences::default()))
        .await?;
    assert_eq!(
        restarted.agent.snapshot().name,
        "Default".to_string().replace("Default", "a")
    );
    Ok(())
}

#[tokio::test]
async fn upgrade_from_v1_0_0_and_corrupt_connection_settings() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("legacy");
    // Create v1.0.0 store without connection-v1.
    let mut store = Store::at(dir.clone())?;
    let peer_id = inputshare_transport::Identity::generate()?;
    store.trust(peer_id.cert.clone())?;
    let layout = inputshare_core::Layout {
        revision: 2,
        edge: Some(inputshare_core::Edge::Right),
        members: vec![inputshare_core::Member {
            host: Side::Local,
            key: [7; 16],
        }],
    };
    store.save_layout(layout.clone())?;
    drop(store);

    // Delete connection-v1 to simulate exact v1.0.0 upgrade.
    let conn_path = dir.join("connection-v1");
    if conn_path.exists() {
        std::fs::remove_file(&conn_path)?;
    }
    let upgraded = Store::at(dir.clone())?;
    assert_eq!(upgraded.pin.as_deref(), Some(peer_id.cert.as_slice()));
    assert_eq!(upgraded.layout, layout);
    assert_eq!(upgraded.connection.scope, NetworkScope::LanOnly);
    assert!(!upgraded.connection.auto_reconnect);
    assert!(!upgraded.connection.paused);
    assert!(upgraded.settings_warning.is_none());
    drop(upgraded);

    // Write corrupt/unknown-version/oversized/mismatched connection-v1 -> must degrade safely.
    for bad in [
        vec![1, 2, 3], // truncated
        inputshare_protocol::encode(&crate::identity::ConnectionSettings {
            version: 99,
            ..Default::default()
        })?,
        inputshare_protocol::encode(&crate::identity::ConnectionSettings {
            version: 1,
            peer_fingerprint: Some([0xff; 32]),
            auto_reconnect: true,
            ..Default::default()
        })?,
    ] {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::remove_file(&conn_path);
            let mut f = std::fs::OpenOptions::new()
                .mode(0o600)
                .write(true)
                .truncate(true)
                .create(true)
                .open(&conn_path)?;
            std::io::Write::write_all(&mut f, &bad)?;
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(&conn_path);
            std::fs::write(&conn_path, &bad)?;
        }
        let s = Store::at(dir.clone())?;
        assert!(s.settings_warning.is_some());
        assert!(!s.connection.auto_reconnect);
        assert_eq!(s.connection.scope, NetworkScope::LanOnly);
        assert!(s.connection.paused);
        assert_eq!(s.pin.as_deref(), Some(peer_id.cert.as_slice()));
        assert_eq!(s.layout, layout);
    }
    Ok(())
}

#[tokio::test]
async fn pairing_is_explicit_and_persistent() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut a = make_harness(root.path(), "a", None)?;
    let mut b = make_harness(root.path(), "b", None)?;
    a.agent.conn.test_allow_loopback = true;
    b.agent.conn.test_allow_loopback = true;
    let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    a.agent
        .command(Command::Pair { addr, listen: true })
        .await?;
    b.agent
        .command(Command::Pair {
            addr,
            listen: false,
        })
        .await?;
    next_step(&mut a.agent).await?;
    next_step(&mut b.agent).await?;
    assert_eq!(a.agent.derive_state(), State::Verify);
    assert_eq!(b.agent.derive_state(), State::Verify);
    assert!(a.agent.command(Command::Trust("bad".into())).await.is_err());
    assert!(a.agent.store.pin.is_none());
    a.agent
        .command(Command::Trust(b.agent.snapshot().identity))
        .await?;
    b.agent
        .command(Command::Trust(a.agent.snapshot().identity))
        .await?;
    let restored = Store::at(root.path().join("a"))?;
    assert_eq!(restored.pin.as_ref(), Some(&b.agent.store.identity.cert));
    assert_eq!(restored.identity.cert, a.agent.store.identity.cert);
    Ok(())
}

#[tokio::test]
async fn consent_and_pool_loss() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut h = setup_manual(root.path(), "a").await?;
    let request = Control::Request {
        route: Route { id: 9, revision: 0 },
        forward: true,
    };
    assert!(h.agent.incoming(Message::Control(request)).is_err());
    assert!(
        h.agent
            .worker_event(WorkerEvent::Event(Event::Inventory(vec![mouse(7)])))?
    );
    assert!(
        h.agent
            .worker_event(WorkerEvent::Event(Event::Inventory(vec![])))
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn bidirectional_routes_over_quic() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut a = setup_manual(root.path(), "a").await?;
    let mut b = setup_manual(root.path(), "b").await?;
    a.agent.store.trust(b.agent.store.identity.cert.clone())?;
    b.agent.store.trust(a.agent.store.identity.cert.clone())?;
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    a.agent.command(Command::Listen(addr)).await?;
    b.agent.command(Command::Connect(addr)).await?;
    complete_v3_pool_arming(&mut a, &mut b).await?;

    let r = Route { id: 7, revision: 0 };
    a.agent
        .command(Command::Route {
            host: Side::Local,
            route: r,
            target: Side::Peer,
        })
        .await?;
    a.agent
        .command(Command::Route {
            host: Side::Peer,
            route: r,
            target: Side::Local,
        })
        .await?;
    b.agent
        .command(Command::Route {
            host: Side::Peer,
            route: r,
            target: Side::Local,
        })
        .await?;
    next_step(&mut b.agent).await?;
    next_step(&mut b.agent).await?;
    next_step(&mut a.agent).await?;
    next_step(&mut a.agent).await?;
    let r = Route { id: 7, revision: 1 };
    assert!(
        matches!(recv_action(&a.actions).await?, Action::Prepare(route, DeviceKind::Mouse) if route == r)
    );
    assert!(
        matches!(recv_action(&b.actions).await?, Action::Prepare(route, DeviceKind::Mouse) if route == r)
    );
    a.agent
        .worker_event(WorkerEvent::Event(Event::Prepared(r)))?;
    b.agent
        .worker_event(WorkerEvent::Event(Event::Prepared(r)))?;
    tokio::try_join!(next_step(&mut a.agent), next_step(&mut b.agent))?;
    assert!(matches!(recv_action(&a.actions).await?, Action::Grab(route) if route == r));
    assert!(matches!(recv_action(&b.actions).await?, Action::Grab(route) if route == r));
    a.agent
        .worker_event(WorkerEvent::Event(Event::Grabbed(r)))?;
    b.agent
        .worker_event(WorkerEvent::Event(Event::Grabbed(r)))?;
    tokio::try_join!(next_step(&mut a.agent), next_step(&mut b.agent))?;
    let motion = Input::Motion { x: 15, y: -9 };
    assert_eq!(a.agent.pool.row(Side::Local, 7)?.target(), Side::Peer);
    assert_eq!(a.agent.pool.row(Side::Peer, 7)?.target(), Side::Local);
    a.agent
        .worker_event(WorkerEvent::Event(Event::Report(r, vec![motion])))?;
    b.agent
        .worker_event(WorkerEvent::Event(Event::Report(r, vec![motion])))?;
    tokio::try_join!(next_step(&mut a.agent), next_step(&mut b.agent))?;
    assert!(
        matches!(recv_action(&a.actions).await?, Action::Inject(route, events) if route == r && events == [motion])
    );
    assert!(
        matches!(recv_action(&b.actions).await?, Action::Inject(route, events) if route == r && events == [motion])
    );
    b.agent
        .command(Command::Route {
            host: Side::Peer,
            route: r,
            target: Side::Peer,
        })
        .await?;
    next_step(&mut a.agent).await?;
    assert!(matches!(recv_action(&a.actions).await?, Action::Release(route) if route == r));
    a.agent
        .worker_event(WorkerEvent::Event(Event::Released(r)))?;
    next_step(&mut b.agent).await?;
    assert!(matches!(recv_action(&b.actions).await?, Action::Remove(route) if route == r));
    b.agent.incoming(Message::Input(Report {
        route: r,
        events: vec![motion],
        pulse: 1,
    }))?;
    a.agent.link = None;
    next_step(&mut b.agent).await?;
    assert_ne!(b.agent.derive_state(), State::Connected);
    Ok(())
}

#[tokio::test]
async fn helper_stop_tracks_release_confirmation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut h = setup_manual(root.path(), "a").await?;
    h.agent.resume.input_state = InputState::Active;
    h.agent
        .break_session(DisconnectCause::PeerTimeout, "Peer timeout".into(), 11_000)
        .await;
    assert!(!h.agent.resume.release_unconfirmed);

    assert!(
        h.agent
            .worker_event(WorkerEvent::Event(Event::Stopped {
                cause: HelperStopCause::Fault,
                released: false,
                detail: "failed".into()
            }))
            .is_err()
    );
    h.agent
        .break_session(
            DisconnectCause::ReleaseUnconfirmed,
            "Release unconfirmed".into(),
            12_000,
        )
        .await;
    assert!(h.agent.resume.release_unconfirmed);
    assert_eq!(h.agent.resume.input_state, InputState::ReleaseUnconfirmed);
    Ok(())
}

#[tokio::test]
async fn sustained_input_burst_does_not_overflow_control_queue() -> Result<()> {
    let a = inputshare_transport::Identity::generate()?;
    let b = inputshare_transport::Identity::generate()?;
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let mut listener =
        SessionListener::bind(&a, &b.cert, &[addr], "A".into(), false, true, |_, _| {
            Some(PathKind::Lan)
        })?;
    let bound = listener.local_addrs()[0];
    let attempt = inputshare_transport::dial_intro(
        &b,
        &a.cert,
        inputshare_transport::DialTarget {
            local_bind: "127.0.0.1:0".parse()?,
            remote: bound,
            local_name: "B".into(),
            path: PathKind::Lan,
            allow_internet: false,
            can_receive: true,
        },
    )
    .await?;
    let (client_res, server_res) = tokio::join!(attempt.select(), async {
        let Some(ListenerEvent::Selection(sel)) = listener.next().await else {
            bail!("missing selection");
        };
        sel.accept().await
    });
    let mut server = server_res?;
    let client = client_res?;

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
    assert_eq!(ALPN, b"inputshare/3");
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
    let mut h = setup_manual(root.path(), "a").await?;
    let layout = group();
    assert!(
        h.agent
            .command(Command::SetLayout(layout.clone()))
            .await
            .is_err()
    );
    assert!(layout.resolve(&h.agent.pool.rows).is_none());
    h.agent.command(Command::Share(9, true)).await?;
    assert_eq!(layout.resolve(&h.agent.pool.rows).unwrap().len(), 2);
    let mut duplicate = h.agent.pool.rows[0].clone();
    duplicate.device.id = 8;
    h.agent.pool.rows.push(duplicate);
    assert!(layout.resolve(&h.agent.pool.rows).is_none());
    let mut devices = h.agent.pool.rows[..2]
        .iter()
        .map(|row| row.device.clone())
        .collect::<Vec<_>>();
    for device in &mut devices {
        device.id += 1000;
    }
    h.agent
        .store
        .trust(inputshare_transport::Identity::generate()?.cert)?;
    h.agent.store.save_layout(layout.clone())?;
    let mut store = Store::at(root.path().join("a"))?;
    assert_eq!(store.layout, layout);
    h.agent.clear_volatile_session_state();
    assert_eq!(
        h.agent.snapshot().layout,
        inputshare_core::Layout::default()
    );
    h.agent.resume.worker_has_access = true;
    h.agent.resume.pool_phase = PoolPhase::WaitingWorker;
    h.agent
        .worker_event(WorkerEvent::Event(Event::Inventory(devices)))?;
    assert!(layout.resolve(&h.agent.pool.rows).is_none());
    h.agent.command(Command::Share(1007, true)).await?;
    h.agent.command(Command::Share(1009, true)).await?;
    assert_eq!(
        layout.resolve(&h.agent.pool.rows).unwrap()[0].device.id,
        1007
    );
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
    let mut a = setup_manual(root.path(), "a").await?;
    let mut b = setup_manual(root.path(), "b").await?;
    a.agent.command(Command::Share(9, true)).await?;
    a.agent.store.trust(b.agent.store.identity.cert.clone())?;
    b.agent.store.trust(a.agent.store.identity.cert.clone())?;
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    a.agent.command(Command::Listen(addr)).await?;
    b.agent.command(Command::Connect(addr)).await?;
    complete_v3_pool_arming(&mut a, &mut b).await?;
    check_group_round_trip(a, b, inputshare_core::Edge::Right).await
}

#[tokio::test]
async fn enable_receiving_then_share_devices_and_cross_a_hot_corner() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, mut b) = paired_without_approval(root.path()).await?;
    for h in [&mut a, &mut b] {
        next_step(&mut h.agent).await?;
        h.agent.command(once(&[], true)).await?;
        h.agent
            .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
                (7, false),
                (9, false),
            ])))?;
        h.agent
            .worker_event(WorkerEvent::Event(Event::Inventory(vec![
                mouse(7),
                keyboard(9),
            ])))?;
    }
    complete_v3_pool_arming(&mut a, &mut b).await?;
    for h in [&a, &b] {
        assert!(
            h.agent
                .snapshot()
                .rows
                .iter()
                .all(|r| r.host == Side::Local && r.stage == Stage::Private)
        );
        assert!(!h.agent.snapshot().resume_for_login);
    }
    // A user can now add a device from either end without restarting input.
    a.agent.command(Command::Share(7, true)).await?;
    a.agent.command(Command::Share(9, true)).await?;
    b.agent.command(Command::Share(7, true)).await?;
    next_step(&mut a.agent).await?;
    next_step(&mut b.agent).await?;
    next_step(&mut b.agent).await?;
    assert_eq!(b.agent.pool.row(Side::Local, 9)?.stage, Stage::Private);
    check_group_round_trip(a, b, inputshare_core::Edge::TopRight).await
}

async fn check_group_round_trip(
    mut a: Harness,
    mut b: Harness,
    edge: inputshare_core::Edge,
) -> Result<()> {
    let mut keyboard_only = group();
    keyboard_only.members.remove(0);
    assert!(
        a.agent
            .command(Command::SetLayout(keyboard_only))
            .await
            .is_err()
    );
    let mut layout = group();
    layout.edge = Some(edge);
    a.agent.command(Command::SetLayout(layout)).await?;
    next_step(&mut b.agent).await?;
    assert_eq!(
        a.agent.snapshot().layout.clone().mirror(),
        b.agent.snapshot().layout
    );
    assert_eq!(b.agent.snapshot().layout.edge, Some(edge.opposite()));
    let (left, left_entry, _left_events) = cursor::Monitor::simulated();
    let (right, right_entry, _right_events) = cursor::Monitor::simulated();
    a.agent.handoff.monitor = Some(left);
    b.agent.handoff.monitor = Some(right);
    a.agent.cursor_event(cursor::Event::Ready)?;
    b.agent.cursor_event(cursor::Event::Ready)?;
    tokio::try_join!(next_step(&mut a.agent), next_step(&mut b.agent))?;
    assert!(!b.agent.cursor_event(cursor::Event::Cross(1))?);

    for revision in 1..=2 {
        assert!(a.agent.cursor_event(cursor::Event::Cross(32768))?);
        assert!(!a.agent.cursor_event(cursor::Event::Cross(2))?);
        next_step(&mut b.agent).await?;
        next_step(&mut a.agent).await?;
        let routes = [Route { id: 7, revision }, Route { id: 9, revision }];
        for route in routes {
            next_step(&mut b.agent).await?;
            assert!(matches!(recv_action(&b.actions).await?, Action::Prepare(r, _) if r == route));
            b.agent
                .worker_event(WorkerEvent::Event(Event::Prepared(route)))?;
            next_step(&mut a.agent).await?;
        }
        assert!(matches!(recv_action(&a.actions).await?, Action::GrabGroup(rs) if rs == routes));
        if revision == 1 {
            a.agent
                .worker_event(WorkerEvent::Event(Event::GroupBusy(DeviceKind::Keyboard)))?;
        } else {
            for r in routes {
                a.agent
                    .worker_event(WorkerEvent::Event(Event::Grabbed(r)))?;
            }
        }
        for _ in 0..3 {
            next_step(&mut b.agent).await?;
        }
        if revision == 1 {
            assert_eq!(right_entry(), None);
            for route in routes {
                assert!(matches!(recv_action(&b.actions).await?, Action::Remove(r) if r == route));
                assert_eq!(a.agent.pool.exact(Side::Local, route)?.stage, Stage::Home);
            }
        }
    }
    assert_eq!(right_entry(), Some(32768));
    b.agent.pulses.push_back((99, 10, Instant::now()));
    b.agent.incoming(Message::Input(Report {
        pulse: 99,
        route: Route { id: 7, revision: 2 },
        events: vec![Input::Motion { x: 12, y: 1 }],
    }))?;
    b.agent.cursor_event(cursor::Event::Placed)?;
    assert!(matches!(
        recv_action(&b.actions).await?,
        Action::Inject(_, _)
    ));
    assert_eq!(b.agent.pool.row(Side::Local, 7)?.stage, Stage::Home);
    assert_eq!(b.agent.pool.row(Side::Peer, 7)?.target(), Side::Local);
    assert_eq!(b.agent.pool.row(Side::Peer, 9)?.target(), Side::Local);
    assert!(!a.agent.cursor_event(cursor::Event::Cross(4))?);

    assert!(b.agent.cursor_event(cursor::Event::Cross(12000))?);
    next_step(&mut a.agent).await?;
    next_step(&mut b.agent).await?;
    next_step(&mut a.agent).await?;
    assert_eq!(left_entry(), Some(12000));
    a.agent.cursor_event(cursor::Event::Placed)?;
    for id in [7, 9] {
        let route = Route { id, revision: 2 };
        assert!(matches!(recv_action(&a.actions).await?, Action::Release(r) if r == route));
        a.agent
            .worker_event(WorkerEvent::Event(Event::Released(route)))?;
        next_step(&mut b.agent).await?;
        assert!(matches!(recv_action(&b.actions).await?, Action::Remove(r) if r == route));
        assert_eq!(b.agent.pool.exact(Side::Peer, route)?.stage, Stage::Home);
    }
    Ok(())
}

async fn paired_without_approval(root: &std::path::Path) -> Result<(Harness, Harness)> {
    let mut a = make_harness(root, "a", None)?;
    let mut b = make_harness(root, "b", None)?;
    a.agent.store.trust(b.agent.store.identity.cert.clone())?;
    b.agent.store.trust(a.agent.store.identity.cert.clone())?;

    for harness in [&mut a, &mut b] {
        harness
            .agent
            .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
                (7, false),
                (9, false),
            ])))?;
        harness
            .agent
            .worker_event(WorkerEvent::Event(Event::Inventory(vec![
                Device {
                    access: Access::Restricted,
                    ..mouse(7)
                },
                Device {
                    access: Access::Restricted,
                    ..keyboard(9)
                },
            ])))?;
    }

    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let mut listener = SessionListener::bind(
        &a.agent.store.identity,
        &b.agent.store.identity.cert,
        &[addr],
        "A".into(),
        false,
        false,
        |_, _| Some(PathKind::Lan),
    )?;
    let bound = listener.local_addrs()[0];
    let attempt = inputshare_transport::dial_intro(
        &b.agent.store.identity,
        &a.agent.store.identity.cert,
        inputshare_transport::DialTarget {
            local_bind: "127.0.0.1:0".parse()?,
            remote: bound,
            local_name: "B".into(),
            path: PathKind::Lan,
            allow_internet: false,
            can_receive: false,
        },
    )
    .await?;
    let (client_res, server_res) = tokio::join!(attempt.select(), async {
        let Some(ListenerEvent::Selection(sel)) = listener.next().await else {
            bail!("missing selection");
        };
        let peer = sel.peer.clone();
        Ok::<_, anyhow::Error>((sel.accept().await?, peer))
    });
    let (s_link, s_peer) = server_res?;
    let c_link = client_res?;

    a.agent
        .on_authenticated(
            s_link,
            s_peer,
            PathKind::Lan,
            TransportRole::Listener,
            10_000,
        )
        .await;
    b.agent
        .on_authenticated(
            c_link,
            PeerIntroInfo {
                name: "A".into(),
                path: PathKind::Lan,
                allow_internet: false,
                can_receive: false,
            },
            PathKind::Lan,
            TransportRole::Dialer,
            10_000,
        )
        .await;

    Ok((a, b))
}

fn once(ids: &[u32], receive: bool) -> Command {
    Command::ResumeInput {
        device_ids: ids.to_vec(),
        allow_receive: receive,
        remember_for_login: false,
        allow_internet_input: false,
    }
}

fn unlocked_inventory(agent: &mut Agent) -> Result<()> {
    agent.worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
        (107, false),
        (109, false),
        (105, true),
    ])))?;
    agent.worker_event(WorkerEvent::Event(Event::Inventory(vec![
        mouse(107),
        keyboard(109),
        trackpad(105),
    ])))?;
    Ok(())
}

#[tokio::test]
async fn manual_usb_approval_and_receive_only_arm_both_peers() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, mut b) = paired_without_approval(root.path()).await?;
    next_step(&mut a.agent).await?;
    next_step(&mut b.agent).await?;
    for h in [&a, &b] {
        assert!(h.agent.snapshot().capabilities.can_resume_input);
        assert!(h.agent.notice.contains("Approval needed here"));
    }
    a.agent.command(once(&[7, 9], false)).await?;
    unlocked_inventory(&mut a.agent)?;
    assert_eq!(
        a.agent.resume.input_state,
        InputState::WaitingForPeerApproval
    );
    assert!(a.agent.snapshot().capabilities.can_resume_input);
    next_step(&mut b.agent).await?;
    let request = b.agent.snapshot().input_request.unwrap();
    assert_eq!(request.device_count, 2);
    assert!(!request.allow_receive);
    assert!(b.agent.notice.contains("allow receiving here"));
    assert_eq!(b.agent.resume.pool_phase, PoolPhase::Idle);
    assert!(!b.agent.resume.worker_has_access);
    b.agent.command(once(&[], true)).await?;
    unlocked_inventory(&mut b.agent)?;
    complete_v3_pool_arming(&mut a, &mut b).await?;
    assert_eq!(b.agent.pool.row(Side::Peer, 107)?.stage, Stage::Home);
    assert_eq!(b.agent.pool.row(Side::Peer, 109)?.stage, Stage::Home);
    assert_eq!(a.agent.pool.row(Side::Local, 105)?.stage, Stage::Private);
    assert!(b.agent.pool.row(Side::Peer, 105).is_err());
    assert!(a.agent.command(once(&[], true)).await.is_err());
    a.agent
        .break_session(DisconnectCause::Suspend, "Sleep".into(), 11_000)
        .await;
    assert!(a.agent.resume.grant.is_none());
    Ok(())
}

#[tokio::test]
async fn approval_expires_if_peer_keeps_responding_but_never_starts_input() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, mut b) = paired_without_approval(root.path()).await?;
    next_step(&mut a.agent).await?;
    next_step(&mut b.agent).await?;
    a.agent.command(once(&[7], false)).await?;
    unlocked_inventory(&mut a.agent)?;
    next_step(&mut b.agent).await?;
    b.agent.command(once(&[], true)).await?;
    unlocked_inventory(&mut b.agent)?;
    let PoolPhase::WaitingReady { deadline_ms, .. } = b.agent.resume.pool_phase else {
        bail!("Expected both approvals");
    };
    // Presence traffic alone must not keep partially armed input alive.
    b.agent.now_override = Some(deadline_ms);
    b.agent.conn.last_boottime_ms = deadline_ms;
    b.agent.conn.last_sanity_check_ms = deadline_ms;
    b.agent.conn.presence_last_recv_ms = Some(deadline_ms);
    b.agent.tick().await?;
    assert!(b.agent.link.is_none());
    assert!(!b.agent.resume.worker_has_access);
    assert!(b.agent.resume.grant.is_none());
    assert_eq!(b.agent.resume.pool_phase, PoolPhase::Idle);
    assert!(b.agent.notice.contains("did not start"));
    Ok(())
}

#[tokio::test]
async fn editing_receive_only_while_peer_replies_uses_the_new_offer() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, mut b) = paired_without_approval(root.path()).await?;
    next_step(&mut a.agent).await?;
    next_step(&mut b.agent).await?;
    a.agent.command(once(&[], true)).await?;
    unlocked_inventory(&mut a.agent)?;
    next_step(&mut b.agent).await?;
    assert_eq!(b.agent.snapshot().input_request.unwrap().device_count, 0);
    b.agent.command(once(&[7], true)).await?;
    unlocked_inventory(&mut b.agent)?;
    assert!(matches!(
        b.agent.resume.pool_phase,
        PoolPhase::WaitingReady { .. }
    ));
    a.agent.command(once(&[109], true)).await?;
    complete_v3_pool_arming(&mut a, &mut b).await?;
    assert_eq!(a.agent.pool.row(Side::Peer, 107)?.stage, Stage::Home);
    assert_eq!(b.agent.pool.row(Side::Peer, 109)?.stage, Stage::Home);
    assert!(b.agent.pool.row(Side::Peer, 107).is_err());
    Ok(())
}

#[tokio::test]
async fn ambiguous_port_needs_a_fresh_selection_from_the_unlocked_worker() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, _b) = paired_without_approval(root.path()).await?;
    a.agent.command(once(&[7], false)).await?;
    a.agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
            (107, false),
            (108, false),
        ])))?;
    a.agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![
            mouse(107),
            mouse(108),
        ])))?;
    assert_eq!(a.agent.resume.input_state, InputState::NeedsLocalApproval);
    let reason = a.agent.notice.clone();
    next_step(&mut a.agent).await?;
    assert_eq!(a.agent.notice, reason);
    assert!(!a.agent.resume.needs_review.is_empty());
    a.agent.command(once(&[108], false)).await?;
    assert_eq!(a.agent.pool.row(Side::Local, 107)?.stage, Stage::Private);
    assert_eq!(a.agent.pool.row(Side::Local, 108)?.stage, Stage::Home);
    assert!(a.agent.resume.needs_review.is_empty());
    Ok(())
}

#[tokio::test]
async fn transport_authenticated_cannot_route_inject_or_grab_without_consent() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut a, _b) = paired_without_approval(root.path()).await?;
    assert_eq!(
        a.agent.snapshot().connectivity,
        ConnectivityState::Authenticated
    );
    assert_eq!(a.agent.snapshot().state, State::Authenticated);
    assert_eq!(
        a.agent.snapshot().input_state,
        InputState::NeedsLocalApproval
    );
    assert!(
        a.actions
            .lock()
            .unwrap()
            .last_mut()
            .unwrap()
            .try_recv()
            .is_err()
    );

    // Transport-only session rejects Route commands, Input reports, and Control::Request.
    assert!(
        a.agent
            .command(Command::Route {
                host: Side::Local,
                route: Route { id: 7, revision: 0 },
                target: Side::Peer,
            })
            .await
            .is_err()
    );
    assert!(
        a.agent
            .incoming(Message::Input(Report {
                pulse: 1,
                route: Route { id: 7, revision: 1 },
                events: vec![Input::Motion { x: 1, y: 1 }],
            }))
            .is_err()
    );
    assert!(
        a.agent
            .incoming(Message::Control(Control::Request {
                route: Route { id: 7, revision: 0 },
                forward: true,
            }))
            .is_err()
    );

    // PresencePing / PresencePong never calls Action::Renew.
    a.agent
        .incoming(Message::Control(Control::PresencePing(1)))?;
    assert!(
        a.actions
            .lock()
            .unwrap()
            .last_mut()
            .unwrap()
            .try_recv()
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn reference_reconnect_trace_sleep_wake_new_ip_and_group_handoff() -> Result<()> {
    let root = tempfile::tempdir()?;
    let h1 = make_harness(root.path(), "alpha", None)?;
    let h2 = make_harness(root.path(), "beta", None)?;
    // Order identities deterministically so `listener` has smaller 32-byte digest.
    let (mut listener, mut dialer) = if h1.agent.local_fp() < h2.agent.local_fp() {
        (h1, h2)
    } else {
        (h2, h1)
    };
    listener.agent.conn.test_allow_loopback = true;
    dialer.agent.conn.test_allow_loopback = true;

    listener
        .agent
        .store
        .trust(dialer.agent.store.identity.cert.clone())?;
    dialer
        .agent
        .store
        .trust(listener.agent.store.identity.cert.clone())?;

    // Give listener a trackpad (id 5), dialer a mouse (id 7) + keyboard (id 9).
    listener
        .agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![(5, true)])))?;
    listener
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![trackpad(5)])))?;
    dialer
        .agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
            (7, true),
            (9, true),
        ])))?;
    dialer
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![
            mouse(7),
            keyboard(9),
        ])))?;

    // Enable auto-reconnect and approve same-login LAN resume on both sides.
    listener
        .agent
        .command(Command::SetAutoReconnect(true))
        .await?;
    dialer
        .agent
        .command(Command::SetAutoReconnect(true))
        .await?;
    listener.agent.command(Command::Start).await?;
    dialer.agent.command(Command::Start).await?;

    listener
        .agent
        .command(Command::ResumeInput {
            device_ids: vec![5],
            allow_receive: true,
            remember_for_login: true,
            allow_internet_input: false,
        })
        .await?;
    dialer
        .agent
        .command(Command::ResumeInput {
            device_ids: vec![7, 9],
            allow_receive: true,
            remember_for_login: true,
            allow_internet_input: false,
        })
        .await?;

    // Simulate initial LAN discovery hitting listener's bound port.
    let port1 = listener.agent.conn.listener_addrs[0].port();
    let addr1: SocketAddr = format!("127.0.0.1:{port1}").parse()?;
    dialer
        .lan_tx
        .send(LanEvent::PeerCandidates(vec![LanPeerCandidate {
            instance: "inst-1".into(),
            addrs: vec![(1, addr1)],
            seen_ms: 10_000,
        }]))
        .await?;

    // Drive dialer + listener until Dialer has dialed and both armed.
    for _ in 0..10 {
        let _ = tokio::time::timeout(Duration::from_millis(50), listener.agent.next()).await;
        let _ = tokio::time::timeout(Duration::from_millis(50), dialer.agent.next()).await;
        if matches!(
            listener.agent.resume.pool_phase,
            PoolPhase::WaitingWorker
                | PoolPhase::WaitingOffer { .. }
                | PoolPhase::WaitingReady { .. }
                | PoolPhase::Arming { .. }
        ) && listener.agent.link.is_some()
            && dialer.agent.link.is_some()
        {
            break;
        }
    }
    assert!(listener.agent.link.is_some() && dialer.agent.link.is_some());

    // Emit fresh worker inventories (with access) on both sides.
    listener
        .agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![(105, true)])))?;
    listener
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![trackpad(105)])))?;
    dialer
        .agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
            (107, true),
            (109, true),
        ])))?;
    dialer
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![
            mouse(107),
            keyboard(109),
        ])))?;

    complete_v3_pool_arming(&mut listener, &mut dialer).await?;

    // Configure saved group containing dialer's keyboard+mouse on dialer's Right edge.
    let saved = inputshare_core::Layout {
        revision: 0,
        edge: Some(inputshare_core::Edge::Right),
        members: vec![
            inputshare_core::Member {
                host: Side::Local,
                key: [7; 16],
            },
            inputshare_core::Member {
                host: Side::Local,
                key: [9; 16],
            },
        ],
    };
    dialer.agent.command(Command::SetLayout(saved)).await?;
    next_step(&mut listener.agent).await?;
    assert_eq!(listener.agent.store.layout.revision, 0); // only saver persists locally
    listener
        .agent
        .store
        .save_layout(listener.agent.handoff.layout.clone())?;

    // Event 1: Listener locks and sleeps!
    listener
        .platform_tx
        .send(PlatformEvent::PrepareForSleep(true))
        .await?;
    next_step(&mut listener.agent).await?;
    assert_eq!(
        listener.agent.snapshot().connectivity,
        ConnectivityState::WaitingForUnlock
    );
    assert!(listener.agent.link.is_none());
    // Dialer detects close and starts waiting/backoff.
    next_step(&mut dialer.agent).await?;
    assert!(dialer.agent.link.is_none());
    assert!(dialer.agent.resume.grant.is_some());

    // Event 2: Listener wakes while still locked -> must NOT listen or arm!
    listener.desktop.lock().unwrap().locked = true;
    listener.desktop.lock().unwrap().sleeping = false;
    listener.desktop.lock().unwrap().active_unlocked = false;
    listener
        .platform_tx
        .send(PlatformEvent::PrepareForSleep(false))
        .await?;
    next_step(&mut listener.agent).await?;
    assert_eq!(
        listener.agent.snapshot().connectivity,
        ConnectivityState::WaitingForUnlock
    );
    assert!(listener.agent.conn.listener.is_none());

    // Event 3: Listener unlocks before Wi-Fi is ready -> WaitingForNetwork!
    *listener.network.lock().unwrap() = NetworkSnapshot::default();
    listener.agent.conn.test_allow_loopback = false; // strictly check no LAN!
    let mut d = unlocked();
    listener.desktop.lock().unwrap().clone_from(&d);
    listener
        .platform_tx
        .send(PlatformEvent::Session(d.clone()))
        .await?;
    next_step(&mut listener.agent).await?;
    assert_eq!(
        listener.agent.snapshot().connectivity,
        ConnectivityState::WaitingForNetwork
    );

    // Event 4: Listener gets a new address -> rebuilds listener, dialer discovers new port/IP!
    listener.agent.conn.test_allow_loopback = true;
    *listener.network.lock().unwrap() = lan_net(44);
    listener
        .platform_tx
        .send(PlatformEvent::NetworkChanged)
        .await?;
    next_step(&mut listener.agent).await?;
    assert_eq!(
        listener.agent.snapshot().connectivity,
        ConnectivityState::LookingForPeer
    );
    let port2 = listener.agent.conn.listener_addrs[0].port();
    let addr2: SocketAddr = format!("127.0.0.1:{port2}").parse()?;
    dialer.agent.now_override = Some(15_000);
    dialer
        .lan_tx
        .send(LanEvent::PeerCandidates(vec![LanPeerCandidate {
            instance: "inst-2".into(),
            addrs: vec![(1, addr2)],
            seen_ms: 15_000,
        }]))
        .await?;
    for _ in 0..10 {
        let _ = tokio::time::timeout(Duration::from_millis(50), listener.agent.next()).await;
        let _ = tokio::time::timeout(Duration::from_millis(50), dialer.agent.next()).await;
        if listener.agent.link.is_some() && dialer.agent.link.is_some() {
            break;
        }
    }
    assert!(listener.agent.link.is_some() && dialer.agent.link.is_some());

    // Event 5: Both workers rebuild inventory with NEW reordered numeric IDs!
    listener
        .agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![(505, true)])))?;
    listener
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![trackpad(505)])))?;
    dialer
        .agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![
            (507, true),
            (509, true),
        ])))?;
    dialer
        .agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![
            keyboard(509),
            mouse(507),
        ])))?;

    complete_v3_pool_arming(&mut listener, &mut dialer).await?;

    // Event 6: Saved group re-resolved to new IDs (507, 509) and starts home; crossing transfers!
    assert_eq!(dialer.agent.pool.row(Side::Local, 507)?.stage, Stage::Home);
    assert_eq!(dialer.agent.pool.row(Side::Local, 509)?.stage, Stage::Home);
    let (l_mon, _l_entry, _l_events) = cursor::Monitor::simulated();
    let (d_mon, _d_entry, _d_events) = cursor::Monitor::simulated();
    listener.agent.handoff.monitor = Some(l_mon);
    dialer.agent.handoff.monitor = Some(d_mon);
    listener.agent.cursor_event(cursor::Event::Ready)?;
    dialer.agent.cursor_event(cursor::Event::Ready)?;
    for _ in 0..8 {
        if listener.agent.handoff.peer_ready && dialer.agent.handoff.peer_ready {
            break;
        }
        let _ = tokio::time::timeout(Duration::from_millis(40), listener.agent.next()).await;
        let _ = tokio::time::timeout(Duration::from_millis(40), dialer.agent.next()).await;
    }
    assert!(dialer.agent.cursor_event(cursor::Event::Cross(20_000))?);
    d.active_unlocked = true;
    Ok(())
}

#[tokio::test]
async fn stop_emergency_forget_and_quit_win_over_wakes_and_retries() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut h = make_harness(root.path(), "a", None)?;
    let peer = inputshare_transport::Identity::generate()?;
    h.agent.store.trust(peer.cert.clone())?;
    h.agent.command(Command::SetAutoReconnect(true)).await?;
    h.agent.command(Command::Start).await?;
    h.agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![(7, true)])))?;
    h.agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![mouse(7)])))?;
    h.agent
        .command(Command::ResumeInput {
            device_ids: vec![7],
            allow_receive: true,
            remember_for_login: true,
            allow_internet_input: false,
        })
        .await?;

    // Local Stop persists pause and clears volatile grant.
    h.agent.command(Command::Stop).await?;
    assert!(h.agent.store.connection.paused);
    assert!(h.agent.resume.grant.is_none());
    assert_eq!(
        h.agent.snapshot().connectivity,
        ConnectivityState::Blocked(BlockReason::Paused)
    );

    // Wake, network change, and RetryNow cannot clear a durable pause.
    h.platform_tx
        .send(PlatformEvent::PrepareForSleep(false))
        .await?;
    next_step(&mut h.agent).await?;
    h.platform_tx.send(PlatformEvent::NetworkChanged).await?;
    next_step(&mut h.agent).await?;
    assert!(h.agent.command(Command::RetryNow).await.is_err());
    assert!(h.agent.store.connection.paused);

    // Enabling reconnect in Settings cannot clear an existing pause either.
    h.agent.command(Command::SetAutoReconnect(true)).await?;
    assert!(h.agent.store.connection.paused);

    // Deliberate Start clears pause; Forget removes all trust and bindings.
    h.agent.command(Command::Start).await?;
    assert!(!h.agent.store.connection.paused);
    h.agent.command(Command::Forget).await?;
    assert!(h.agent.store.pin.is_none());
    assert!(!h.agent.store.connection.auto_reconnect);
    Ok(())
}

#[tokio::test]
async fn device_matching_settling_window_and_unplug_collapse() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut a = make_harness(root.path(), "a", None)?;
    let peer = inputshare_transport::Identity::generate()?;
    a.agent.store.trust(peer.cert.clone())?;
    a.agent.command(Command::SetAutoReconnect(true)).await?;
    a.agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![(7, true)])))?;
    a.agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![mouse(7)])))?;
    let grant = a.agent.resume.build_grant_from_selection(
        &a.agent.pool.rows,
        resume::GrantRequest {
            device_ids: &[7],
            allow_receive: true,
            remember_for_login: true,
            allow_internet_input: false,
            session_key: unlocked().session_key,
            peer_digest: fingerprint_bytes(&peer.cert),
            permitted_paths: NetworkScope::LanOnly,
        },
    )?;

    // Weak key must be rejected for login-scoped automatic restore.
    a.agent
        .worker_event(WorkerEvent::Event(Event::KeyQuality(vec![(8, false)])))?;
    a.agent
        .worker_event(WorkerEvent::Event(Event::Inventory(vec![Device {
            id: 8,
            ..mouse(8)
        }])))?;
    assert!(
        a.agent
            .resume
            .build_grant_from_selection(
                &a.agent.pool.rows,
                resume::GrantRequest {
                    device_ids: &[8],
                    allow_receive: true,
                    remember_for_login: true,
                    allow_internet_input: false,
                    session_key: unlocked().session_key,
                    peer_digest: fingerprint_bytes(&peer.cert),
                    permitted_paths: NetworkScope::LanOnly,
                },
            )
            .is_err()
    );

    // Simulate authenticated link + settling window for missing USB mouse.
    let (l1, _l2) = {
        let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
        let mut lst = SessionListener::bind(
            &a.agent.store.identity,
            &peer.cert,
            &[addr],
            "A".into(),
            false,
            true,
            |_, _| Some(PathKind::Lan),
        )?;
        let att = inputshare_transport::dial_intro(
            &peer,
            &a.agent.store.identity.cert,
            inputshare_transport::DialTarget {
                local_bind: "127.0.0.1:0".parse()?,
                remote: lst.local_addrs()[0],
                local_name: "P".into(),
                path: PathKind::Lan,
                allow_internet: false,
                can_receive: true,
            },
        )
        .await?;
        let (c, s) = tokio::join!(att.select(), async {
            let Some(ListenerEvent::Selection(sel)) = lst.next().await else {
                bail!("no sel");
            };
            sel.accept().await
        });
        (s?, c?)
    };
    a.agent.link = Some(l1);
    a.agent.resume.worker_has_access = true;
    a.agent.resume.worker_inventory_ready = true;
    a.agent.resume.grant = Some(grant.clone());
    a.agent.pool.inventory(vec![])?; // USB mouse hasn't enumerated yet!
    a.agent.begin_pool_negotiation_from_current_worker(10_000)?;
    assert!(matches!(
        a.agent.resume.pool_phase,
        PoolPhase::Settling { started_ms: 10_000 }
    ));

    // Continue ticking while the device settles. A single 5s gap models sleep.
    a.agent.now_override = Some(14_999);
    a.agent.tick().await?;
    assert_eq!(a.agent.resume.input_state, InputState::Preparing);
    a.agent.now_override = Some(15_000);
    a.agent.tick().await?;
    assert_eq!(a.agent.resume.input_state, InputState::NeedsLocalApproval);
    assert!(!a.agent.resume.needs_review.is_empty());
    Ok(())
}

#[tokio::test]
async fn tailscale_opt_in_lan_preference_and_scope_narrowing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut h = make_harness(root.path(), "a", None)?;
    let peer = inputshare_transport::Identity::generate()?;
    h.agent.store.trust(peer.cert.clone())?;
    *h.network.lock().unwrap() = NetworkSnapshot {
        interfaces: vec![NetInterface {
            index: 5,
            name: "tailscale0".into(),
            kind: InterfaceKind::Tunnel,
            up: true,
            addrs: vec![NetAddr {
                ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
                prefix_len: 32,
            }],
        }],
        routes: vec![NetRoute {
            iface_index: 5,
            destination: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
            prefix_len: 10,
            gateway: None,
        }],
    };
    *h.ts_state.lock().unwrap() = ProviderSnapshot {
        state: ProviderState::Ready,
        local_node_id: Some("self-1".into()),
        local_ips: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10))],
        peers: vec![ProviderPeer {
            node_id: "peer-2".into(),
            name: "Legion".into(),
            ips: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 22))],
            online: true,
            relayed: Some(false),
        }],
    };
    let mut next = h.agent.store.connection.clone();
    next.overlay = Some(OverlayBinding {
        peer_fingerprint: fingerprint_bytes(&peer.cert),
        local_node_id: "self-1".into(),
        peer_node_id: "peer-2".into(),
        peer_name: "Legion".into(),
    });
    h.agent.store.save_connection(next)?;

    // In LanOnly mode, Tailscale target is rejected even if overlay binding exists.
    assert!(
        h.agent
            .conn
            .validate_target(
                &h.network.lock().unwrap(),
                NetworkScope::LanOnly,
                &[IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10))],
                &[IpAddr::V4(Ipv4Addr::new(100, 64, 0, 22))],
                "100.64.0.22:48736".parse()?,
                0
            )
            .is_none()
    );

    // Enabling LanAndInternet allows the bound Tailscale target.
    h.agent
        .command(Command::SetScope(NetworkScope::LanAndInternet))
        .await?;
    assert!(
        h.agent
            .conn
            .validate_target(
                &h.network.lock().unwrap(),
                NetworkScope::LanAndInternet,
                &[IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10))],
                &[IpAddr::V4(Ipv4Addr::new(100, 64, 0, 22))],
                "100.64.0.22:48736".parse()?,
                0
            )
            .is_some()
    );

    // LAN-only consent cannot automatically arm over Tailscale path!
    let lan_only_grant = resume::VolatileGrant {
        session_key: unlocked().session_key,
        peer_digest: fingerprint_bytes(&peer.cert),
        permitted_paths: NetworkScope::LanAndInternet,
        send_devices: vec![],
        allow_receive: true,
        remember_for_login: true,
        allow_internet_input: false,
        revision: 1,
    };
    assert!(!lan_only_grant.valid_for(
        &unlocked().session_key,
        &fingerprint_bytes(&peer.cert),
        PathKind::Tailscale
    ));

    // If local Tailscale node ID changes, saved overlay binding is invalidated!
    h.ts_state.lock().unwrap().local_node_id = Some("self-new".into());
    h.agent.spawn_provider_refresh(true);
    assert!(h.agent.store.connection.overlay.is_none());
    Ok(())
}

#[tokio::test]
async fn receive_only_and_permission_direction_mismatch() -> Result<()> {
    // Receive-only local + peer offering mouse succeeds.
    let peer_mouse = vec![mouse(1)];
    assert!(validate_remote_pool_offer(&peer_mouse, false, 0, true).is_ok());
    // Peer offering mouse + local receive disabled fails!
    assert!(validate_remote_pool_offer(&peer_mouse, true, 0, false).is_err());
    // Local offering mouse + peer receive disabled fails!
    assert!(validate_remote_pool_offer(&[], false, 1, true).is_err());
    // Both peers may enable receiving before either selects a device.
    assert!(validate_remote_pool_offer(&[], true, 0, true).is_ok());
    assert!(validate_remote_pool_offer(&[], false, 0, true).is_err());
    Ok(())
}
