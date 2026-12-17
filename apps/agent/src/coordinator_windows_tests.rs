use super::*;
use inputshare_core::{Bus, Device, Input};

fn keyboard(access: Access) -> Device {
    Device {
        key: [9; 16],
        id: 9,
        kind: DeviceKind::Keyboard,
        name: "Physical keyboard".into(),
        bus: Bus::Usb,
        access,
    }
}

fn unlocked_desktop() -> DesktopStatus {
    DesktopStatus {
        active_unlocked: true,
        sleeping: false,
        locked: false,
        display_off: false,
        can_receive: true,
        session_key: "win-1".into(),
    }
}

fn test_agent(
    dir: &std::path::Path,
    name: &str,
) -> Result<(
    Agent,
    tokio::sync::mpsc::Receiver<Action>,
    tokio::sync::mpsc::Sender<Event>,
)> {
    let (worker, commands, events) = Worker::simulated();
    let (platform, _, _, _) =
        PlatformWatcher::simulated(unlocked_desktop(), NetworkSnapshot::default());
    let (lan, _, _, _) = LanManager::simulated();
    let (ts, _) = TailscaleProvider::fake(ProviderSnapshot::not_installed());
    let agent = Agent::with_backends(
        Store::at(dir.join(name))?,
        worker,
        name.into(),
        platform,
        lan,
        ts,
    );
    Ok((agent, commands, events))
}

#[tokio::test]
async fn unsupported_keyboard_allows_recovery_but_not_sharing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut agent, _commands, _events) = test_agent(root.path(), "receiver")?;
    agent.resume.worker_has_access = true;
    agent.resume.pool_phase = PoolPhase::WaitingWorker;
    assert!(
        agent
            .worker_event(WorkerEvent::Event(Event::Inventory(vec![])))
            .is_err()
    );
    assert!(
        agent
            .worker_event(WorkerEvent::Event(Event::Inventory(vec![keyboard(
                Access::Restricted
            )])))
            .is_err()
    );
    agent.worker_event(WorkerEvent::Event(Event::Inventory(vec![keyboard(
        Access::Unsupported,
    )])))?;
    assert_eq!(agent.derive_state(), State::Unlocked);
    assert!(agent.command(Command::Share(9, true)).await.is_err());
    agent.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn driver_backed_windows_device_can_unlock_and_share() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut agent, _commands, _events) = test_agent(root.path(), "sender")?;
    let locked_mouse = Device {
        key: [10; 16],
        id: 10,
        kind: DeviceKind::Mouse,
        name: "USB Mouse".into(),
        bus: Bus::Usb,
        access: Access::Restricted,
    };
    agent.worker_event(WorkerEvent::Event(Event::Inventory(vec![
        keyboard(Access::Restricted),
        locked_mouse,
    ])))?;
    assert_eq!(agent.derive_state(), State::Idle);
    assert!(agent.notice.is_empty());

    agent.resume.worker_has_access = true;
    agent.resume.pool_phase = PoolPhase::WaitingWorker;
    let available_mouse = Device {
        key: [10; 16],
        id: 10,
        kind: DeviceKind::Mouse,
        name: "USB Mouse".into(),
        bus: Bus::Usb,
        access: Access::Available,
    };
    agent.worker_event(WorkerEvent::Event(Event::Inventory(vec![
        keyboard(Access::Available),
        available_mouse.clone(),
    ])))?;
    assert_eq!(agent.derive_state(), State::Unlocked);
    agent.command(Command::Share(10, true)).await?;
    assert_eq!(agent.pool.row(Side::Local, 10)?.stage, Stage::Home);
    agent.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn linux_device_can_be_prepared_and_received() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut agent, mut commands, _events) = test_agent(root.path(), "receiver")?;
    agent.resume.worker_has_access = true;
    agent.resume.pool_phase = PoolPhase::WaitingWorker;
    agent.worker_event(WorkerEvent::Event(Event::Inventory(vec![keyboard(
        Access::Unsupported,
    )])))?;
    agent.resume.pool_phase = PoolPhase::Active;
    agent.resume.input_state = InputState::Active;
    let mouse = Device {
        key: [7; 16],
        id: 7,
        kind: DeviceKind::Mouse,
        name: "Linux mouse".into(),
        bus: Bus::Usb,
        access: Access::Available,
    };
    assert!(
        agent
            .incoming(Message::Control(Control::Offer(mouse.clone())))
            .is_err()
    );
    agent.resume.build_manual_grant_from_pool(
        &agent.pool.rows,
        agent.desktop.session_key.clone(),
        [42; 32],
        NetworkScope::LanOnly,
        true,
    );
    agent.incoming(Message::Control(Control::Offer(mouse)))?;
    let route = Route { id: 7, revision: 1 };
    agent.incoming(Message::Control(Control::Prepare(route)))?;
    assert!(matches!(commands.try_recv()?, Action::Prepare(r, DeviceKind::Mouse) if r == route));
    let row = agent.pool.exact(Side::Peer, route)?;
    row.stage = Stage::Ready;
    agent.pulses.push_back((1, 10, Instant::now()));
    let motion = Input::Motion { x: 12, y: -5 };
    agent.incoming(Message::Input(Report {
        route,
        events: vec![motion],
        pulse: 1,
    }))?;
    assert!(commands.try_recv().is_err());
    agent.incoming(Message::Control(Control::Active(route)))?;
    assert!(
        matches!(commands.try_recv()?, Action::Inject(r, events) if r == route && events == [motion])
    );
    assert_eq!(agent.pool.row(Side::Local, 9)?.stage, Stage::Private);
    agent.incoming(Message::Control(Control::Home(route)))?;
    assert!(matches!(commands.try_recv()?, Action::Remove(r) if r == route));
    let next = Route {
        revision: 2,
        ..route
    };
    agent.incoming(Message::Control(Control::Prepare(next)))?;
    assert!(matches!(commands.try_recv()?, Action::Prepare(r, _) if r == next));
    agent.pool.exact(Side::Peer, next)?.stage = Stage::Ready;
    agent.incoming(Message::Input(Report {
        route: next,
        events: vec![motion],
        pulse: 1,
    }))?;
    agent.incoming(Message::Control(Control::Home(next)))?;
    assert!(matches!(commands.try_recv()?, Action::Remove(r) if r == next));
    assert!(agent.early_reports.is_empty());
    assert!(commands.try_recv().is_err());
    Ok(())
}
