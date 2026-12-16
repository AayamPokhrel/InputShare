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

#[tokio::test]
async fn unsupported_keyboard_allows_recovery_but_not_sharing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (worker, _commands, _events) = Worker::simulated();
    let mut agent = Agent::new(
        Store::at(root.path().join("receiver"))?,
        worker,
        "Windows".into(),
    );
    agent.state = State::Unlocking;
    assert!(agent.event(Event::Inventory(vec![])).is_err());
    assert!(
        agent
            .event(Event::Inventory(vec![keyboard(Access::Restricted)]))
            .is_err()
    );
    agent.event(Event::Inventory(vec![keyboard(Access::Unsupported)]))?;
    assert_eq!(agent.state, State::Unlocked);
    assert!(agent.command(Command::Share(9, true)).await.is_err());
    assert!(
        matches!(agent.pool.hello("Windows".into()), Control::Hello { devices, .. } if devices.is_empty())
    );
    agent.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn driver_backed_windows_device_can_unlock_and_share() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (worker, _commands, _events) = Worker::simulated();
    let mut agent = Agent::new(
        Store::at(root.path().join("sender"))?,
        worker,
        "Windows".into(),
    );
    let locked_mouse = Device {
        key: [10; 16],
        id: 10,
        kind: DeviceKind::Mouse,
        name: "USB Mouse".into(),
        bus: Bus::Usb,
        access: Access::Restricted,
    };
    agent.event(Event::Inventory(vec![
        keyboard(Access::Restricted),
        locked_mouse,
    ]))?;
    assert_eq!(agent.state, State::Idle);
    assert!(agent.notice.is_empty());

    agent.state = State::Unlocking;
    let available_mouse = Device {
        key: [10; 16],
        id: 10,
        kind: DeviceKind::Mouse,
        name: "USB Mouse".into(),
        bus: Bus::Usb,
        access: Access::Available,
    };
    agent.event(Event::Inventory(vec![
        keyboard(Access::Available),
        available_mouse.clone(),
    ]))?;
    assert_eq!(agent.state, State::Unlocked);
    agent.command(Command::Share(10, true)).await?;
    assert!(
        matches!(agent.pool.hello("Windows".into()), Control::Hello { devices, .. } if devices == [available_mouse])
    );
    agent.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn linux_device_can_be_prepared_and_received() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (worker, mut commands, _events) = Worker::simulated();
    let mut agent = Agent::new(
        Store::at(root.path().join("receiver"))?,
        worker,
        "Windows".into(),
    );
    agent.state = State::Unlocking;
    agent.event(Event::Inventory(vec![keyboard(Access::Unsupported)]))?;
    let mouse = Device {
        key: [7; 16],
        id: 7,
        kind: DeviceKind::Mouse,
        name: "Linux mouse".into(),
        bus: Bus::Usb,
        access: Access::Available,
    };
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
