#![cfg(target_os = "windows")]

use inputshare_core::{Access, DeviceKind, Input, Route};
use inputshare_ipc::{Action, Event, read, write};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

async fn helper(session: bool) -> (Child, ChildStdin, ChildStdout) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_inputshare-helper"));
    if session {
        command.arg("--session");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    loop {
        let event = timeout(Duration::from_secs(10), read::<Event>(&mut stdout))
            .await
            .unwrap()
            .unwrap();
        match event {
            Event::KeyQuality(_) => continue,
            Event::Inventory(devices) => {
                if !session {
                    assert!(devices.iter().all(|d| d.access != Access::Available));
                }
                break;
            }
            Event::Stopped { detail, .. } => panic!("helper startup failed: {detail}"),
            _ => panic!("helper did not return an inventory"),
        }
    }
    (child, stdin, stdout)
}

#[tokio::test]
async fn read_only_helper_stops_cleanly() {
    let (mut child, mut stdin, stdout) = helper(false).await;
    write(&mut stdin, &Action::Stop).await.unwrap();
    assert!(
        timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    drop(stdout);
}

#[tokio::test]
async fn malformed_command_is_not_an_orderly_stop() {
    use tokio::io::AsyncWriteExt;
    let (mut child, mut stdin, _stdout) = helper(false).await;
    stdin.write_u32(u32::MAX).await.unwrap();
    assert!(
        !timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn read_only_helper_rejects_input_access() {
    let (mut child, mut stdin, mut stdout) = helper(false).await;
    write(&mut stdin, &Action::Arm).await.unwrap();
    loop {
        match timeout(Duration::from_secs(5), read::<Event>(&mut stdout))
            .await
            .unwrap()
            .unwrap()
        {
            Event::KeyQuality(_) | Event::Inventory(_) => continue,
            Event::Stopped { detail, .. } => {
                assert!(detail.contains("Read-only inventory"));
                break;
            }
            _ => panic!("read-only helper accepted input access"),
        }
    }
    assert!(
        !timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

async fn arm(stdin: &mut ChildStdin, stdout: &mut ChildStdout) {
    write(stdin, &Action::Arm).await.unwrap();
    loop {
        match timeout(Duration::from_secs(5), read::<Event>(stdout))
            .await
            .unwrap()
            .unwrap()
        {
            Event::KeyQuality(_) | Event::Inventory(_) => continue,
            Event::Armed => return,
            Event::Stopped { detail, .. } => panic!("helper could not arm: {detail}"),
            _ => panic!("unexpected event before arming"),
        }
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetAsyncKeyState(key: i32) -> i16;
}

async fn shift_state(down: bool) {
    timeout(Duration::from_secs(3), async {
        let mut timer = tokio::time::interval(Duration::from_millis(5));
        while (unsafe { GetAsyncKeyState(0xa0) } < 0) != down {
            timer.tick().await;
        }
    })
    .await
    .expect("injected Shift did not reach the expected state");
}

async fn receive_shift(stdin: &mut ChildStdin, stdout: &mut ChildStdout) -> Route {
    assert!(
        unsafe { GetAsyncKeyState(0xa0) } >= 0,
        "Release Left Shift before testing"
    );
    let route = Route {
        id: 42,
        revision: 1,
    };
    write(stdin, &Action::Prepare(route, DeviceKind::Keyboard))
        .await
        .unwrap();
    loop {
        match timeout(Duration::from_secs(5), read::<Event>(stdout))
            .await
            .unwrap()
            .unwrap()
        {
            Event::Prepared(ready) => {
                assert_eq!(ready, route);
                break;
            }
            Event::Pulse(stamp) => write(stdin, &Action::Renew(stamp)).await.unwrap(),
            Event::KeyQuality(_) | Event::Inventory(_) => {}
            _ => panic!("receiver could not prepare"),
        }
    }
    write(
        stdin,
        &Action::Inject(
            route,
            vec![Input::Key {
                usage: 225,
                down: true,
            }],
        ),
    )
    .await
    .unwrap();
    shift_state(true).await;
    route
}

#[tokio::test]
#[ignore = "injects Left Shift; requires an unlocked local Windows desktop"]
async fn received_key_releases_on_return_home() {
    let (mut child, mut stdin, mut stdout) = helper(true).await;
    arm(&mut stdin, &mut stdout).await;
    let route = receive_shift(&mut stdin, &mut stdout).await;
    write(&mut stdin, &Action::Remove(route)).await.unwrap();
    shift_state(false).await;
    write(&mut stdin, &Action::Stop).await.unwrap();
    assert!(
        timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
#[ignore = "requires an unlocked local Windows desktop"]
async fn armed_helper_expires_without_peer_confirmation() {
    let (mut child, mut stdin, mut stdout) = helper(true).await;
    arm(&mut stdin, &mut stdout).await;
    assert!(
        !timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
#[ignore = "injects Left Shift; requires an unlocked local Windows desktop"]
async fn armed_helper_stops_cleanly() {
    let (mut child, mut stdin, mut stdout) = helper(true).await;
    arm(&mut stdin, &mut stdout).await;
    receive_shift(&mut stdin, &mut stdout).await;
    write(&mut stdin, &Action::Stop).await.unwrap();
    assert!(
        timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    shift_state(false).await;
}

#[tokio::test]
#[ignore = "injects Left Shift; requires an unlocked local Windows desktop"]
async fn independent_supervisor_expires_a_frozen_helper() {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(handle: *mut c_void) -> i32;
    }
    let (mut child, mut stdin, mut stdout) = helper(true).await;
    arm(&mut stdin, &mut stdout).await;
    receive_shift(&mut stdin, &mut stdout).await;
    let handle = unsafe { OpenProcess(0x0800, 0, child.id().unwrap()) };
    assert!(!handle.is_null());
    let status = unsafe { NtSuspendProcess(handle) };
    unsafe { CloseHandle(handle) };
    assert_eq!(status, 0);
    assert!(
        !timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    shift_state(false).await;
}

#[tokio::test]
async fn helper_exits_when_agent_pipe_closes() {
    let (mut child, stdin, stdout) = helper(false).await;
    drop(stdin);
    assert!(
        timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    drop(stdout);
}
