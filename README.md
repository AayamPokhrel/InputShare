# InputShare

**Turn two computers into a shared pool of keyboards, mice and trackpads.**

InputShare is a desktop input-sharing application written in Rust with native C backends. It lets two paired computers share selected physical input devices across a network, without repeatedly unplugging peripherals or switching their Bluetooth connections.

Unlike a conventional software KVM with a fixed set of controlling peripherals, InputShare is designed around individual device ownership and bidirectional routing. Either computer can use approved input devices physically attached to the other, while unshared devices remain local.

## How it works

```text
 Laptop A                                    Laptop B
 ┌──────────────────────┐                   ┌──────────────────────┐
 │ Built-in keyboard    │                   │ Built-in keyboard    │
 │ Built-in trackpad    │                   │ Built-in trackpad    │
 │ USB mouse            │                   │ Bluetooth keyboard   │
 │                      │                   │                      │
 │ InputShare agent     │◄── Secure link ──►│ InputShare agent     │
 └──────────────────────┘                   └──────────────────────┘
```

For example, you can use Laptop A's keyboard and trackpad to operate Laptop B while keeping its USB mouse local, or return the shared devices to their original computer at any time. Only selected, supported devices participate in sharing.

The devices stay physically connected to their original hosts. InputShare forwards input events between computers rather than emulating a USB or Bluetooth connection.

## Features

- **Bidirectional device sharing:** route approved peripherals to either computer independently.
- **Device inventory:** distinguish keyboards, mice and trackpads, including internal, USB and Bluetooth devices where detectable.
- **Screen-edge handoff:** switch a configured group of devices by crossing an assigned screen edge or corner.
- **Local discovery and pairing:** discover nearby computers or connect manually by IP address.
- **Encrypted peer communication:** certificate-based peer identity verification and encrypted QUIC/TLS transport.
- **LAN-first networking:** optional Tailscale connectivity for paired computers outside the local network.
- **Connection recovery:** configurable automatic reconnection, with separate network and input approval states.
- **Desktop and CLI interfaces:** a Slint-based graphical application, command-line controls and a background agent.
- **Local recovery:** an emergency stop shortcut, lease-based input capture and device-release mechanisms.

## Platform support

| Platform | Implementation and limitations |
| --- | --- |
| Linux | Native input backend using evdev, libinput, udev and uinput. Supports device discovery, capture and virtual input output. |
| Linux / X11 | Screen-edge detection and pointer positioning through X11. |
| Linux / GNOME Wayland | Screen-edge handoff through the bundled GNOME Shell extension (versions 48–51 declared in its metadata). |
| Other Wayland desktops | Screen-edge handoff is not currently implemented. |
| Windows | Native backend present; capturing physical keyboards and mice requires the compatible InputShare filter driver. Trackpad capture is not supported by the current Windows capture backend. |
| macOS | Not currently supported. |

InputShare is under active development. Backend implementation does not imply that every device, desktop environment or operating-system combination has been tested. In particular, Windows driver installation and hardware compatibility should be treated as development-stage functionality.

## Build from source

### Linux

You will need a recent stable Rust toolchain supporting the 2024 edition and the workspace's dependencies, a C compiler, Make, pkg-config and development libraries for udev, evdev, libinput (1.19 or newer), systemd and the desktop frontend. The installed helper uses polkit for authorization.

On Arch Linux, the following packages provide the expected build and runtime dependencies:

```sh
sudo pacman -S --needed base-devel rust libevdev libinput systemd     polkit fontconfig wayland libxkbcommon libxkbcommon-x11     libx11 libxcb libxcursor libxi libxrandr
```

Clone and build:

```sh
git clone https://github.com/AayamPokhrel/InputShare.git
cd InputShare
make
```

Install the application, user service, polkit policy, desktop launcher and GNOME extension:

```sh
sudo make install
```

Launch **InputShare** from your application menu or run:

```sh
inputshare-desktop
```

For GNOME Wayland screen-edge switching, enable the InputShare extension in GNOME Extensions after installation. A new desktop session may be required for the extension to appear.

To build a native Arch Linux package instead, run `make arch` as a regular user and install the resulting package from `target/arch/` with `pacman -U`.

### Windows (development)

Use the Rust MSVC toolchain, Visual Studio C/C++ build tools and the Windows SDK.

```powershell
cargo build --workspace --locked --release
```

The user-space build alone does not install the required input filter driver. A correctly built and installed compatible driver is necessary for physical device capture. Windows setup and driver distribution are not covered by this quick-start guide.

## Getting started

1. Build and install InputShare on both computers.
2. Open the desktop application on each computer and connect them to the same local network.
3. Discover the other computer, or use manual pairing if discovery is unavailable.
4. Compare peer fingerprints on both computers before accepting the pairing.
5. Click **Start** if paused. Once connected on the local network, choose **Enable receiving once** on each computer to allow the paired computer to send input for this connection. Both screens will show **Ready to share**. All local devices stay private.
6. Click **Share** beside each device you want to use across computers. Choose **Send to peer**, **Use here** or **Return home** to move it. For two-way screen handoff, open **Settings**, choose an edge or corner, and save a group with a pointer and any keyboards you want to move with it.

For one-way sharing or more control, select devices on the sender before enabling receiving. Check **Allow this computer to receive input from the peer** only on computers you want to control. Click **Review input** and confirm the selection on each computer. Devices marked **manual only** need fresh approval after reconnecting. **Confirm for login** is available for eligible selections when automatic resume is enabled.

If you see **Waiting for peer approval**, open InputShare on the other computer and review input there. Use **Review changes** to correct your own selection while waiting. **Stop** cancels a pending approval.

Start with one nonessential peripheral until you have verified that routing and local recovery work on your hardware.

### Command-line interface

```sh
inputshare devices
inputshare status
inputshare watch
inputshare discover browse
inputshare stop
```

Run `inputshare --help` for commands for pairing, fingerprint verification, individual routing, network scope, Tailscale linking, reconnection and session management. The default network port is `48736`.

**Emergency stop:** hold `Ctrl+Alt+Esc` on a physical keyboard to stop sharing. You can also run `inputshare stop` to return shared devices and pause the session.

## Architecture

InputShare uses a modular Cargo workspace that separates platform-specific hardware access, peer networking, session management and user interfaces.

| Component | Responsibility |
| --- | --- |
| [`crates/core`](crates/core) | Device models, input events, routing state, handoff layouts and connection policy |
| [`crates/native`](crates/native) | Native Rust/C device discovery, capture and output backends |
| [`crates/protocol`](crates/protocol) | Versioned control messages and serialized input reports |
| [`crates/transport`](crates/transport) | Peer identity, encrypted connections and network transport |
| [`crates/ipc`](crates/ipc) | Local interprocess communication and application state |
| [`apps/helper`](apps/helper) | Hardware input access, capture leases and recovery |
| [`apps/agent`](apps/agent) | Pairing, discovery, device pool, routing and session lifecycle |
| [`apps/cli`](apps/cli) | Terminal interface |
| [`apps/desktop`](apps/desktop) | Slint desktop interface |
| [`drivers/windows`](drivers/windows) | Windows input filter driver sources/interface |
| [`packaging/linux`](packaging/linux) | Linux installation and desktop integration |

The agent manages the connection and device pool while a separate native helper handles hardware access. Routing uses revisioned assignments and coordinated handoffs to reject stale input reports and avoid inconsistent device ownership.

## Security and privacy

Sharing physical input is sensitive: a receiving computer can observe keystrokes and other input sent to it. Pair only computers you control or explicitly trust.

InputShare is designed to separate authenticated connectivity from permission to share input. Peer fingerprint verification, explicit device approval, local IPC authorization, input capture leases and stop/recovery behavior are part of that design. Network connectivity alone should not grant input access.

Use LAN mode unless you specifically need remote connectivity. Do not expose the application directly to an untrusted network. The project has not been independently security-audited, and its recovery mechanisms should not be treated as a guarantee against every failure.

## Development and contributions

Contributions, bug reports and hardware compatibility reports are welcome, particularly for device discovery, platform integration, routing reliability and recovery behavior.

Before submitting changes:

```sh
make check
```

This runs formatting checks, Clippy and the workspace tests. Include the operating system, desktop environment, input device type, connection method and reproduction steps in bug reports. Do not include private keys, sensitive input or unredacted personal data in logs.

## Project direction

InputShare aims to make multi-computer workspaces feel like a single peripheral ecosystem. The priorities are reliable per-device routing, predictable recovery, low-overhead input forwarding, broader hardware compatibility and a consistent experience across supported platforms.

The scope is intentionally focused on keyboards, mice and trackpads rather than remote desktop streaming or general USB device sharing.

## License

InputShare is distributed under the [MIT License](LICENSE). Third-party assets and dependencies retain their respective licenses.
