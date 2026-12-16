use super::*;
use inputshare_core::Layout;

enum Crossing {
    Requested,
    Sending(Vec<Route>),
    Receiving(u16),
    Entering,
}

#[derive(Default)]
pub(super) struct Handoff {
    pub layout: Layout,
    pub monitor: Option<cursor::Monitor>,
    pub peer_ready: bool,
    ready: bool,
    failure: Option<String>,
    retry: Option<Instant>,
    crossing: Option<(Instant, Crossing)>,
    retry_pad: bool,
}

impl Handoff {
    pub fn holds(&self, row: &inputshare_core::Row) -> bool {
        matches!(
            self.crossing,
            Some((_, Crossing::Receiving(_) | Crossing::Entering))
        ) && self.layout.members.iter().any(|m| m.matches(row))
    }

    pub fn busy(&self) -> bool {
        self.crossing.is_some()
    }

    fn sending(&self) -> Option<&[Route]> {
        match &self.crossing {
            Some((_, Crossing::Sending(routes))) => Some(routes),
            _ => None,
        }
    }
}

impl Agent {
    pub(super) fn configure_layout(&mut self, mut layout: Layout) -> Result<()> {
        ensure!(
            self.state == State::Connected,
            "Connect both computers first"
        );
        ensure!(!self.handoff.busy(), "Screen handoff in progress");
        ensure!(
            layout.revision == self.handoff.layout.revision,
            "Settings changed on the other computer. Reopen Settings."
        );
        ensure!(layout.valid(), "Select a shared mouse or trackpad");
        if layout.edge.is_some() {
            let group = layout.resolve(&self.pool.rows).context(
                "Select a shared mouse or trackpad and only uniquely identified devices",
            )?;
            ensure!(
                group.iter().all(|row| !row.stage.pending()),
                "Wait for switching to finish"
            );
        }
        layout.revision = layout
            .revision
            .checked_add(1)
            .context("Settings revision exhausted")?;
        self.store.save_layout(layout.clone())?;
        self.send(Control::Layout(layout.clone()))?;
        self.handoff = Handoff {
            layout,
            ..Default::default()
        };
        self.notice.clear();
        Ok(())
    }

    pub(super) fn receive_layout(&mut self, layout: Layout) -> Result<()> {
        ensure!(
            layout.valid() && layout.revision > 0 && layout.revision < u64::MAX,
            "Invalid handoff settings"
        );
        // Both users can edit. Simultaneous saves use the same tie-break on
        // both screens. Only an explicit local save writes to this disk.
        let peer = self
            .store
            .pin
            .as_deref()
            .context("Missing paired computer")?;
        let revision = self.handoff.layout.revision;
        if layout.revision > revision
            || (layout.revision == revision && peer > self.store.identity.cert.as_slice())
        {
            let mirrored = layout.mirror();
            if mirrored == self.handoff.layout {
                return Ok(());
            }
            ensure!(
                !self.handoff.busy(),
                "Handoff settings changed during a switch"
            );
            self.handoff = Handoff {
                layout: mirrored,
                ..Default::default()
            };
            self.notice.clear();
        }
        Ok(())
    }

    pub(super) fn handoff_status(&self) -> String {
        let h = &self.handoff;
        if h.layout.edge.is_none() {
            return String::new();
        }
        if let Some(error) = &h.failure {
            return error.clone();
        }
        if h.layout.resolve(&self.pool.rows).is_none() {
            return "Share all saved devices or edit the handoff group in Settings.".into();
        }
        if h.busy() {
            return "Moving the group to the other screen…".into();
        }
        if !h.ready || !h.peer_ready {
            return "Waiting for cursor access on both computers…".into();
        }
        if self.cross_routes(Side::Local).is_none() && self.cross_routes(Side::Peer).is_none() {
            return "Move the group's pointers to the same computer to enable switching.".into();
        }
        "Screen handoff ready".into()
    }

    // Called on state changes only, never per motion report.
    pub fn update_cursor(&mut self) {
        #[cfg(target_os = "linux")]
        if self.state == State::Connected {
            let mut warm = [false; 2];
            if self.handoff.ready
                && self.handoff.peer_ready
                && let Some(rows) = self.handoff.layout.resolve(&self.pool.rows)
            {
                for r in rows.iter().filter(|r| r.host == Side::Peer) {
                    warm[usize::from(r.device.kind == DeviceKind::Keyboard)] = true;
                }
            }
            let [pointer, keyboard] = warm;
            if self.warm != warm
                && self
                    .worker
                    .send(Action::WarmOutputs { pointer, keyboard })
                    .is_ok()
            {
                self.warm = warm;
            }
        }
        if self.state != State::Connected || self.handoff.layout.resolve(&self.pool.rows).is_none()
        {
            self.handoff.monitor = None;
            self.handoff.ready = false;
            return;
        }
        let watch = self.can_cross(Side::Local);
        let h = &mut self.handoff;
        if let Some(monitor) = &mut h.monitor {
            monitor.watch(watch);
        } else if h.retry.is_none()
            && let Some(edge) = h.layout.edge
        {
            match cursor::Monitor::start(edge) {
                Ok(monitor) => h.monitor = Some(monitor),
                Err(e) => h.failure = Some(e.to_string()),
            }
        }
    }

    pub(super) fn cursor_event(&mut self, event: cursor::Event) -> Result<bool> {
        let revision = self.handoff.layout.revision;
        match event {
            cursor::Event::Placed => {
                ensure!(
                    matches!(self.handoff.crossing, Some((_, Crossing::Entering))),
                    "Unexpected cursor placement"
                );
                self.handoff.crossing = None;
                self.flush_ready()?;
            }
            cursor::Event::Ready => {
                self.handoff.ready = true;
                self.handoff.failure = None;
                self.send(Control::CursorReady {
                    revision,
                    ready: true,
                })?;
            }
            cursor::Event::Unavailable(reason) => {
                ensure!(!self.handoff.busy(), "Cursor lost during handoff");
                self.handoff.monitor = None;
                self.handoff.ready = false;
                self.handoff.failure = Some(reason);
                self.handoff.retry = Some(Instant::now() + Duration::from_secs(3));
                self.send(Control::CursorReady {
                    revision,
                    ready: false,
                })?;
            }
            cursor::Event::Cross(position) => {
                if !self.can_cross(Side::Local) {
                    return Ok(false);
                }
                let routes = self.cross_routes(Side::Local).context("Group changed")?;
                self.send(Control::Cross {
                    revision,
                    position,
                    routes,
                })?;
                self.handoff.crossing = Some((Instant::now(), Crossing::Requested));
                self.notice.clear();
            }
        }
        Ok(true)
    }

    fn can_cross(&self, source: Side) -> bool {
        self.state == State::Connected
            && self.handoff.ready
            && self.handoff.peer_ready
            && !self.handoff.busy()
            && self.cross_routes(source).is_some()
    }

    fn cross_routes(&self, source: Side) -> Option<Vec<(Route, bool)>> {
        let group = self.handoff.layout.resolve(&self.pool.rows)?;
        // A desktop has one system cursor. Only the screen currently receiving
        // the group's pointers may initiate a trip.
        if group.iter().any(|row| {
            row.stage.pending()
                || (row.device.kind != DeviceKind::Keyboard && row.target() != source)
        }) {
            return None;
        }
        Some(
            group
                .iter()
                .map(|row| (row.route(), row.stage == Stage::Forwarding))
                .collect(),
        )
    }

    pub(super) fn accept_cross(
        &mut self,
        revision: u64,
        position: u16,
        routes: Vec<(Route, bool)>,
    ) -> Result<()> {
        let accepted = self.can_cross(Side::Peer)
            && revision == self.handoff.layout.revision
            && self.cross_routes(Side::Peer).as_ref() == Some(&routes);
        if accepted {
            self.handoff.crossing = Some((Instant::now(), Crossing::Receiving(position)));
            self.notice.clear();
        }
        self.send(Control::AcceptCross(accepted))
    }

    pub(super) fn begin_cross(&mut self, accepted: bool) -> Result<()> {
        ensure!(
            matches!(self.handoff.crossing, Some((_, Crossing::Requested))),
            "Unexpected handoff response"
        );
        if !accepted {
            self.handoff.crossing = None;
            self.notice = "Group changed. Move away from the edge and try again.".into();
            return Ok(());
        }
        let group = self
            .handoff
            .layout
            .resolve(&self.pool.rows)
            .context("Missing group")?;
        let local: Vec<_> = group
            .iter()
            .filter(|row| row.host == Side::Local && row.stage == Stage::Home)
            .map(|row| row.route())
            .collect();
        let mut captures = Vec::new();
        for route in local {
            self.change(route, true)?;
            captures.push(self.pool.row(Side::Local, route.id)?.route());
        }
        if captures.is_empty() {
            // The whole group may be physically connected to the destination.
            self.send(Control::FinishCross(true))?;
            self.handoff.crossing = None;
        } else {
            self.handoff.crossing = Some((Instant::now(), Crossing::Sending(captures)));
        }
        Ok(())
    }

    pub(super) fn grab_ready(&mut self, route: Route) -> Result<()> {
        let Some(routes) = self
            .handoff
            .sending()
            .filter(|routes| routes.contains(&route))
        else {
            return self.worker.send(Action::Grab(route));
        };
        for &r in routes {
            if self.pool.exact(Side::Local, r)?.stage != Stage::Ready {
                return Ok(());
            }
        }
        self.worker.send(Action::GrabGroup(routes.to_vec()))
    }

    pub(super) fn group_grabbed(&mut self, route: Route) -> Result<()> {
        let Some(routes) = self
            .handoff
            .sending()
            .filter(|routes| routes.contains(&route))
        else {
            return Ok(());
        };
        for &r in routes {
            if self.pool.exact(Side::Local, r)?.stage != Stage::Forwarding {
                return Ok(());
            }
        }
        self.send(Control::FinishCross(true))?;
        self.handoff.crossing = None;
        Ok(())
    }

    pub(super) fn group_busy(&mut self, kind: DeviceKind) -> Result<()> {
        let routes = self
            .handoff
            .sending()
            .context("Unexpected busy group")?
            .to_vec();
        if kind == DeviceKind::Trackpad
            && self.handoff.crossing.as_ref().unwrap().0.elapsed() < Duration::from_millis(650)
        {
            // A finger is usually still down just after hitting the edge.
            self.handoff.retry_pad = true;
            return Ok(());
        }
        for r in routes {
            self.pool.exact(Side::Local, r)?.stage = Stage::Home;
            self.send(Control::Home(r))?;
        }
        self.send(Control::FinishCross(false))?;
        self.handoff.crossing = None;
        self.notice = "Group busy. Release keys, buttons and contacts, then try again.".into();
        Ok(())
    }

    pub(super) fn finish_cross(&mut self, success: bool) -> Result<()> {
        let Some((_, Crossing::Receiving(position))) = self.handoff.crossing.take() else {
            bail!("Unexpected handoff completion")
        };
        if !success {
            self.notice = "The other computer's group was busy.".into();
            self.flush_ready()?;
            return Ok(());
        }
        let group = self
            .handoff
            .layout
            .resolve(&self.pool.rows)
            .context("Missing group")?;
        ensure!(
            group
                .iter()
                .all(|r| !r.stage.pending()
                    && (r.host == Side::Local || r.stage == Stage::Forwarding)),
            "Incomplete handoff"
        );
        let returning: Vec<_> = group
            .iter()
            .filter(|r| r.host == Side::Local && r.stage == Stage::Forwarding)
            .map(|r| r.route())
            .collect();
        for route in returning {
            self.change(route, false)?;
        }
        self.handoff.crossing = Some((Instant::now(), Crossing::Entering));
        self.handoff
            .monitor
            .as_ref()
            .context("Cursor unavailable")?
            .enter(position)
    }

    pub(super) fn check_handoff(&mut self) -> Result<()> {
        if let Some((start, _)) = &self.handoff.crossing {
            ensure!(
                start.elapsed() < Duration::from_secs(4),
                "Screen handoff timed out"
            );
        }
        if self.handoff.retry_pad {
            self.handoff.retry_pad = false;
            let routes = self.handoff.sending().context("Group no longer pending")?;
            self.worker.send(Action::GrabGroup(routes.to_vec()))?;
        }
        if self.handoff.retry.is_some_and(|at| Instant::now() >= at) {
            self.handoff.retry = None;
            self.update_cursor();
        }
        Ok(())
    }
}
