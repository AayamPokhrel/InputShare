use anyhow::{Result, ensure};
use inputshare_core::{HEARTBEAT, LEASE};
#[cfg(target_os = "linux")]
use rustix::time::{ClockId, clock_gettime};

const TIMEOUT: u64 = LEASE.as_millis() as u64;
pub const PERIOD: u64 = HEARTBEAT.as_millis() as u64;

#[cfg(target_os = "linux")]
pub fn now() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

#[cfg(target_os = "windows")]
pub fn now() -> u64 {
    inputshare_native::monotonic_ms()
}

pub struct Lease {
    issued: u64,
    deadline: u64,
}

impl Lease {
    pub fn new() -> Self {
        let deadline = now() + TIMEOUT;
        Self {
            issued: 0,
            deadline,
        }
    }

    pub fn failsafe(&self) -> u64 {
        self.deadline + 50
    }

    pub fn tick(&mut self, time: u64) -> Result<Option<u64>> {
        ensure!(time < self.deadline, "Peer timeout");
        if self.issued == 0 || time >= self.issued + PERIOD {
            self.issued = time;
            return Ok(Some(time));
        }
        Ok(None)
    }

    pub fn renew(&mut self, stamp: u64) -> Result<()> {
        ensure!(
            stamp <= self.issued && now() < self.deadline,
            "Expired heartbeat"
        );
        // A delayed response cannot buy another second from its arrival.
        self.deadline = self.deadline.max(stamp.saturating_add(TIMEOUT));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_ack_does_not_extend_a_lease() {
        let mut l = Lease::new();
        let before = l.deadline;
        let t = now();
        l.tick(t).unwrap();
        assert!(l.renew(t + 1).is_err());
        l.renew(0).unwrap();
        assert_eq!(l.deadline, before);
        assert!(l.tick(before).is_err());
    }
}
