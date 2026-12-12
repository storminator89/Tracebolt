pub(crate) fn used_percent(total: u64, available: u64) -> Option<f64> {
    let used = total.checked_sub(available)?;
    (total > 0).then(|| (used as f64 / total as f64) * 100.0)
}

pub(crate) struct SystemTimes {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
}

impl SystemTimes {
    pub fn busy_percent_since(&self, before: &Self) -> Option<f64> {
        // GetSystemTimes includes idle in kernel time. Combining the counters
        // before differencing could hide a reset behind activity in another.
        let idle = self.idle.checked_sub(before.idle)?;
        let kernel = self.kernel.checked_sub(before.kernel)?;
        let user = self.user.checked_sub(before.user)?;
        if idle > kernel {
            return None;
        }
        used_percent(kernel.checked_add(user)?, idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_distinguishes_unavailable_idle_and_full() {
        assert_eq!(used_percent(0, 0), None);
        assert_eq!(used_percent(1, 2), None);
        assert_eq!(used_percent(u64::MAX, u64::MAX), Some(0.0));
        assert_eq!(used_percent(u64::MAX, 0), Some(100.0));
        assert_eq!(used_percent(8, 2), Some(75.0));
    }

    #[test]
    fn cpu_rejects_individual_counter_resets_and_inconsistent_idle_time() {
        let before = SystemTimes {
            idle: 5,
            kernel: 20,
            user: 10,
        };
        let usage =
            |idle, kernel, user| SystemTimes { idle, kernel, user }.busy_percent_since(&before);
        assert_eq!(usage(5, 20, 10), None);
        assert_eq!(usage(4, 25, 12), None);
        assert_eq!(usage(6, 19, 20), None);
        assert_eq!(usage(6, 25, 9), None);
        assert_eq!(usage(8, 22, 16), None);
        assert_eq!(usage(5, u64::MAX, u64::MAX), None);
        assert_eq!(usage(6, 21, 10), Some(0.0));
        assert_eq!(usage(5, 20, 12), Some(100.0));
        assert_eq!(usage(7, 23, 15), Some(75.0));
    }
}
