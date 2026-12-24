//! Which Android Activity the single Tauri window belongs to.
//!
//! The process, its node and the Tauri event loop outlive an Activity. Android
//! may destroy the last one and create another in the same process, and the new
//! one can appear before the old one is gone. tao binds a new window to the
//! first Activity it knows, so a window is built only while exactly one is
//! alive, and never while that one is being destroyed.
//!
//! Pure state, no JNI: `src/mobile.rs` drives it, tests run on any host.

/// Giving up beats looping: the user can still close and open the application.
const MAX_BUILD_ATTEMPTS: u8 = 3;

#[derive(Debug, Default)]
pub struct UiHost {
    loop_ready: bool,
    /// Activities between onCreate and onDestroy.
    live: Vec<i32>,
    /// Those of `live` whose onDestroy has begun.
    leaving: Vec<i32>,
    /// Activity that owns the window, until the event loop reports it closed.
    window: Option<i32>,
    building: Option<i32>,
    /// Gone Activities whose page handlers wry has not cleared yet. It would
    /// clear those of a new window too, they share the window label.
    cleanups: u32,
    attempts: (i32, u8),
}

impl UiHost {
    pub fn loop_ready(&mut self) {
        self.loop_ready = true;
    }

    pub fn created(&mut self, id: i32) {
        self.leaving.retain(|other| *other != id);
        if !self.live.contains(&id) {
            self.live.push(id);
        }
        self.attempts = (id, 0);
    }

    /// onDestroy begins. True when this Activity owns the window, which the
    /// caller then closes before the views are gone.
    pub fn leaving(&mut self, id: i32) -> bool {
        if self.live.contains(&id) && !self.leaving.contains(&id) {
            self.leaving.push(id);
        }
        self.window == Some(id)
    }

    /// onDestroy is over, tao and wry have forgotten this Activity.
    pub fn gone(&mut self, id: i32) {
        self.live.retain(|other| *other != id);
        self.leaving.retain(|other| *other != id);
    }

    pub fn cleanup_started(&mut self) {
        self.cleanups += 1;
    }

    pub fn cleanup_finished(&mut self) {
        self.cleanups = self.cleanups.saturating_sub(1);
    }

    /// The event loop dropped its last window.
    pub fn window_closed(&mut self) {
        self.window = None;
    }

    pub fn is_building(&self) -> bool {
        self.building.is_some()
    }

    /// Activity to build a window for right now, if any. A returned id must be
    /// answered with [`Self::built`].
    pub fn begin_build(&mut self) -> Option<i32> {
        let [id] = self.live[..] else { return None };
        if !self.loop_ready
            || self.building.is_some()
            || self.window.is_some()
            || self.cleanups > 0
            || self.leaving.contains(&id)
            || self.attempts == (id, MAX_BUILD_ATTEMPTS)
        {
            return None;
        }
        self.attempts = (id, if self.attempts.0 == id { self.attempts.1 + 1 } else { 1 });
        self.building = Some(id);
        Some(id)
    }

    pub fn built(&mut self, ok: bool) {
        let id = self.building.take();
        if ok {
            self.window = id;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> UiHost {
        let mut host = UiHost::default();
        host.loop_ready();
        host
    }

    fn open(host: &mut UiHost, id: i32) {
        host.created(id);
        assert_eq!(host.begin_build(), Some(id));
        host.built(true);
        assert_eq!(host.begin_build(), None, "one window only");
    }

    #[test]
    fn first_window_waits_for_both_the_loop_and_the_activity() {
        let mut host = UiHost::default();
        host.created(1);
        assert_eq!(host.begin_build(), None);
        host.loop_ready();
        assert_eq!(host.begin_build(), Some(1));

        let mut host = ready();
        assert_eq!(host.begin_build(), None);
        host.created(1);
        assert_eq!(host.begin_build(), Some(1));
    }

    #[test]
    fn close_and_open_twenty_times() {
        let mut host = ready();
        for id in 1..=20 {
            open(&mut host, id);
            assert!(host.leaving(id));
            host.gone(id);
            assert_eq!(host.begin_build(), None, "old window is still registered");
            host.window_closed();
            assert_eq!(host.begin_build(), None, "no Activity");
        }
    }

    #[test]
    fn new_activity_before_the_old_one_is_gone_waits_in_either_order() {
        for window_closed_first in [true, false] {
            let mut host = ready();
            open(&mut host, 7);
            host.created(3);
            assert_eq!(host.begin_build(), None);
            assert!(host.leaving(7));
            if window_closed_first {
                host.window_closed();
                assert_eq!(host.begin_build(), None, "tao still knows both");
                host.gone(7);
            } else {
                host.gone(7);
                assert_eq!(host.begin_build(), None, "label is still taken");
                host.window_closed();
            }
            assert_eq!(host.begin_build(), Some(3));
        }
    }

    #[test]
    fn a_new_window_waits_until_every_old_page_is_cleared() {
        let mut host = ready();
        open(&mut host, 7);
        host.created(3);
        host.leaving(7);
        host.window_closed();
        host.cleanup_started();
        host.gone(7);
        assert_eq!(host.begin_build(), None);
        // The new one closes as well before the first cleanup.
        host.leaving(3);
        host.cleanup_started();
        host.gone(3);
        host.created(4);
        host.cleanup_finished();
        assert_eq!(host.begin_build(), None);
        host.cleanup_finished();
        assert_eq!(host.begin_build(), Some(4));
    }

    #[test]
    fn a_leaving_activity_gets_no_window() {
        let mut host = ready();
        host.created(1);
        assert!(!host.leaving(1));
        assert_eq!(host.begin_build(), None);
        host.gone(1);
        // Android restores a destroyed Activity under its old id.
        open(&mut host, 1);
    }

    #[test]
    fn recreation_for_a_new_configuration_keeps_the_window() {
        let mut host = ready();
        open(&mut host, 1);
        host.created(1);
        assert_eq!(host.begin_build(), None);
    }

    #[test]
    fn a_failing_build_is_retried_a_few_times_and_again_for_a_new_activity() {
        let mut host = ready();
        host.created(1);
        for _ in 0..MAX_BUILD_ATTEMPTS {
            assert_eq!(host.begin_build(), Some(1));
            assert!(host.is_building());
            assert_eq!(host.begin_build(), None);
            host.built(false);
        }
        assert_eq!(host.begin_build(), None);
        host.leaving(1);
        host.gone(1);
        open(&mut host, 2);
    }
}
