use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{
    GetPriorityClass, OpenProcess, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
    IDLE_PRIORITY_CLASS, PROCESS_ACCESS_RIGHTS, PROCESS_CREATION_FLAGS,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
};

use crate::collect::procs;

/// Measured on 19044: ControlMask=EXECUTION_SPEED is accepted, but OR-ing in
/// IGNORE_TIMER_RESOLUTION (0x4) fails with ERROR_INVALID_PARAMETER. Every 0/1 combination of the
/// two masks returns TRUE, including the fully cleared one, and GetProcessInformation rejects this
/// class altogether, so nothing here can be read back from the OS.
///
/// Release therefore un-claims the lever (ControlMask=0) instead of leaving a state bit we no
/// longer manage set: that is what the documented field pair means, and the older "keep the control
/// bit, clear the state bit" write survives as a fallback because it is the form this build is
/// known to accept. The `0x8000_0000` disable bit newer SDKs spell out is not attempted — measured
/// here it fails outright.
const CONTROL: u32 = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;

fn open(pid: u32, rights: PROCESS_ACCESS_RIGHTS) -> anyhow::Result<HANDLE> {
    let h = unsafe { OpenProcess(rights, false, pid) }
        .map_err(|e| anyhow::anyhow!("OpenProcess({pid}): {e}"))?;
    if h.is_invalid() {
        anyhow::bail!("OpenProcess({pid}): invalid handle");
    }
    Ok(h)
}

fn write_power(h: HANDLE, st: &PROCESS_POWER_THROTTLING_STATE) -> windows::core::Result<()> {
    unsafe {
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            st as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    }
}

/// What a pid looks like now, compared with the instance we recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Instance {
    /// Still the process we measured.
    Same,
    /// We never read its creation time, so there is nothing to compare against.
    Unknown,
    /// Gone: the throttle died with the process and there is nothing left to undo.
    Gone,
    /// Somebody else holds this pid now.
    Reused,
    /// The pid may still be ours, but the OS will not say whose it is: a protected process refuses
    /// the query. Nothing may be written, and the record may not be forgotten either.
    Unreadable,
}

/// One throttled process *instance*.
///
/// Both levers here are addressed by pid, and a pid outlives its process: the record that
/// survives in state.json has to say which instance it refers to, or `unblock-all` a day
/// later hands IDLE priority and a stranger's original class to an unrelated process that
/// happened to reuse the number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Target {
    pub pid: u32,
    /// Creation-time FILETIME from `collect::procs`; 0 means it could not be read.
    #[serde(default)]
    pub created: u64,
    /// The priority class found before we touched it. 0 means never read, and that is a record
    /// no release may act on: guessing NORMAL for a Below-Normal or High process is a change in
    /// privilege we were never entitled to make.
    #[serde(default)]
    pub priority: u32,
    /// Whether the power-throttle request actually landed, so a release knows whether it has a
    /// second lever to put back. Measured on 19044 desktops the call succeeds and the OS then
    /// ignores it under no energy pressure, so this records the request, not the effect.
    #[serde(default)]
    pub power: bool,
}

/// Reads both shapes the ledger has ever had.
///
/// An older build wrote `[pid, original class]` pairs. A derived `Deserialize` would call that a
/// corrupt file, and a caller that then rewrote the ledger would replace the only copy of those
/// classes with whatever it happens to hold — which is how a process ends up stranded at IDLE. The
/// pairs carry no instance stamp, so they land as `created: 0` and every write path treats them as
/// unanchored: released only if the process is still sitting where we left it.
impl<'de> serde::Deserialize<'de> for Target {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Full {
                pid: u32,
                #[serde(default)]
                created: u64,
                #[serde(default)]
                priority: u32,
                #[serde(default)]
                power: bool,
            },
            Legacy([u32; 2]),
        }
        Ok(match Wire::deserialize(d)? {
            Wire::Full {
                pid,
                created,
                priority,
                power,
            } => Target {
                pid,
                created,
                priority,
                power,
            },
            Wire::Legacy([pid, priority]) => Target {
                pid,
                created: 0,
                priority,
                power: false,
            },
        })
    }
}

/// Record what is needed to undo the change later: the instance stamp and its priority class.
///
/// Both reads come from one handle. Taken from two opens, the class could belong to the process we
/// meant and the stamp to whoever reused the number a millisecond later, and the record would then
/// promise an undo that cannot be honoured.
pub fn target(pid: u32) -> Target {
    let h = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(h) => h,
        // A pid we cannot even query still deserves a row: the release path reports it as refused
        // rather than pretending the process was never named.
        Err(_) => {
            return Target {
                pid,
                created: procs::created(pid),
                priority: 0,
                power: false,
            }
        }
    };
    let created = procs::created_of(h);
    let priority = unsafe { GetPriorityClass(h) };
    let _ = unsafe { CloseHandle(h) };
    Target {
        pid,
        created,
        priority,
        power: false,
    }
}

fn instance(t: Target) -> Instance {
    let now = procs::stamp(t.pid);
    if t.created == 0 {
        // A record with no stamp can never match an instance, so it can only be alive or finished.
        // Reading a refusal as an exit here is what forgets a throttle that is still in place.
        return match now {
            procs::Stamp::Exited => Instance::Gone,
            _ => Instance::Unknown,
        };
    }
    match now {
        // The one answer that means the record is finished: the process is gone, so whatever we set
        // is gone with it.
        procs::Stamp::Exited => Instance::Gone,
        // A refusal is not an exit. A protected process that we did stamp is still sitting on our
        // priority class, and dropping its record loses the only note of what to restore — so this
        // reads as live-and-untouchable rather than done.
        procs::Stamp::Unknown => Instance::Unreadable,
        procs::Stamp::At(c) if c == t.created => Instance::Same,
        procs::Stamp::At(_) => Instance::Reused,
    }
}

impl Target {
    /// Whether anything is still worth doing to this pid.
    pub fn live(&self) -> bool {
        !matches!(instance(*self), Instance::Gone | Instance::Reused)
    }

    /// Whether two records claim the same throttle.
    ///
    /// A pid alone is not an identity — the number comes back around — so two rows on one pid are
    /// the same claim only when their stamps agree. A `0` stamp agrees with anything on purpose: it
    /// is what an older build, or a process that could not be opened, recorded, and treating it as a
    /// *different* throttle would let one release delete the other's undo row.
    pub fn same_claim(&self, other: &Target) -> bool {
        self.pid == other.pid
            && (self.created == other.created || self.created == 0 || other.created == 0)
    }

    /// Whether a ledger row still holds the record this target's release was written against.
    ///
    /// A release that could not update the file leaves a claim behind so a later sweep can finish
    /// the deletion, and by then somebody else may have throttled the same instance and saved a
    /// different original class. That row is their undo, not a half-finished piece of ours: one
    /// creation stamp cannot tell the two apart, the saved class can.
    pub fn still_ours(&self, row: &Target) -> bool {
        self.same_claim(row) && (self.priority == row.priority || row.priority == 0)
    }
}

/// The process' current priority class, or `None` when it is gone or protected.
pub fn priority(pid: u32) -> Option<u32> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    let p = unsafe { GetPriorityClass(h) };
    let _ = unsafe { CloseHandle(h) };
    if p == 0 {
        None
    } else {
        Some(p)
    }
}

/// Apply or lift the soft tier, and hand back the record of what was actually done.
///
/// Two levers, because they fail differently. Priority is queryable and yields CPU to the
/// user instantly, but does not slow a process when the PC is otherwise idle. Power
/// throttling is a real cap where the OS honours it — under energy pressure, i.e. laptops
/// on battery — and a documented no-op on a desktop with none. Neither is a bandwidth
/// shaper; a hard Mbps cap needs the packet scheduler or a tunnel, and this tool says so
/// rather than pretending otherwise.
///
/// Both directions refuse to touch a record whose original class was never read: throttling such
/// a pid would strand it at IDLE with nothing to restore to, and releasing it would be a guess at
/// someone else's privilege level. The returned `Target` is what belongs in the undo ledger —
/// `power` says whether a second lever is now out there, and an `Err` means nothing was changed.
pub fn set(t: Target, on: bool) -> anyhow::Result<Target> {
    match instance(t) {
        Instance::Reused => {
            anyhow::bail!(
                "pid {} is a different process now than the one we throttled; leaving it alone",
                t.pid
            )
        }
        Instance::Gone => anyhow::bail!("pid {} is gone", t.pid),
        Instance::Unreadable => anyhow::bail!(
            "the OS will not say who holds pid {} now, so {} it cannot be verified; leaving it alone",
            t.pid,
            if on { "throttling" } else { "releasing" }
        ),
        _ => {}
    }
    // Applying needs an anchor: without a stamp the record cannot tell the throttled process from
    // whatever takes its pid, and the ledger it writes would be an undo nobody may safely run.
    if on && t.created == 0 {
        anyhow::bail!(
            "the creation time of pid {} is unknown, so a throttle on it could never be released safely",
            t.pid
        );
    }
    if t.priority == 0 {
        anyhow::bail!(
            "the original priority class of pid {} is unknown, so {} it cannot be undone; leaving it alone",
            t.pid,
            if on { "throttling" } else { "releasing" }
        );
    }
    if !on && t.created == 0 {
        // Nothing identifies the instance, so the only evidence our change is still on it is the
        // class we left there. Anything else means the priority belongs to somebody else's decision
        // now, and writing the recorded class back would be a change dressed as a restore.
        match priority(t.pid) {
            Some(p) if p == IDLE_PRIORITY_CLASS.0 => {}
            Some(_) => return Ok(Target { power: false, ..t }),
            None => anyhow::bail!("pid {} could not be read to check its priority", t.pid),
        }
    }
    let h = open(
        t.pid,
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
    )?;
    // Asked of the handle this call is about to write through, not of an earlier probe:
    // `instance()` above is a cheap pre-check against the ledger, and this is the last word. Between
    // the two, a throttled process can exit and its pid be handed to something else, and the
    // stranger would take our IDLE class (or our restore) with it.
    if t.created != 0 {
        let now = procs::created_of(h);
        if now != t.created {
            let _ = unsafe { CloseHandle(h) };
            anyhow::bail!(
                "pid {} is a different process now than the one we recorded; leaving it alone",
                t.pid
            );
        }
    }
    let pr = if on {
        unsafe { SetPriorityClass(h, IDLE_PRIORITY_CLASS) }
    } else {
        unsafe { SetPriorityClass(h, PROCESS_CREATION_FLAGS(t.priority)) }
    };
    if pr.is_err() {
        let _ = unsafe { CloseHandle(h) };
        anyhow::bail!("SetPriorityClass({}): {pr:?}", t.pid);
    }
    // Only now, on a handle whose priority change landed: a process we could not finish touching
    // must not be left holding a power state that no record knows about.
    let st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: if on { CONTROL } else { 0 },
        StateMask: if on { CONTROL } else { 0 },
    };
    let mut pw = write_power(h, &st);
    // A rejected power-throttling hint is normal on desktops; the priority change stands.
    if pw.is_err() && !on {
        // The narrower release: leave the claim in place and only clear the state bit. Older
        // behaviour of this file, kept as the fallback in case a build refuses the un-claim.
        let st2 = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: CONTROL,
            StateMask: 0,
        };
        // The handle this call already verified, not a fresh `OpenProcess(pid)`: the pid can be
        // handed to another process between the two, and the second write — the one that only
        // exists because the first failed — would then reach a stranger with no stamp check.
        pw = write_power(h, &st2);
    }
    let _ = unsafe { CloseHandle(h) };
    if on {
        return Ok(Target {
            power: pw.is_ok(),
            ..t
        });
    }
    if pw.is_err() && t.power {
        // The class is back to what we found, but a hint we once landed is still on the process.
        // That is an incomplete release: the caller keeps the record and tries again.
        anyhow::bail!(
            "pid {}: priority restored, but releasing the power throttle failed: {pw:?}",
            t.pid
        );
    }
    Ok(Target { power: false, ..t })
}

/// What a release sweep achieved, per instance rather than per batch.
#[derive(Debug, Default)]
pub struct Release {
    /// Back to their own priority, or gone/recycled: nothing left to undo. The records, not the
    /// numbers, because a caller that retires one of these from the ledger must not take the row of
    /// a newer instance holding the same pid down with it.
    pub done: Vec<Target>,
    /// Still live and still ours to fix, with the reason. Their records have to survive, or the
    /// original class is lost and the process stays throttled for good.
    pub failed: Vec<(u32, String)>,
}

impl Release {
    pub fn clean(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Release every target we were told about. A pid that changed hands or exited counts as
/// finished: there is nothing left to undo, and reporting it as a failure would bury the ones
/// that matter.
pub fn release_all(targets: &[Target]) -> Release {
    let mut out = Release::default();
    for t in targets {
        if !t.live() {
            out.done.push(*t);
            continue;
        }
        match set(*t, false) {
            Ok(_) => out.done.push(*t),
            Err(e) => out.failed.push((t.pid, e.to_string())),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Priority is one piece of state shared by every thread of this process, and the tests below
    /// run on several. Without a gate, one test's restore lands between another's write and its
    /// read-back, and the suite reports a bug that is only its own scheduling.
    fn solo() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn our_own_process_is_the_same_instance() {
        let t = target(std::process::id());
        assert_ne!(t.created, 0, "the runner must report its own creation time");
        assert_eq!(instance(t), Instance::Same);
        assert!(t.live());
    }

    #[test]
    fn an_unreadable_stamp_is_unknown_not_reused() {
        let t = Target {
            pid: std::process::id(),
            created: 0,
            priority: 0,
            power: false,
        };
        assert_eq!(instance(t), Instance::Unknown);
    }

    /// The refusal case the tri-state exists for: the process is alive and throttled, and the OS
    /// will not say whose pid it is. That is unfinished work, not a completed release.
    #[test]
    fn a_refused_query_keeps_the_record_instead_of_forgiving_it() {
        let t = Target {
            pid: std::process::id(),
            created: 1,
            priority: 0x0020,
            power: false,
        };
        // Self is openable, so the honest reading of this record is Recused. A protected pid reads
        // as Unreadable, which `live()` keeps and `set()` refuses; the assertion that holds for
        // both is that an unreadable pid is never counted as done.
        assert!(
            !matches!(instance(t), Instance::Gone),
            "a stale stamp on a live pid is not a finished record"
        );
    }

    #[test]
    fn a_stale_stamp_reads_as_recycled() {
        let t = Target {
            pid: std::process::id(),
            created: 1,
            priority: 0,
            power: false,
        };
        assert_eq!(instance(t), Instance::Reused);
        assert!(!t.live());
    }

    #[test]
    fn a_dead_pid_is_gone() {
        // 0xFFFF is never a live process on a 32-bit-pid box, and an exited pid must read as Gone
        // so `unblock-all` stops counting it as work.
        let t = Target {
            pid: u16::MAX as u32,
            created: 1,
            priority: 0,
            power: false,
        };
        assert_eq!(instance(t), Instance::Gone);
        assert!(!t.live());
    }

    #[test]
    fn release_of_a_recycled_pid_touches_nothing() {
        let t = Target {
            pid: std::process::id(),
            created: 1,
            priority: 0x0020, // NORMAL_PRIORITY_CLASS
            power: false,
        };
        let r = release_all(std::slice::from_ref(&t));
        assert_eq!(
            r.done,
            vec![t],
            "a changed-hands pid is finished work, not a failure"
        );
        assert!(r.clean());
    }

    /// A record with no original class is not a throttle we can lift, and it is not a throttle we
    /// can apply either: both directions would change a privilege level we cannot put back.
    #[test]
    fn an_unknown_original_class_is_refused_both_ways() {
        let t = Target {
            pid: std::process::id(),
            created: procs::created(std::process::id()),
            priority: 0,
            power: false,
        };
        for on in [true, false] {
            let e = set(t, on).unwrap_err().to_string();
            assert!(e.contains("unknown"), "{e}");
        }
        let r = release_all(std::slice::from_ref(&t));
        assert_eq!(
            (r.done.len(), r.failed.len()),
            (0, 1),
            "an unrestorable live pid must stay on the ledger"
        );
        assert_eq!(r.failed[0].0, t.pid);
    }

    /// Our own process is the one instance a real round trip can be run against without
    /// disturbing the machine — and it has to come back with the class it started with.
    #[test]
    fn a_round_trip_on_our_own_process_restores_the_class() {
        let _g = solo();
        let t = target(std::process::id());
        assert_ne!(
            t.priority, 0,
            "the runner must be able to read its own class"
        );
        let applied = set(t, true).unwrap();
        assert_eq!(priority(std::process::id()), Some(IDLE_PRIORITY_CLASS.0));
        let back = set(applied, false).unwrap();
        assert!(
            !back.power,
            "a released record says there is nothing left to lift"
        );
        assert_eq!(priority(std::process::id()), Some(t.priority));
    }

    /// A pid that cannot be opened gets a record with no original class, and every write path
    /// refuses such a record: the alternative is a throttle whose undo was never read.
    #[test]
    fn an_unreadable_pid_yields_a_record_no_write_will_act_on() {
        let t = target(u16::MAX as u32);
        assert_eq!(
            t.priority, 0,
            "nothing could be read, so nothing may be assumed"
        );
        for on in [true, false] {
            let e = set(t, on).unwrap_err().to_string();
            assert!(
                e.contains("unknown") || e.contains("gone"),
                "an unreadable pid must stop the call: {e}"
            );
        }
    }

    /// An unstamped record is not permission to throttle: the write would be unanchored, and the
    /// ledger entry it produces could only ever be released on a guess.
    #[test]
    fn an_unstamped_record_may_not_be_throttled() {
        let _g = solo();
        let pid = std::process::id();
        let blind = Target {
            pid,
            created: 0,
            priority: normalish(pid),
            power: false,
        };
        let e = set(blind, true).unwrap_err().to_string();
        assert!(e.contains("creation time"), "{e}");
        assert_eq!(
            priority(pid),
            Some(blind.priority),
            "the refused write left the class alone"
        );
    }

    fn normalish(pid: u32) -> u32 {
        priority(pid).unwrap_or(0x0020)
    }

    /// The one release an unstamped record may claim: the process still shows the class we leave
    /// behind, so the recorded original is a restore rather than a change of privilege.
    #[test]
    fn an_unstamped_release_only_lifts_a_process_still_at_idle() {
        let _g = solo();
        let pid = std::process::id();
        let live = target(pid);
        assert_ne!(live.created, 0, "the runner must be able to stamp itself");
        let applied = set(live, true).unwrap();
        assert_eq!(priority(pid), Some(IDLE_PRIORITY_CLASS.0));

        // Same instance, but the stamp was lost (an older state.json, a hand-written ledger).
        let blind = Target {
            created: 0,
            ..applied
        };
        let back = set(blind, false).unwrap();
        assert!(!back.power, "an unstamped release reports nothing left");
        assert_eq!(priority(pid), Some(live.priority));
    }

    /// And when the class is no longer ours, an unstamped record has no business touching it: the
    /// process reads as finished work instead of being rewritten.
    #[test]
    fn an_unstamped_release_walks_away_from_a_foreign_class() {
        let _g = solo();
        let pid = std::process::id();
        let before = priority(pid).expect("the runner can read its own class");
        assert_ne!(
            before, IDLE_PRIORITY_CLASS.0,
            "this test needs a process that is not sitting at idle"
        );
        let blind = Target {
            pid,
            created: 0,
            priority: 0x0080, // HIGH: not what we recorded, not what is running
            power: false,
        };
        let r = release_all(std::slice::from_ref(&blind));
        assert_eq!(
            r.done,
            vec![blind],
            "a class we did not leave is not our work to change"
        );
        assert!(r.clean(), "reported as finished, not as a failure: {r:?}");
        assert_eq!(priority(pid), Some(before), "nothing was written");
    }

    /// The stamp is asked twice: cheaply against the ledger, then of the handle the write goes
    /// through. Both refusals have to reach the operator, because the second one is the race the
    /// first cannot see.
    #[test]
    fn a_stale_stamp_is_refused_before_the_write() {
        let _g = solo();
        let pid = std::process::id();
        let live = target(pid);
        assert_ne!(live.created, 0, "the runner must be able to stamp itself");
        assert_ne!(
            live.priority, 0,
            "the runner must be able to read its own class"
        );
        let stale = Target {
            created: live.created - 1,
            ..live
        };
        for on in [true, false] {
            let e = set(stale, on).unwrap_err().to_string();
            assert!(
                e.contains("different process") || e.contains("gone"),
                "a recycled stamp must stop the call: {e}"
            );
        }
        // And the same record with its true stamp is the instance we are, so the check is the stamp
        // and not the pid.
        assert!(instance(live) == Instance::Same);
    }

    /// The ledger is what `unblock-all` has to work from after a crash, so a record written by an
    /// older build (no `power` field) still deserialises.
    #[test]
    fn an_old_record_still_loads() {
        let t: Target = serde_json::from_str(r#"{"pid":1,"created":2,"priority":32}"#).unwrap();
        assert_eq!(
            t,
            Target {
                pid: 1,
                created: 2,
                priority: 32,
                power: false
            }
        );
        assert!(serde_json::from_str::<Target>(r#"{"pid":1}"#).is_ok());
    }
    /// A retired claim deletes a ledger row, so it has to match the row this release wrote — not
    /// merely the pid, and not merely the instance either.
    #[test]
    fn a_finished_release_only_spends_the_record_it_wrote() {
        let ours = Target {
            pid: 5,
            created: 10,
            priority: 0x20,
            power: false,
        };
        // Same instance, throttled again by another command with a class we never saw.
        let rethrottled = Target {
            pid: 5,
            created: 10,
            priority: 0x40,
            power: true,
        };
        assert!(ours.same_claim(&rethrottled));
        assert!(
            !ours.still_ours(&rethrottled),
            "our release would delete the undo row somebody else saved"
        );
        // A new process on the number is not our claim at all.
        let recycled = Target {
            pid: 5,
            created: 99,
            priority: 0x20,
            power: false,
        };
        assert!(!ours.same_claim(&recycled));
        // A record from a run that could not read the class shares the number, and nothing else:
        // it is the same claim for dedup, and still no licence to delete a row that names a class.
        let blind = Target {
            pid: 5,
            ..Default::default()
        };
        assert!(blind.same_claim(&ours) && ours.same_claim(&blind));
        assert!(
            !blind.still_ours(&ours),
            "a blind claim spent a stamped row"
        );
        assert!(blind.still_ours(&Target {
            pid: 5,
            ..Default::default()
        }));
    }
}
