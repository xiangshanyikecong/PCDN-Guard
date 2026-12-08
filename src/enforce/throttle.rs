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

/// The class [`set`] leaves on a throttled process, as the number a record and a live read are compared
/// with. Public because a caller that has lost its row has to ask whether the IDLE standing on the
/// process is the one this tool wrote, and a second call to `set` is not how to find out.
pub const IDLE_CLASS: u32 = IDLE_PRIORITY_CLASS.0;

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

/// What a pid looks like now, compared with the instance we recorded. Public because
/// [`Target::retires_with`] takes it, and a caller with no live process must be able to name one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instance {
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
    /// Which application of the soft limit this row is the undo for, from [`crate::win::new_claim`].
    ///
    /// One instance can be acted on twice — the engine and a shell, or a release that never got its
    /// record written — and every field above can come out identical for both. Contents therefore
    /// cannot say whose release finished a row, which is how a completed release deletes a pending
    /// record and leaves the next throttle at IDLE with nothing to read. `0` is a row this build
    /// never stamped: an older file, or one hand-written, and matched the way it always was.
    #[serde(default)]
    pub claim: u64,
}

/// Reads both shapes the ledger has ever had.
///
/// An older build wrote `[pid, original class]` pairs. A derived `Deserialize` would call that a
/// corrupt file, and a caller that then rewrote the ledger would replace the only copy of those
/// classes with whatever it happens to hold — which is how a process ends up stranded at IDLE. The
/// pairs carry no instance stamp, so they land as `created: 0` and every write path treats them as
/// unanchored.
///
/// The shapes are told apart by their own structure, never by which one is tried first: a sequence
/// is a legacy pair exactly when it holds two numbers, anything else is refused. A derived
/// struct-as-seq visitor would otherwise accept `[42, 32]` as a full record with the trailing
/// fields defaulted — `pid = 42, created = 32, priority = 0` — and that reading is the dangerous
/// one: a stamp that can never match reads as "pid changed hands", the release counts the row as
/// finished work, and the process keeps our IDLE class with its record deleted.
impl<'de> serde::Deserialize<'de> for Target {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Reading;

        impl<'de> serde::de::Visitor<'de> for Reading {
            type Value = Target;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a throttle record, or an old [pid, original class] pair")
            }

            fn visit_seq<A>(self, mut a: A) -> Result<Target, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
                A::Error: serde::de::Error,
            {
                let pid: u32 = a
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &"2 numbers"))?;
                let priority: u32 = a
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &"2 numbers"))?;
                if a.next_element::<u32>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(3, &"2 numbers"));
                }
                Ok(Target {
                    pid,
                    created: 0,
                    priority,
                    power: false,
                    claim: 0,
                })
            }

            fn visit_map<A>(self, mut a: A) -> Result<Target, A::Error>
            where
                A: serde::de::MapAccess<'de>,
                A::Error: serde::de::Error,
            {
                let mut pid = None;
                let mut out = Target::default();
                while let Some(k) = a.next_key::<String>()? {
                    match k.as_str() {
                        "pid" => pid = Some(a.next_value()?),
                        "created" => out.created = a.next_value()?,
                        "priority" => out.priority = a.next_value()?,
                        "power" => out.power = a.next_value()?,
                        "claim" => out.claim = a.next_value()?,
                        // A field this build does not know is still somebody's undo record: keep
                        // the row and the class it carries rather than calling the file corrupt.
                        _ => {
                            a.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                out.pid = pid.ok_or_else(|| serde::de::Error::missing_field("pid"))?;
                Ok(out)
            }
        }

        d.deserialize_any(Reading)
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
                claim: 0,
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
        claim: 0,
    }
}

/// What one stamp reading says about a record. Split out of [`instance`] because the refusal branch
/// is the one no test can otherwise reach without a protected process: what the OS will not answer
/// must be classified by the same code that writes, and never quietly filed under "changed hands".
///
/// The reading belongs to a *number*, the verdict to a *row*: two ledger rows standing on one pid
/// answer the same `now` differently, because each carries its own stamp. A caller that classifies
/// once and reuses the answer across rows is reporting on the process it looked at, not the ones it
/// is about to delete.
pub fn classify(t: Target, now: procs::Stamp) -> Instance {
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

pub(crate) fn instance(t: Target) -> Instance {
    classify(t, procs::stamp(t.pid))
}

/// Whether a pid that reported `now` is still worth a write.
///
/// A refusal to identify the pid answers yes: the class on it may still be ours, and a row dropped
/// on a "maybe" is a throttle nobody can ever undo.
fn pending(now: Instance) -> bool {
    !matches!(now, Instance::Gone | Instance::Reused)
}

impl Target {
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

/// Whether an unstamped row reads back as spent: the live process answers at the class the row
/// saved, which is what a finished restore leaves there.
///
/// Only meaningful for a row nobody stamped, since a stamped row is retired by the release carrying
/// the same claim. A `None` here is the OS refusing to say, and a refusal is not a release: the
/// class may still be ours, and a row dropped on that reading is a throttle nobody can undo.
fn reads_restored(row: &Target, current: Option<u32>) -> bool {
    matches!(current, Some(cur) if cur == row.priority)
}

impl Target {
    /// Whether a completed release of `self` retires the ledger row `row`.
    ///
    /// Two applications of the soft limit on one instance can agree on every field the ledger
    /// stores, so a release that matches on contents retires whichever row reads the same — the
    /// pending record a second writer journaled moments earlier included. The claim answers what
    /// contents cannot: a stamped row is spent only for the release carrying the same claim, so the
    /// other writer's undo stands until its own release finishes.
    ///
    /// `now` and `current` are what the OS says about *the row's* instance and its class; a caller
    /// without a live process — a test — answers them by hand. They are not this row's business:
    /// a completed release that reads `Gone` says the process it released is gone, which is no
    /// evidence about a second row standing on the same number for a process that is still there.
    ///
    /// Both answers describe one process, so a row under another pid is refused before either is
    /// consulted: a legacy release whose number has been freed reports `Gone`, and the throttle a
    /// still-running second process is carrying is not spent by a reading of the first one.
    pub fn retires_with(&self, row: &Target, now: Instance, current: Option<u32>) -> bool {
        if self.claim != 0 || row.claim != 0 {
            return self.retires_by_record(row);
        }
        if self.pid != row.pid {
            return false;
        }
        match now {
            // Gone or handed to a stranger: whatever was set left with the process.
            Instance::Gone | Instance::Reused => true,
            // A protected process that will not identify itself may still be sitting on our class.
            Instance::Unreadable => false,
            Instance::Same | Instance::Unknown => {
                self.still_ours(row) && reads_restored(row, current)
            }
        }
    }

    /// The rule that needs no live process: whether two rows name the same act.
    ///
    /// A row this build stamped is retired by the release carrying that stamp and nothing else, so
    /// the caller can decide while it holds the ledger's lock, without opening every pid it is about
    /// to prune. Where neither side was stamped — a file from an older build, or one written by hand
    /// — the whole record is the identity, which is the rule this file had before claims existed.
    pub fn retires_by_record(&self, row: &Target) -> bool {
        if self.claim != 0 || row.claim != 0 {
            return self.claim == row.claim && self.same_claim(row);
        }
        self == row
    }

    /// [`Self::retires_with`] with both answers read off the live process.
    pub fn retires(&self, row: &Target) -> bool {
        if self.claim != 0 || row.claim != 0 {
            return self.retires_by_record(row);
        }
        self.retires_with(row, instance(*row), priority(row.pid))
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
/// someone else's privilege level. A release additionally refuses a record with no instance stamp,
/// however readable its saved class is — nothing ties that class to the process standing on the
/// number. The returned `Target` is what belongs in the undo ledger — `power` says whether a second
/// lever is now out there, and an `Err` means nothing was changed.
pub fn set(t: Target, on: bool) -> anyhow::Result<Target> {
    set_as(t, on, instance(t))
}

/// [`set`] with the pid already classified by the caller. The seam exists for the one branch no test
/// can otherwise provoke without a protected process: a refusal to say whose pid this is must stop
/// the write and keep the record, and that has to be the same code the engine runs.
fn set_as(t: Target, on: bool, now: Instance) -> anyhow::Result<Target> {
    match now {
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
        // Nothing in this record identifies the instance it was written against, so no reading of
        // the live process can tell our IDLE from an IDLE somebody else chose: a different process
        // that legitimately runs idle passes the class check, and writing the dead process's saved
        // class to it would be a privilege change dressed as a restore.
        //
        // Asking the operator to run the release again after checking the pid is no help: the same
        // unstamped row is what that command reloads, so it refuses the same way. What settles it is
        // outside this tool — confirm the process behind the number, then set the class the row
        // names by hand, or leave the pid alone and let the process' own lifetime finish the
        // question. The row stays on the ledger either way, with the class written out.
        anyhow::bail!(
            "the creation time of pid {} is unknown, so its IDLE class cannot be tied to the process we throttled; nothing was written. Its saved class is 0x{:04x}: confirm the process behind the pid and set that class yourself, or let the process exit",
            t.pid,
            t.priority
        );
    }
    let h = open(
        t.pid,
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
    )?;
    // Asked of the handle this call is about to write through, not of the caller's earlier probe:
    // that classification is a cheap pre-check against the ledger, and this is the last word. Between
    // the two, a throttled process can exit and its pid be handed to something else, and the
    // stranger would take our IDLE class (or our restore) with it.
    if t.created != 0 {
        let born = procs::created_of(h);
        if born != t.created {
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
            // The row's identity as one application of the limit. A caller that journaled the
            // pending record before writing already named the application, and keeps that claim:
            // the row on disk and the row this call returns have to be the same act, or the
            // release that follows cannot find what it just undid. A bare `target()` probe is
            // unstamped, so the act gets its name here.
            claim: if t.claim == 0 {
                crate::win::new_claim()
            } else {
                t.claim
            },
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

/// Lift a power-throttle request from a process this tool no longer has a record of.
///
/// Every release reads the ledger first, because the record is what names the class to put back. When
/// a state write failed and its rollback restored the class but could not clear the power hint, the
/// leftover is named nowhere: `throttle --off --pid N` reloads an empty ledger, has no class to restore,
/// and the one lever still owed goes unreachable — while the operator is told to restore a priority class
/// that is already correct. Clearing that request needs no class at all, which is why `--force-power`
/// offers it.
///
/// The record it lacks is also the record that would prove the request was ours. Nothing in the kernel
/// says which process asked for a power-throttle hint, so the caller decides: a pid with no row at all is
/// only offered here on an explicit operator override, and an instance stamp is not that override — it
/// proves which process stands on the number, not who throttled it.
///
/// So this is offered only for the half of the job that is verifiably finished: the process must
/// answer, must still be the stamped instance, and must not be sitting at the class this tool leaves
/// behind. A pid still at IDLE is refused, because releasing it means inventing the original class
/// nobody recorded, and a stranger's power policy is not this command's to rewrite.
pub fn clear_power_only(t: Target) -> anyhow::Result<()> {
    let now = instance(t);
    // `Same`, not merely `pending`: with no instance stamp the record cannot tie this pid to the
    // process the request was made against, and a live pid that changed hands is `Unknown` — pending
    // for the priority sweep, which stops before writing, but exactly the stranger this call must
    // not touch. `set_as` refuses the same shape; an un-claim has no business being looser.
    if now != Instance::Same {
        anyhow::bail!(
            "pid {} is not provably the process this request was made against ({now:?}); nothing was written",
            t.pid
        );
    }
    let cur = priority(t.pid).ok_or_else(|| {
        anyhow::anyhow!(
            "the priority class of pid {} could not be read, so it cannot be shown to be free of a throttle",
            t.pid
        )
    })?;
    if cur == IDLE_PRIORITY_CLASS.0 {
        anyhow::bail!(
            "pid {} is still at IDLE, so its release needs the original class this tool never recorded; nothing was written",
            t.pid
        );
    }
    let h = open(
        t.pid,
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
    )?;
    // Asked of the handle the write goes through, as everywhere else in this file: between the read
    // above and this one the instance can exit and hand its number on.
    if t.created != 0 {
        let born = procs::created_of(h);
        if born != t.created {
            let _ = unsafe { CloseHandle(h) };
            anyhow::bail!(
                "pid {} is a different process now than the one that was throttled; nothing was written",
                t.pid
            );
        }
    }
    let st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: 0,
        StateMask: 0,
    };
    let mut pw = write_power(h, &st);
    if pw.is_err() {
        // The same narrower fallback [`set_as`] keeps for its release: some builds refuse the
        // un-claim and accept clearing only the state bit. Without it the leftover this function
        // exists for is the one thing it cannot lift.
        let st2 = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: CONTROL,
            StateMask: 0,
        };
        pw = write_power(h, &st2);
    }
    let _ = unsafe { CloseHandle(h) };
    pw.map_err(|e| anyhow::anyhow!("SetProcessInformation({}, power throttle off): {e}", t.pid))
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
    ///
    /// The row, not the number: a reused pid carries one record per throttled instance, and a caller
    /// that pruned its failures by pid would drop the failure of a sibling instance whose restore
    /// really is still owed.
    pub failed: Vec<(Target, String)>,
}

impl Release {
    pub fn clean(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Release every target we were told about. A pid that changed hands or exited counts as
/// finished: there is nothing left to undo, and reporting it as a failure would bury the ones
/// that matter. A pid the OS will not identify, or a record that cannot name its instance, is the
/// opposite: unfinished, so its row survives with the reason attached.
pub fn release_all(targets: &[Target]) -> Release {
    release_reading(targets, &procs::stamp)
}

/// [`release_all`] with the stamps read by `read`, for the same reason as [`set_as`].
fn release_reading(targets: &[Target], read: &dyn Fn(u32) -> procs::Stamp) -> Release {
    let mut out = Release::default();
    for t in targets {
        let now = classify(*t, read(t.pid));
        if !pending(now) {
            out.done.push(*t);
            continue;
        }
        match set_as(*t, false, now) {
            Ok(_) => out.done.push(*t),
            Err(e) => out.failed.push((*t, e.to_string())),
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
        let now = instance(t);
        assert_eq!(now, Instance::Same);
        assert!(pending(now));
    }

    #[test]
    fn an_unreadable_stamp_is_unknown_not_reused() {
        let t = Target {
            pid: std::process::id(),
            created: 0,
            priority: 0,
            power: false,
            claim: 0,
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
            claim: 0,
        };
        // Self is openable, so the honest reading of this record is Recused. A protected pid reads
        // as Unreadable, which the sweep keeps and `set()` refuses; the assertion that holds for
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
            claim: 0,
        };
        let now = instance(t);
        assert_eq!(now, Instance::Reused);
        assert!(!pending(now));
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
            claim: 0,
        };
        let now = instance(t);
        assert_eq!(now, Instance::Gone);
        assert!(!pending(now));
    }

    #[test]
    fn release_of_a_recycled_pid_touches_nothing() {
        let t = Target {
            pid: std::process::id(),
            created: 1,
            priority: 0x0020, // NORMAL_PRIORITY_CLASS
            power: false,
            claim: 0,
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
            claim: 0,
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
        assert_eq!(r.failed[0].0, t);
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

    /// The leftover a failed ledger write can strand: the class is back where it was, and the row that
    /// named the power request is gone with it. Lifting that request needs no saved class — but a
    /// process still sitting at the class this tool leaves behind is a different debt, one this call
    /// cannot pay without inventing an original nobody recorded.
    #[test]
    fn a_power_clear_only_lifts_a_request_it_can_see() {
        let _g = solo();
        let pid = std::process::id();
        let live = target(pid);
        assert_ne!(
            live.priority, 0,
            "the runner must be able to read its own class"
        );
        assert_ne!(
            live.priority, IDLE_PRIORITY_CLASS.0,
            "this test needs a process that is not sitting at idle"
        );

        let blind = Target {
            pid,
            created: live.created,
            priority: 0,
            power: true,
            claim: 0,
        };
        clear_power_only(blind).expect("a recorded class is not what the request is made of");

        let applied = set(live, true).unwrap();
        assert_eq!(priority(pid), Some(IDLE_PRIORITY_CLASS.0));
        let e = clear_power_only(applied).unwrap_err().to_string();
        assert!(e.contains("IDLE"), "{e}");
        assert_eq!(
            priority(pid),
            Some(IDLE_PRIORITY_CLASS.0),
            "the refusal wrote nothing"
        );
        assert!(!set(applied, false).unwrap().power);
        assert_eq!(priority(pid), Some(live.priority));

        // A dead number has no request of ours to lift, and it may be somebody else's now.
        let gone = Target {
            pid: u16::MAX as u32,
            created: 1,
            priority: 0x0020,
            power: true,
            claim: 0,
        };
        let e = clear_power_only(gone).unwrap_err().to_string();
        assert!(e.contains("nothing was written"), "{e}");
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
            claim: 0,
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

    /// The one release an unstamped record used to claim: the process still shows the class we leave
    /// behind. That is not ownership — a different process that legitimately runs at IDLE passes the
    /// same check, and the dead instance's saved class would be written onto it as if it were a
    /// restore. The row is kept and the reason reported instead.
    #[test]
    fn an_unstamped_release_refuses_a_process_still_at_idle() {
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
        let e = set(blind, false).unwrap_err().to_string();
        assert!(e.contains("creation time"), "{e}");
        assert_eq!(
            priority(pid),
            Some(IDLE_PRIORITY_CLASS.0),
            "the refused release left the class exactly as it found it"
        );
        let r = release_all(std::slice::from_ref(&blind));
        assert!(
            r.done.is_empty(),
            "an unidentifiable row is not finished work: {r:?}"
        );
        assert_eq!(r.failed.len(), 1, "the operator has to hear why: {r:?}");
        // The same record with its stamp is a restore we may run, and the process comes back.
        assert!(!set(applied, false).unwrap().power);
        assert_eq!(priority(pid), Some(live.priority));
    }

    /// And when the class is no longer ours, an unstamped record has even less to say about it: the
    /// row survives as unfinished work rather than being spent on a guess.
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
            claim: 0,
        };
        let r = release_all(std::slice::from_ref(&blind));
        assert!(
            r.done.is_empty(),
            "a record that cannot name its instance never retires its own row"
        );
        assert_eq!(r.failed.len(), 1, "{r:?}");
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

    /// The branch the stale-stamp test cannot reach. A stamp read that was *refused* is
    /// neither a recycle nor an exit: the row has to survive, and the write must never start. Driven
    /// through the real release sweep by injecting the refusal, so a mis-map of `Stamp::Unknown` to
    /// `Reused` — which silently forgives a process still holding our class — fails here.
    #[test]
    fn a_refused_stamp_read_holds_the_row_and_the_write() {
        let _g = solo();
        let pid = std::process::id();
        let live = target(pid);
        assert_ne!(live.created, 0, "the runner must be able to stamp itself");
        assert_ne!(
            live.priority, 0,
            "the runner must be able to read its own class"
        );
        assert_eq!(
            classify(live, procs::Stamp::Unknown),
            Instance::Unreadable,
            "a refusal is not a recycled pid"
        );
        assert!(
            pending(Instance::Unreadable),
            "a refusal is unfinished work, never a completed release"
        );
        let before = priority(pid).expect("the runner can read its own class");
        let r = release_reading(std::slice::from_ref(&live), &|_| procs::Stamp::Unknown);
        assert!(
            r.done.is_empty(),
            "a refused read forgave a throttle that is still in place: {r:?}"
        );
        assert_eq!(r.failed.len(), 1, "{r:?}");
        assert!(
            r.failed[0].1.contains("will not say"),
            "the row reports the refusal, not a guess: {}",
            r.failed[0].1
        );
        assert_eq!(
            priority(pid),
            Some(before),
            "no SetPriorityClass was attempted on an unverifiable pid"
        );
    }

    /// An unstamped row is only spent when the instance says so, and the class is the evidence it
    /// can offer: an answer at the saved class means a restore landed, an answer at anything else is
    /// a throttle still holding the process down, and no answer at all is not a release. A row that
    /// carries a claim never reaches this reasoning — see
    /// `a_release_only_spends_the_claim_it_holds`.
    #[test]
    fn an_unstamped_row_is_spent_only_by_an_answered_restore() {
        let row = Target {
            pid: 5,
            created: 9,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        let ours = Target {
            pid: 5,
            created: 9,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        assert!(
            ours.retires_with(&row, Instance::Same, Some(0x20)),
            "restored to NORMAL: nothing left for the row to undo"
        );
        assert!(
            !ours.retires_with(&row, Instance::Same, Some(0x40)),
            "held down at BELOW_NORMAL while the row says it was restored"
        );
        assert!(
            !ours.retires_with(&row, Instance::Same, Some(0x4000)),
            "a class nobody chose is still a live throttle"
        );
        assert!(
            !ours.retires_with(&row, Instance::Unreadable, None),
            "a pid that will not identify itself may still hold our class"
        );
        assert!(
            ours.retires_with(&row, Instance::Gone, None),
            "the throttle left with the process"
        );
        assert!(
            ours.retires_with(&row, Instance::Reused, None),
            "a stranger holds the number, so our write is gone"
        );
        // A different saved class on the same instance is somebody else's undo, not ours to spend.
        let other = Target {
            priority: 0x40,
            ..row
        };
        assert!(
            !ours.retires_with(&other, Instance::Same, Some(0x20)),
            "our release spent a row saved against a different class"
        );
    }

    /// The instance answers describe one process, and an unstamped row carries no claim to say whose
    /// it is. A release for a pid that has exited reads `Gone` — which spends its own row and nothing
    /// else: the number being free is not evidence about a throttle some other live process is under.
    #[test]
    fn a_finished_legacy_release_spends_no_other_pids_row() {
        let gone = Target {
            pid: 5,
            created: 9,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        let neighbour = Target {
            pid: 6,
            created: 9,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        for now in [Instance::Gone, Instance::Reused] {
            assert!(
                !gone.retires_with(&neighbour, now, None),
                "{gone:?} retired {neighbour:?} on a reading of its own pid"
            );
        }
        // The same row is still spendable by a release that names it.
        let same = Target { pid: 6, ..gone };
        assert!(same.retires_with(&neighbour, Instance::Gone, None));
    }

    /// The ledger is what `unblock-all` has to work from after a crash, so both shapes it has ever
    /// had still load — and neither is allowed to borrow the other's fields. An old row is the pair
    /// `[pid, original class]`, and reading it as a record whose trailing fields default would hand
    /// the class to `created`, leave `priority` at 0, and turn a live throttle into a pid that
    /// "changed hands" the moment anyone tried to release it.
    #[test]
    fn an_old_record_still_loads() {
        let t: Target = serde_json::from_str(r#"{"pid":1,"created":2,"priority":32}"#).unwrap();
        assert_eq!(
            t,
            Target {
                pid: 1,
                created: 2,
                priority: 32,
                power: false,
                claim: 0
            }
        );
        assert!(serde_json::from_str::<Target>(r#"{"pid":1}"#).is_ok());

        let pair: Target = serde_json::from_str("[42, 32]").unwrap();
        assert_eq!(
            pair,
            Target {
                pid: 42,
                created: 0,
                priority: 32,
                power: false,
                claim: 0
            },
            "the legacy pair's class ended up in the stamp"
        );
        // A full record survives the round trip through what `set` hands the ledger.
        let full = Target {
            pid: 7,
            created: 99,
            priority: 0x0040,
            power: true,
            claim: 0x1_0000_0007,
        };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), full);
        // A sequence that is neither of the two shapes is a corrupt file, and says so: guessing
        // here is what strands a process at IDLE with its only undo record rewritten.
        for bad in ["[42]", "[42, 32, 1, true]", r#""42""#, "null"] {
            assert!(
                serde_json::from_str::<Target>(bad).is_err(),
                "{bad} was accepted as a throttle record"
            );
        }
        assert!(serde_json::from_str::<Target>(r#"{"created":2,"priority":32}"#).is_err());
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
            claim: 0x1_0000_0001,
        };
        // Same instance, throttled again by another command with a class we never saw.
        let rethrottled = Target {
            pid: 5,
            created: 10,
            priority: 0x40,
            power: true,
            claim: 0x1_0000_0002,
        };
        assert!(ours.same_claim(&rethrottled));
        assert!(
            !ours.still_ours(&rethrottled),
            "our release would delete the undo row somebody else saved"
        );
        assert!(
            !ours.retires_with(&rethrottled, Instance::Same, Some(0x40)),
            "a row stamped by the other application survived our release"
        );
        // A new process on the number is not our claim at all.
        let recycled = Target {
            pid: 5,
            created: 99,
            priority: 0x20,
            power: false,
            claim: 0x1_0000_0003,
        };
        assert!(!ours.same_claim(&recycled));
        assert!(!ours.retires_with(&recycled, Instance::Reused, None));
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

    /// Two commands can throttle one instance, and every field the ledger stores for them can come
    /// out the same: same pid, same stamp, same saved class. Whichever release finishes first used
    /// to take the row with it, and the other command's throttle then ran on with no undo on disk —
    /// which is worse than a leak, because nothing can name the class to put back. A row is
    /// therefore spent by the claim it carries, and a claim is taken over by whoever records last, so
    /// exactly one application owns the row at a time and the pending one is never pruned early.
    #[test]
    fn a_release_never_spends_another_applications_claim() {
        let first = Target {
            pid: 20,
            created: 77,
            priority: 0x20,
            power: false,
            claim: 0x1_0000_0010,
        };
        let second = Target {
            claim: 0x1_0000_0011,
            ..first
        };
        assert!(
            !first.retires_with(&second, Instance::Same, Some(0x20)),
            "the first release spent the row the second application is now owed"
        );
        assert!(
            second.retires_with(&second, Instance::Same, Some(0x20)),
            "a release that names its own claim must retire the row"
        );
        // A stamped row needs no reading of the process to be spent. Every row that reaches a
        // caller's `done` list landed its restore or left with the instance, and a pid that has since
        // stopped answering does not un-happen a write this command completed. What protects a row is
        // a *different* claim, which is the whole reason for carrying one.
        assert!(
            first.retires_with(&first, Instance::Unreadable, None),
            "our own claim spends our own row whatever the process will now answer"
        );
        // The two directions a legacy row and a stamped release can meet. Neither matches on claims,
        // so neither spends the row: an unstamped release has no act to name, and a row this build
        // stamped belongs to the application that stamped it. The unstamped side keeps its own
        // evidence instead — `an_unstamped_row_is_spent_only_by_an_answered_restore`.
        let legacy = Target { claim: 0, ..second };
        assert!(!second.retires_with(&legacy, Instance::Same, Some(0x20)));
        assert!(!legacy.retires_with(&second, Instance::Same, Some(0x20)));
        assert!(legacy.retires_with(&legacy, Instance::Same, Some(0x20)));
    }
}
