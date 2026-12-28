//! Host tests for the Medtrum reservoir draw, ported from `test_draw.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_medtrum::*;

fn set_bolus(p: &mut MedtrumPatch, pulses: u16) {
    let b = pulses.to_le_bytes();
    let mut frags = [Frag::default(); FRAGS_MAX];
    let n = p.command(cmd::SET_BOLUS, 0, &[1, b[0], b[1], 0], &mut frags);
    assert_eq!(n, Some(1));
    assert!(p.delivery.bolus_active);
    assert_eq!(p.delivery.bolus_total, pulses);
    assert_eq!(p.status.bolus_delivered, 0);
}

fn tick_to(p: &mut MedtrumPatch, last_ms: i64, end_ms: i64, step_ms: i64) {
    let mut t = last_ms;
    while t < end_ms {
        p.tick(t);
        t += step_ms;
    }
    p.tick(end_ms);
}

fn set_scheduled_basal(p: &mut MedtrumPatch, rate: u16) {
    let v = (u32::from(rate) << 12).to_le_bytes();
    let mut frags = [Frag::default(); FRAGS_MAX];
    let n = p.command(
        cmd::SET_BASAL_PROFILE,
        0,
        &[BASAL_STANDARD, 1, v[0], v[1], v[2]],
        &mut frags,
    );
    assert_eq!(n, Some(1));
    assert_eq!(p.delivery.scheduled_rate, rate);
    assert_eq!(p.status.basal_delivery, 0);
}

fn set_temp_basal(p: &mut MedtrumPatch, rate: u16, minutes: u16) {
    let r = rate.to_le_bytes();
    let m = minutes.to_le_bytes();
    let mut frags = [Frag::default(); FRAGS_MAX];
    let n = p.command(
        cmd::SET_TEMP_BASAL,
        0,
        &[BASAL_ABSOLUTE_TEMP, r[0], r[1], m[0], m[1]],
        &mut frags,
    );
    assert_eq!(n, Some(1));
    assert_eq!(p.delivery.temp_rate, rate);
}

#[test]
fn test_bolus_draws() {
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(400);
    set_bolus(&mut p, 80);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 1_160_000, 10_000);
    assert_eq!(p.status.reservoir, 320);
    assert_eq!(p.status.bolus_delivered, 80);
    assert!(!p.delivery.bolus_active);
    assert!(p.status.bolus_completed);

    // No double count
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(400);
    set_bolus(&mut p, 80);
    p.tick(1_000_000);
    p.tick(1_020_000);
    assert_eq!((p.status.bolus_delivered, p.status.reservoir), (10, 390));
    p.tick(1_040_000);
    assert_eq!((p.status.bolus_delivered, p.status.reservoir), (20, 380));
    p.tick(1_040_000);
    assert_eq!((p.status.bolus_delivered, p.status.reservoir), (20, 380));
    p.tick(1_041_000);
    assert_eq!(p.status.reservoir, 380);
    p.tick(1_042_000);
    assert_eq!((p.status.bolus_delivered, p.status.reservoir), (21, 379));
    tick_to(&mut p, 1_042_000, 1_200_000, 10_000);
    assert_eq!((p.status.bolus_delivered, p.status.reservoir), (80, 320));

    // Larger than reservoir
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(20);
    set_bolus(&mut p, 200);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 1_400_000, 10_000);
    assert_eq!(p.status.reservoir, 0);
    assert!(!p.delivery.bolus_active);
    assert_eq!(p.status.bolus_delivered, 20);
    p.tick(5_000_000);
    assert_eq!((p.status.reservoir, p.status.bolus_delivered), (0, 20));

    // Exact drain completes
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(40);
    set_bolus(&mut p, 40);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 1_080_000, 10_000);
    assert_eq!(p.status.reservoir, 0);
    assert_eq!(p.status.bolus_delivered, 40);
    assert!(p.status.bolus_completed);
    assert!(!p.delivery.bolus_active);

    // Unrelated tick
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(100);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 4_600_000, 60_000);
    assert_eq!(p.status.reservoir, 100);
    assert_eq!(p.status.bolus_delivered, 0);
}

#[test]
fn test_basal_draws_and_resume() {
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(400);
    set_scheduled_basal(&mut p, 20);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 4_600_000, 60_000);
    assert_eq!(
        (
            p.delivery.patch_time,
            p.status.reservoir,
            p.status.basal_delivery
        ),
        (3600, 380, 20)
    );

    let mut q = MedtrumPatch::new([1, 2, 3, 4]);
    q.set_state(PatchState::ACTIVE);
    q.set_reservoir(400);
    set_scheduled_basal(&mut q, 20);
    q.tick(1_000_000);
    q.tick(4_600_000);
    assert_eq!(q.status.reservoir, p.status.reservoir);
    assert_eq!(q.status.basal_delivery, p.status.basal_delivery);

    // Temp basal rate
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(400);
    set_scheduled_basal(&mut p, 20);
    set_temp_basal(&mut p, 40, 30);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 2_740_000, 60_000);
    assert_eq!(
        (
            p.delivery.patch_time,
            p.status.basal_delivery,
            p.status.reservoir
        ),
        (1740, 19, 381)
    );
    p.tick(2_800_000);
    assert_eq!(p.delivery.temp_end, 0);
    assert_eq!(p.status.basal_type, BASAL_STANDARD);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (380, 0));
    tick_to(&mut p, 2_800_000, 4_600_000, 60_000);
    assert_eq!(
        (
            p.delivery.patch_time,
            p.status.basal_delivery,
            p.status.reservoir
        ),
        (3600, 10, 370)
    );

    // Suspended draws nothing
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(400);
    set_scheduled_basal(&mut p, 20);
    let mut frags = [Frag::default(); FRAGS_MAX];
    p.command(cmd::SUSPEND_PUMP, 0, &[3, 120], &mut frags)
        .unwrap();
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 4_600_000, 60_000);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (400, 0));
    p.command(cmd::RESUME_PUMP, 0, &[], &mut frags).unwrap();
    tick_to(&mut p, 4_600_000, 8_200_000, 60_000);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (380, 20));

    // Basal empties reservoir without backlog
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(5);
    set_scheduled_basal(&mut p, 20);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 4_600_000, 300_000);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (0, 0));
    p.set_reservoir(100);
    tick_to(&mut p, 4_600_000, 8_200_000, 60_000);
    assert_eq!((p.status.basal_delivery, p.status.reservoir), (20, 80));

    // Resume paths have no catch-up
    let mut p = MedtrumPatch::new([1, 2, 3, 4]);
    p.set_state(PatchState::ACTIVE);
    p.set_reservoir(400);
    set_scheduled_basal(&mut p, 20);
    p.tick(1_000_000);
    tick_to(&mut p, 1_000_000, 1_600_000, 60_000);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (397, 3));
    p.set_state(PatchState::SUSPENDED);
    tick_to(&mut p, 1_600_000, 4_600_000, 60_000);
    assert_eq!(p.status.reservoir, 397);
    p.set_state(PatchState::ACTIVE);
    p.tick(4_660_000);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (397, 0));
    tick_to(&mut p, 4_660_000, 8_260_000, 60_000);
    assert_eq!((p.status.reservoir, p.status.basal_delivery), (377, 20));

    // Clear fault
    let mut q = MedtrumPatch::new([1, 2, 3, 4]);
    q.set_state(PatchState::ACTIVE);
    q.set_reservoir(400);
    set_scheduled_basal(&mut q, 20);
    q.tick(1_000_000);
    tick_to(&mut q, 1_000_000, 1_600_000, 60_000);
    q.set_fault(PatchState::OCCLUSION);
    tick_to(&mut q, 1_600_000, 4_600_000, 60_000);
    q.set_fault(PatchState::ACTIVE);
    q.tick(4_660_000);
    assert_eq!((q.status.reservoir, q.status.basal_delivery), (397, 0));

    // CLEAR_ALARM from hourly max
    let mut r = MedtrumPatch::new([1, 2, 3, 4]);
    r.set_state(PatchState::ACTIVE);
    r.set_reservoir(400);
    set_scheduled_basal(&mut r, 20);
    r.tick(1_000_000);
    tick_to(&mut r, 1_000_000, 1_600_000, 60_000);
    r.set_state(PatchState::HOURLY_MAX_SUSPENDED);
    tick_to(&mut r, 1_600_000, 4_600_000, 60_000);
    r.command(cmd::CLEAR_ALARM, 0, &[ALERT_HOURLY as u8, 0], &mut frags)
        .unwrap();
    assert_eq!(r.status.state, PatchState::ACTIVE);
    r.tick(4_660_000);
    assert_eq!((r.status.reservoir, r.status.basal_delivery), (397, 0));

    // Temp end in one coarse tick matches fine ticks
    let mut fine = MedtrumPatch::new([1, 2, 3, 4]);
    let mut coarse = MedtrumPatch::new([1, 2, 3, 4]);
    for p in [&mut fine, &mut coarse] {
        p.set_state(PatchState::ACTIVE);
        p.set_reservoir(400);
        set_scheduled_basal(p, 20);
        set_temp_basal(p, 40, 30);
        p.tick(1_000_000);
    }
    tick_to(&mut fine, 1_000_000, 2_740_000, 60_000);
    coarse.tick(2_740_000);
    assert_eq!(fine.status.basal_delivery, 19);
    assert_eq!(coarse.status.reservoir, fine.status.reservoir);

    tick_to(&mut fine, 2_740_000, 2_900_000, 60_000);
    coarse.tick(2_900_000);
    assert_eq!(fine.status.reservoir, 380);
    assert_eq!(coarse.status.reservoir, fine.status.reservoir);
    assert_eq!(coarse.status.basal_delivery, fine.status.basal_delivery);
    assert_eq!(coarse.status.basal_type, BASAL_STANDARD);
    assert_eq!(coarse.delivery.temp_end, 0);

    tick_to(&mut fine, 2_900_000, 4_600_000, 60_000);
    coarse.tick(4_600_000);
    assert_eq!(
        (fine.status.basal_delivery, fine.status.reservoir),
        (10, 370)
    );
    assert_eq!(coarse.status.reservoir, fine.status.reservoir);
    assert_eq!(coarse.status.basal_delivery, fine.status.basal_delivery);
}
