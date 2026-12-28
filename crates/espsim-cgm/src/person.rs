//! Virtual person glucose model for the simulated CGM.
//!
//! TEST EQUIPMENT ONLY: this is a toy model for exercising software, not a
//! physiological simulator. Its numbers mean nothing about any real person.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;

use crate::cgm::{Cgm, CgmInsulin, CgmIo, CgmMeal, CgmPerson, CGM_INSULIN_BUCKETS, CGM_MEALS};

const INSULIN_PEAK: f32 = 75.0;
const INSULIN_DIA: f32 = 360.0;

fn rnd(p: &mut CgmPerson) -> u32 {
    let mut x = if p.rng != 0 { p.rng } else { 0x9e37_79b9 };
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    p.rng = x;
    x
}

fn uniform(p: &mut CgmPerson) -> f32 {
    (rnd(p) >> 8) as f32 / 16_777_216.0
}

fn between(p: &mut CgmPerson, lo: f32, hi: f32) -> f32 {
    lo + (hi - lo) * uniform(p)
}

fn gauss(p: &mut CgmPerson) -> f32 {
    let mut s = 0.0f32;
    for _ in 0..6 {
        s += uniform(p);
    }
    (s - 3.0) * core::f32::consts::SQRT_2
}

fn curve(t: f32, tau: f32) -> f32 {
    if t <= 0.0 {
        return 0.0;
    }
    t / (tau * tau) * libm::expf(-t / tau)
}

struct InsulinModel {
    tau: f32,
    a: f32,
    s: f32,
}

fn insulin_model() -> InsulinModel {
    let tp = INSULIN_PEAK;
    let td = INSULIN_DIA;
    let tau = tp * (1.0 - tp / td) / (1.0 - 2.0 * tp / td);
    let a = 2.0 * tau / td;
    let s = 1.0 / (1.0 - a + (1.0 + a) * libm::expf(-td / tau));
    InsulinModel { tau, a, s }
}

fn insulin_activity(m: &InsulinModel, t: f32) -> f32 {
    if t <= 0.0 || t >= INSULIN_DIA {
        return 0.0;
    }
    m.s / (m.tau * m.tau) * t * (1.0 - t / INSULIN_DIA) * libm::expf(-t / m.tau)
}

fn insulin_remaining(m: &InsulinModel, t: f32) -> f32 {
    if t <= 0.0 {
        return 1.0;
    }
    if t >= INSULIN_DIA {
        return 0.0;
    }
    let r = 1.0
        - m.s
            * (1.0 - m.a)
            * ((t * t / (m.tau * INSULIN_DIA * (1.0 - m.a)) - t / m.tau - 1.0)
                * libm::expf(-t / m.tau)
                + 1.0);
    r.clamp(0.0, 1.0)
}

fn local_seconds(io: &dyn CgmIo, t: i64) -> i64 {
    t + i64::from(io.utc_offset())
}

fn minute_of_day(io: &dyn CgmIo, t: i64) -> i32 {
    let l = local_seconds(io, t);
    (((l % 86_400) + 86_400) % 86_400 / 60) as i32
}

fn local_day(io: &dyn CgmIo, t: i64) -> i64 {
    let l = local_seconds(io, t);
    if l >= 0 {
        l / 86_400
    } else {
        (l - 86_399) / 86_400
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum When {
    Breakfast,
    Lunch,
    Snack,
    Dinner,
    Late,
    Hypo,
}

struct Food {
    name: &'static str,
    when: When,
    lo: u8,
    hi: u8,
    absorb: u16,
    delay: u8,
}

const FOODS: [Food; 30] = [
    Food {
        name: "porridge with banana",
        when: When::Breakfast,
        lo: 45,
        hi: 60,
        absorb: 150,
        delay: 0,
    },
    Food {
        name: "toast and jam",
        when: When::Breakfast,
        lo: 30,
        hi: 45,
        absorb: 110,
        delay: 0,
    },
    Food {
        name: "cereal and milk",
        when: When::Breakfast,
        lo: 40,
        hi: 55,
        absorb: 120,
        delay: 0,
    },
    Food {
        name: "eggs on toast",
        when: When::Breakfast,
        lo: 20,
        hi: 30,
        absorb: 160,
        delay: 15,
    },
    Food {
        name: "yoghurt and granola",
        when: When::Breakfast,
        lo: 30,
        hi: 45,
        absorb: 140,
        delay: 0,
    },
    Food {
        name: "pancakes and syrup",
        when: When::Breakfast,
        lo: 55,
        hi: 75,
        absorb: 130,
        delay: 10,
    },
    Food {
        name: "sandwich",
        when: When::Lunch,
        lo: 40,
        hi: 55,
        absorb: 150,
        delay: 0,
    },
    Food {
        name: "sushi",
        when: When::Lunch,
        lo: 50,
        hi: 70,
        absorb: 130,
        delay: 0,
    },
    Food {
        name: "salad and a bread roll",
        when: When::Lunch,
        lo: 25,
        hi: 35,
        absorb: 150,
        delay: 10,
    },
    Food {
        name: "burrito",
        when: When::Lunch,
        lo: 60,
        hi: 80,
        absorb: 200,
        delay: 30,
    },
    Food {
        name: "soup and bread",
        when: When::Lunch,
        lo: 35,
        hi: 50,
        absorb: 140,
        delay: 0,
    },
    Food {
        name: "burger and fries",
        when: When::Lunch,
        lo: 60,
        hi: 80,
        absorb: 240,
        delay: 40,
    },
    Food {
        name: "an apple",
        when: When::Snack,
        lo: 15,
        hi: 20,
        absorb: 90,
        delay: 0,
    },
    Food {
        name: "biscuits",
        when: When::Snack,
        lo: 20,
        hi: 30,
        absorb: 80,
        delay: 0,
    },
    Food {
        name: "a banana",
        when: When::Snack,
        lo: 20,
        hi: 27,
        absorb: 90,
        delay: 0,
    },
    Food {
        name: "crisps",
        when: When::Snack,
        lo: 15,
        hi: 20,
        absorb: 120,
        delay: 10,
    },
    Food {
        name: "a muesli bar",
        when: When::Snack,
        lo: 20,
        hi: 25,
        absorb: 100,
        delay: 0,
    },
    Food {
        name: "a latte and a muffin",
        when: When::Snack,
        lo: 35,
        hi: 50,
        absorb: 120,
        delay: 10,
    },
    Food {
        name: "pasta bolognese",
        when: When::Dinner,
        lo: 70,
        hi: 90,
        absorb: 210,
        delay: 20,
    },
    Food {
        name: "pizza",
        when: When::Dinner,
        lo: 70,
        hi: 100,
        absorb: 300,
        delay: 60,
    },
    Food {
        name: "curry and rice",
        when: When::Dinner,
        lo: 70,
        hi: 90,
        absorb: 240,
        delay: 30,
    },
    Food {
        name: "stir-fry with noodles",
        when: When::Dinner,
        lo: 55,
        hi: 75,
        absorb: 180,
        delay: 10,
    },
    Food {
        name: "steak and potatoes",
        when: When::Dinner,
        lo: 40,
        hi: 60,
        absorb: 220,
        delay: 30,
    },
    Food {
        name: "fish and chips",
        when: When::Dinner,
        lo: 70,
        hi: 90,
        absorb: 260,
        delay: 45,
    },
    Food {
        name: "roast chicken and vegetables",
        when: When::Dinner,
        lo: 30,
        hi: 45,
        absorb: 200,
        delay: 25,
    },
    Food {
        name: "ice cream",
        when: When::Late,
        lo: 20,
        hi: 30,
        absorb: 150,
        delay: 20,
    },
    Food {
        name: "toast",
        when: When::Late,
        lo: 15,
        hi: 25,
        absorb: 100,
        delay: 0,
    },
    Food {
        name: "hot chocolate",
        when: When::Late,
        lo: 20,
        hi: 25,
        absorb: 90,
        delay: 0,
    },
    Food {
        name: "glucose tablets",
        when: When::Hypo,
        lo: 15,
        hi: 16,
        absorb: 30,
        delay: 0,
    },
    Food {
        name: "orange juice",
        when: When::Hypo,
        lo: 15,
        hi: 20,
        absorb: 40,
        delay: 0,
    },
];

pub const N_FOODS: usize = FOODS.len();

pub fn cgm_food_name(food: u8) -> &'static str {
    FOODS.get(food as usize).map_or("a snack", |f| f.name)
}

fn pick(p: &mut CgmPerson, when: When) -> u8 {
    let mut list = [0u8; N_FOODS];
    let mut n = 0usize;
    for (i, f) in FOODS.iter().enumerate() {
        if f.when == when {
            list[n] = i as u8;
            n += 1;
        }
    }
    let idx = (rnd(p) as usize) % n;
    list[idx]
}

fn add_meal(c: &mut Cgm, t: i64, food: u8, grams: f32) {
    let p = &mut c.st.person;
    let mut slot = 0usize;
    for i in 0..CGM_MEALS {
        if p.meals[i].t < p.meals[slot].t {
            slot = i;
        }
    }
    let mut m = CgmMeal {
        t,
        grams: grams as u16,
        food,
        absorb: FOODS
            .get(food as usize)
            .map_or((120.0 + grams) as u16, |f| f.absorb),
        delay: FOODS.get(food as usize).map_or(0, |f| f.delay),
        bolus_t: 0,
        bolus: 0,
    };
    if let Some(f) = FOODS.get(food as usize) {
        if f.when == When::Hypo {
            p.meals[slot] = m;
            return;
        }
    }
    if c.st.insulin_source == CgmInsulin::SelfDosed as u8 && c.st.icr != 0 {
        let dose = grams / f32::from(c.st.icr) * between(p, 0.75, 1.25);
        m.bolus = (dose * 100.0) as u16;
        m.bolus_t = t + (between(p, -15.0, 20.0) * 60.0) as i64;
    }
    p.meals[slot] = m;
}

fn plan_day(c: &mut Cgm, io: &dyn CgmIo, day: i64) {
    let midnight = day * 86_400 - i64::from(io.utc_offset());
    let menu: [(When, f32, f32, f32); 6] = [
        (When::Breakfast, 7.25, 1.0, 0.9),
        (When::Snack, 10.5, 1.0, 0.3),
        (When::Lunch, 12.5, 1.0, 0.95),
        (When::Snack, 15.5, 1.5, 0.5),
        (When::Dinner, 18.75, 1.0, 1.0),
        (When::Late, 21.5, 1.0, 0.3),
    ];
    for (when, at, spread, chance) in menu {
        if uniform(&mut c.st.person) >= chance {
            continue;
        }
        let food = pick(&mut c.st.person, when);
        let hour = at + between(&mut c.st.person, -spread, spread);
        let grams = between(
            &mut c.st.person,
            f32::from(FOODS[food as usize].lo),
            f32::from(FOODS[food as usize].hi),
        );
        add_meal(c, midnight + (hour * 3600.0) as i64, food, grams);
    }
    if uniform(&mut c.st.person) < 0.35 {
        c.st.person.exercise_t = midnight + (between(&mut c.st.person, 16.0, 19.0) * 3600.0) as i64;
        c.st.person.exercise_min = between(&mut c.st.person, 30.0, 75.0) as u16;
    }
    c.st.person.planned_day = day;
}

fn add_insulin(p: &mut CgmPerson, hundredths: i32) {
    let v = i32::from(p.ins[0]).saturating_add(hundredths);
    p.ins[0] = v.clamp(0, 65_535) as u16;
}

fn step(c: &mut Cgm, io: &mut dyn CgmIo, minute: i64) {
    let t = minute * 60;
    let isf = if c.st.isf != 0 {
        f32::from(c.st.isf)
    } else {
        45.0
    };
    let icr = if c.st.icr != 0 {
        f32::from(c.st.icr)
    } else {
        10.0
    };
    let need = if c.st.basal_need != 0 {
        f32::from(c.st.basal_need)
    } else {
        80.0
    } / 100.0
        / 60.0;

    let day = local_day(io, t);
    if day != c.st.person.planned_day {
        plan_day(c, io, day);
    }

    let bucket = minute / 5;
    if c.st.person.ins_bucket == 0 || bucket - c.st.person.ins_bucket > CGM_INSULIN_BUCKETS as i64 {
        if c.st.person.ins_bucket != 0
            && bucket - c.st.person.ins_bucket > CGM_INSULIN_BUCKETS as i64
        {
            c.st.person.ins = [0u16; CGM_INSULIN_BUCKETS];
        }
        c.st.person.ins_bucket = bucket;
    }
    while c.st.person.ins_bucket < bucket {
        c.st.person.ins.copy_within(0..CGM_INSULIN_BUCKETS - 1, 1);
        c.st.person.ins[0] = 0;
        c.st.person.ins_bucket += 1;
    }

    if c.st.insulin_source == CgmInsulin::Pump as u8 {
        let total = io.pump_insulin();
        if total >= 0 {
            let p = &mut c.st.person;
            if p.pump_seen && total >= i64::from(p.pump_last) {
                add_insulin(p, (total - i64::from(p.pump_last)) as i32);
            }
            p.pump_last = total as u32;
            p.pump_seen = true;
        }
    } else {
        let p = &mut c.st.person;
        p.basal_milli += (need * 100_000.0) as i32;
        if p.basal_milli >= 1000 {
            let add = p.basal_milli / 1000;
            add_insulin(p, add);
            p.basal_milli %= 1000;
        }
        for i in 0..CGM_MEALS {
            if p.meals[i].bolus_t != 0 && t >= p.meals[i].bolus_t {
                let b = i32::from(p.meals[i].bolus);
                add_insulin(p, b);
                p.meals[i].bolus_t = 0;
            }
        }
        let g = p.g_milli as f32 / 1000.0;
        if g > 180.0 && t - p.correction_t > 150 * 60 && uniform(p) < 0.03 {
            let dose = (g - 110.0) / isf * between(p, 0.6, 1.0) * 100.0;
            add_insulin(p, dose as i32);
            p.correction_t = t;
        }
    }

    for i in 0..CGM_MEALS {
        let m = c.st.person.meals[i];
        if m.grams != 0 && m.t > t - 60 && m.t <= t {
            io.log(&format!(
                "the person eats {} ({} g of carbohydrate)",
                cgm_food_name(m.food),
                m.grams
            ));
        }
    }

    if (c.st.person.g_milli as f32 / 1000.0) < 70.0 && t - c.st.person.treated_t > 20 * 60 {
        let food = pick(&mut c.st.person, When::Hypo);
        let grams = between(
            &mut c.st.person,
            f32::from(FOODS[food as usize].lo),
            f32::from(FOODS[food as usize].hi),
        );
        add_meal(c, t, food, grams);
        c.st.person.treated_t = t;
        io.log(&format!(
            "low: the person treats it with {}",
            cgm_food_name(food)
        ));
    }

    let p = &mut c.st.person;
    let mut sens = 1.0f32;
    let mut burn = 0.0f32;
    if p.exercise_t != 0 && t >= p.exercise_t {
        let into = (t - p.exercise_t) / 60;
        if into < i64::from(p.exercise_min) {
            sens = 1.6;
            burn = 0.4;
        } else if into < i64::from(p.exercise_min) + 120 {
            sens = 1.25;
        }
    }

    let im = insulin_model();
    let mut acting = 0.0f32;
    for i in 0..CGM_INSULIN_BUCKETS {
        if p.ins[i] != 0 {
            let age = (minute - (p.ins_bucket - i as i64) * 5) as f32 + 2.5;
            acting += f32::from(p.ins[i]) / 100.0 * insulin_activity(&im, age);
        }
    }

    let mut carbs = 0.0f32;
    for i in 0..CGM_MEALS {
        let m = p.meals[i];
        if m.grams != 0 && t >= m.t {
            let age = (t - m.t) as f32 / 60.0 - f32::from(m.delay);
            if age < 3.0 * f32::from(m.absorb) {
                carbs += f32::from(m.grams) * curve(age, f32::from(m.absorb) / 4.0);
            }
        }
    }

    let mod_min = minute_of_day(io, t);
    let dawn = if (240..480).contains(&mod_min) {
        0.3 * (1.0 - libm::fabsf((mod_min - 360) as f32 / 120.0))
    } else {
        0.0
    };
    let liver = isf * need * (1.0 + dawn);

    let g_step = gauss(p);
    p.drift += (g_step * 15.0) as i32 - p.drift / 60;
    p.drift = p.drift.clamp(-600, 600);

    let mut g = p.g_milli as f32 / 1000.0;
    let mut dg = liver + isf / icr * carbs - isf * acting * sens - burn + p.drift as f32 / 1000.0;
    if g < 70.0 {
        dg += (70.0 - g) * 0.02;
    }
    g = (g + dg).clamp(25.0, 600.0);
    p.g_milli = (g * 1000.0) as i64;

    let n_step = gauss(p);
    p.noise = (p.noise as f32 * 0.9 + n_step * 900.0) as i32;
}

pub(crate) fn person_reset(c: &mut Cgm, now: i64) {
    let seed = c.st.person.rng;
    let mut p = CgmPerson {
        rng: if seed != 0 {
            seed
        } else {
            (now as u32).wrapping_mul(2_654_435_761).wrapping_add(1)
        },
        ..CgmPerson::default()
    };
    let g0 = if c.st.glucose != 0 { c.st.glucose } else { 120 };
    p.g_milli = i64::from(g0) * 1000;
    p.minute = now / 60;
    p.planned_day = i64::MIN;
    p.correction_t = now;
    c.st.person = p;
}

pub(crate) fn person_advance(c: &mut Cgm, io: &mut dyn CgmIo, now: i64) {
    let to = now / 60;
    if to - c.st.person.minute > 24 * 60 {
        c.st.person.minute = to - 24 * 60;
    }
    while c.st.person.minute < to {
        c.st.person.minute += 1;
        let m = c.st.person.minute;
        step(c, io, m);
    }
}

pub(crate) fn person_reading(c: &Cgm) -> u16 {
    let p = &c.st.person;
    let g = (p.g_milli + i64::from(p.noise) + 500) / 1000;
    g.clamp(40, 400) as u16
}

pub(crate) fn person_eat(c: &mut Cgm, now: i64, grams: u16) {
    add_meal(c, now, 0xff, f32::from(grams));
}

pub(crate) fn person_exercise(c: &mut Cgm, now: i64, minutes: u16) {
    c.st.person.exercise_t = now;
    c.st.person.exercise_min = minutes;
}

pub(crate) fn person_last_meal(c: &Cgm, now: i64) -> Option<(i64, u16, u8)> {
    let p = &c.st.person;
    let mut best: Option<(i64, u16, u8)> = None;
    for m in &p.meals {
        if m.grams != 0 && m.t <= now && best.is_none_or(|(bt, _, _)| m.t > bt) {
            best = Some((m.t, m.grams, m.food));
        }
    }
    best
}

pub(crate) fn person_next_meal(c: &Cgm, now: i64) -> Option<(i64, u16, u8)> {
    let p = &c.st.person;
    let mut best: Option<(i64, u16, u8)> = None;
    for m in &p.meals {
        if m.grams != 0 && m.t > now && best.is_none_or(|(bt, _, _)| m.t < bt) {
            best = Some((m.t, m.grams, m.food));
        }
    }
    best
}

pub(crate) fn person_insulin_acting(c: &Cgm) -> f32 {
    let p = &c.st.person;
    let im = insulin_model();
    let mut iob = 0.0f32;
    for i in 0..CGM_INSULIN_BUCKETS {
        if p.ins[i] != 0 {
            let age = (p.minute - (p.ins_bucket - i as i64) * 5) as f32 + 2.5;
            iob += f32::from(p.ins[i]) / 100.0 * insulin_remaining(&im, age);
        }
    }
    iob
}

pub(crate) fn person_insulin_basal(c: &Cgm) -> f32 {
    let im = insulin_model();
    let mut minutes = 0.0f32;
    for t in 0..(INSULIN_DIA as i32) {
        minutes += insulin_remaining(&im, t as f32 + 0.5);
    }
    let need = if c.st.basal_need != 0 {
        f32::from(c.st.basal_need)
    } else {
        80.0
    } / 100.0
        / 60.0;
    need * minutes
}
