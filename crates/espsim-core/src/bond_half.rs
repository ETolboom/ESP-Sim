//! Split bond-store helpers for the board's two BLE device halves (pump and CGM).
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

/// Marker bit in the stored address type byte for the CGM half's bonds.
pub const BOND_CGM_NS: u8 = 0x10;

/// Stored peer address (type byte may carry [`BOND_CGM_NS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BondAddr {
    pub addr_type: u8,
    pub val: [u8; 6],
}

/// Stored peer key, as far as its IRK goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BondIrk {
    pub addr: BondAddr,
    pub irk_present: bool,
    pub irk: [u8; 16],
}

/// Pick the distinct unmarked addresses belonging to the CGM half (`cgm = true`)
/// or the pump half (`cgm = false`). Writes at most `out.len()` entries and
/// returns the count written.
pub fn bond_half_pick(input: &[BondAddr], cgm: bool, out: &mut [BondAddr]) -> usize {
    let mut m = 0;
    for item in input {
        if m >= out.len() {
            break;
        }
        if ((item.addr_type & BOND_CGM_NS) != 0) != cgm {
            continue;
        }
        let unmarked = BondAddr {
            addr_type: item.addr_type & !BOND_CGM_NS,
            val: item.val,
        };
        if !out[..m].contains(&unmarked) {
            out[m] = unmarked;
            m += 1;
        }
    }
    m
}

/// Extract the CGM half's peers that provided an IRK, with [`BOND_CGM_NS`]
/// stripped so the controller resolving list accepts them at startup.
pub fn bond_cgm_irks(input: &[BondIrk], out: &mut [BondIrk]) -> usize {
    let mut m = 0;
    for item in input {
        if m >= out.len() {
            break;
        }
        if (item.addr.addr_type & BOND_CGM_NS) == 0 || !item.irk_present {
            continue;
        }
        out[m] = BondIrk {
            addr: BondAddr {
                addr_type: item.addr.addr_type & !BOND_CGM_NS,
                val: item.addr.val,
            },
            irk_present: item.irk_present,
            irk: item.irk,
        };
        m += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn addr(addr_type: u8, last: u8) -> BondAddr {
        BondAddr {
            addr_type,
            val: [last, 2, 3, 4, 5, 6],
        }
    }

    #[test]
    fn split_and_irks() {
        let store = [
            addr(0, 0x11),
            addr(BOND_CGM_NS, 0x11),
            addr(BOND_CGM_NS | 1, 0x22),
            addr(1, 0x33),
            addr(0, 0x11),
            addr(BOND_CGM_NS, 0x11),
            addr(BOND_CGM_NS | 1, 0x22),
            addr(1, 0x33),
        ];
        let mut out = [BondAddr::default(); 8];

        let m = bond_half_pick(&store, true, &mut out);
        assert_eq!(m, 2);
        assert_eq!(out[0], addr(0, 0x11));
        assert_eq!(out[1], addr(1, 0x22));

        let m = bond_half_pick(&store, false, &mut out);
        assert_eq!(m, 2);
        assert_eq!(out[0], addr(0, 0x11));
        assert_eq!(out[1], addr(1, 0x33));

        // Same address, different type: two distinct devices.
        let twins = [addr(BOND_CGM_NS, 0x44), addr(BOND_CGM_NS | 1, 0x44)];
        assert_eq!(bond_half_pick(&twins, true, &mut out), 2);
        assert_eq!(bond_half_pick(&twins, false, &mut out), 0);

        // Empty store and short output buffer.
        assert_eq!(bond_half_pick(&[], true, &mut out), 0);
        assert_eq!(bond_half_pick(&store, true, &mut out[..1]), 1);
        assert_eq!(out[0].val[0], 0x11);

        // CGM IRKs at startup.
        let mut irk1 = [0u8; 16];
        irk1[0] = 1;
        let mut irk2 = [0u8; 16];
        irk2[0] = 2;
        let mut irk4 = [0u8; 16];
        irk4[0] = 4;
        let keys = [
            BondIrk {
                addr: addr(0, 0x11),
                irk_present: true,
                irk: irk1,
            },
            BondIrk {
                addr: addr(BOND_CGM_NS | 1, 0x22),
                irk_present: true,
                irk: irk2,
            },
            BondIrk {
                addr: addr(BOND_CGM_NS, 0x33),
                irk_present: false,
                irk: [0; 16],
            },
            BondIrk {
                addr: addr(BOND_CGM_NS, 0x44),
                irk_present: true,
                irk: irk4,
            },
        ];
        let mut got = [BondIrk::default(); 4];
        let k = bond_cgm_irks(&keys, &mut got);
        assert_eq!(k, 2);
        assert_eq!(got[0].addr, addr(1, 0x22));
        assert_eq!(got[0].irk[0], 2);
        assert_eq!(got[1].addr, addr(0, 0x44));
        assert_eq!(got[1].irk[0], 4);
        assert_eq!(bond_cgm_irks(&keys, &mut got[..1]), 1);
        assert_eq!(bond_cgm_irks(&[], &mut got), 0);
    }
}
