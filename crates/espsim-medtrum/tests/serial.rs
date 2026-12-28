//! Host tests for Medtrum serial helpers, ported from `test_serial.c`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_medtrum::*;

#[test]
fn test_accepted_and_rejected() {
    let sn = serial_parse("4A12D828").unwrap();
    assert_eq!(serial_model(sn), "MD0201");
    assert!(serial_valid(sn));

    let sn = serial_parse("52DF1614").unwrap();
    assert_eq!(serial_model(sn), "MD8301");
    assert!(serial_valid(sn));

    let sn = serial_parse("4a12d828").unwrap();
    assert!(serial_valid(sn));

    let sn = serial_parse("28D8124A").unwrap();
    assert!(!serial_valid(sn));
    assert_eq!(serial_model(sn), "INVALID");

    let sn = serial_parse("1416DF52").unwrap();
    assert!(!serial_valid(sn));
}

#[test]
fn test_parse_rejects() {
    assert_eq!(serial_parse(""), None);
    assert_eq!(serial_parse("4A12D82"), None);
    assert_eq!(serial_parse("4A12D8280"), None);
    assert_eq!(serial_parse("4A12D82G"), None);
    assert_eq!(serial_parse("4A12 828"), None);
}

#[test]
fn test_advert_bytes() {
    let sn = serial_parse("4A12D828").unwrap();
    assert_eq!(serial_advert_bytes(sn), [0x28, 0xD8, 0x12, 0x4A]);
    let sn = serial_parse("52DF1614").unwrap();
    assert_eq!(serial_advert_bytes(sn), [0x14, 0x16, 0xDF, 0x52]);
    assert_eq!(serial_advert_bytes(serial_advert_bytes(sn)), sn);
}

#[test]
fn test_generate() {
    let cur200 = [0x4A, 0x12, 0xD8, 0x28];
    let cur300 = [0x52, 0xDF, 0x16, 0x14];

    for seed in 0u32..5 {
        let out = serial_generate(seed.wrapping_mul(2_654_435_761), cur200).unwrap();
        assert!(serial_valid(out));
        assert_eq!(serial_model(out), "MD0201");
        assert_ne!(out, cur200);
    }

    let out = serial_generate(7, cur300).unwrap();
    assert_eq!(serial_model(out), "MD8301");
    assert_ne!(out, cur300);

    let a = serial_generate(12_345, cur200).unwrap();
    let b = serial_generate(12_345, cur200).unwrap();
    assert_eq!(a, b);

    assert_eq!(serial_generate(1, [0x28, 0xD8, 0x12, 0x4A]), None);
}
