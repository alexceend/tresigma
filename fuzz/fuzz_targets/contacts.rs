#![no_main]
use libfuzzer_sys::fuzz_target;

// Contacts-sync blob (varint length | ContactDetails | avatar)*.
fuzz_target!(|d: &[u8]| {
    let (seen, named, list) = tresigma_core::engine::parse_contacts(d);
    assert!(seen <= 5000 && named == list.len() && list.iter().all(|(_, n)| n.chars().count() <= 60));
});
