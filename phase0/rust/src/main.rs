use ctru::prelude::*;
use futures_util::FutureExt;
use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::{Rng, TryRngCore as _};
use std::time::{Instant, SystemTime};

type R = Result<(), Box<dyn std::error::Error>>;

fn sync<T>(f: impl std::future::Future<Output = T>) -> T { f.now_or_never().expect("sync") }

fn selftest() -> R {
    let mut rng = OsRng.unwrap_err();
    let t = Instant::now();
    let mk = |rng: &mut rand_core::UnwrapErr<OsRng>| -> Result<InMemSignalProtocolStore, Box<dyn std::error::Error>> {
        Ok(InMemSignalProtocolStore::new(IdentityKeyPair::generate(rng), rng.random::<u8>() as u32)?)
    };
    let mut alice = mk(&mut rng)?;
    let mut bob = mk(&mut rng)?;
    println!("identities {:?}", t.elapsed());

    // Bob prekeys: one-time EC, signed EC, Kyber1024
    let t = Instant::now();
    let ikp = sync(bob.get_identity_key_pair())?;
    let pre = KeyPair::generate(&mut rng);
    sync(bob.save_pre_key(1.into(), &PreKeyRecord::new(1.into(), &pre)))?;
    let spk = KeyPair::generate(&mut rng);
    let sig = ikp.private_key().calculate_signature(&spk.public_key.serialize(), &mut rng)?;
    let spkr = SignedPreKeyRecord::new(2.into(), Timestamp::from_epoch_millis(42), &spk, &sig);
    sync(bob.save_signed_pre_key(2.into(), &spkr))?;
    let kk = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let ksig = ikp.private_key().calculate_signature(&kk.public_key.serialize(), &mut rng)?;
    let kr = KyberPreKeyRecord::new(3.into(), Timestamp::from_epoch_millis(43), &kk, &ksig);
    sync(bob.save_kyber_pre_key(3.into(), &kr))?;
    println!("prekeys (incl kyber1024 keygen) {:?}", t.elapsed());

    let bob_dev = DeviceId::new(1).unwrap();
    let a_addr = ProtocolAddress::new("alice".to_owned(), DeviceId::new(1).unwrap());
    let b_addr = ProtocolAddress::new("bob".to_owned(), bob_dev);
    let bundle = PreKeyBundle::new(
        sync(bob.get_local_registration_id())?, bob_dev,
        Some((1.into(), pre.public_key)),
        2.into(), spk.public_key, sig.to_vec(),
        3.into(), kk.public_key.clone(), ksig.to_vec(),
        *ikp.identity_key(),
    )?;

    let t = Instant::now();
    sync(initiate_session(&b_addr, &a_addr, &mut alice.session_store, &mut alice.identity_store, &bundle, SystemTime::now(), &mut rng))?;
    println!("PQXDH initiate {:?}", t.elapsed());

    let t = Instant::now();
    let ct = sync(message_encrypt(b"hello from 3DS", &b_addr, &a_addr, &mut alice.session_store, &mut alice.identity_store, SystemTime::now(), &mut rng))?;
    println!("encrypt {:?} type {:?}", t.elapsed(), ct.message_type());
    let wire = CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(ct.serialize())?);
    let t = Instant::now();
    let pt = sync(message_decrypt(&wire, &a_addr, &b_addr, &mut bob.session_store, &mut bob.identity_store,
        &mut bob.pre_key_store, &bob.signed_pre_key_store, &mut bob.kyber_pre_key_store, &mut rng))?;
    println!("decrypt {:?}", t.elapsed());
    if pt != b"hello from 3DS" { return Err("plaintext mismatch".into()); }

    let r = sync(message_encrypt(b"reply", &a_addr, &b_addr, &mut bob.session_store, &mut bob.identity_store, SystemTime::now(), &mut rng))?;
    let pt2 = sync(message_decrypt(&r, &b_addr, &a_addr, &mut alice.session_store, &mut alice.identity_store,
        &mut alice.pre_key_store, &alice.signed_pre_key_store, &mut alice.kyber_pre_key_store, &mut rng))?;
    if pt2 != b"reply" { return Err("reply mismatch".into()); }
    Ok(())
}

fn main() {
    let apt = Apt::new().unwrap();
    let gfx = Gfx::new().unwrap();
    let mut hid = Hid::new().unwrap();
    let _c = Console::new(gfx.top_screen.borrow_mut());
    let h = std::thread::Builder::new().stack_size(4 << 20).spawn(|| selftest().map_err(|e| e.to_string()));
    match h.map(|h| h.join()) {
        Ok(Ok(Ok(()))) => println!("PASS"),
        Ok(Ok(Err(e))) => println!("FAIL: {e}"),
        Ok(Err(_)) => println!("FAIL: panic"),
        Err(e) => println!("FAIL spawn: {e}"),
    }
    while apt.main_loop() { hid.scan_input(); if hid.keys_down().contains(KeyPad::START) { break; } }
}
