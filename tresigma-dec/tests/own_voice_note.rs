//! The 3DS must be able to play back the voice notes it sends (16 kHz MPEG-2 Layer III from tresigma-mp3).
#[test]
fn decodes_own_mp3_voice_note() {
    let pcm: Vec<i16> = (0..32000).map(|i| (8000.0 * (i as f32 * 0.0618).sin()) as i16).collect(); // 2 s, ~157 Hz... of a 16 kHz stream
    let mut e = tresigma_mp3::Mp3Enc::new(0).unwrap();
    let mut mp3 = vec![];
    e.encode(&pcm, &mut mp3);
    assert!(e.finish(&mut mp3));
    let mut d = tresigma_dec::Decoder::new(mp3, "mp3").unwrap();
    assert_eq!(d.rate(), 16000);
    let mut out = vec![];
    while d.next(&mut out).unwrap() {}
    assert!(out.len() >= 32000 && out.len() < 36000, "{}", out.len());
    assert!(out.iter().map(|s| s.unsigned_abs()).max().unwrap() > 4000);
}
