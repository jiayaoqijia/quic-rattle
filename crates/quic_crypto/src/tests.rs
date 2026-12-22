use crate::vectors::{CLIENT_CRYPTO, CLIENT_PACKET, SERVER_PACKET};
use crate::*;

fn hex(text: &str) -> Vec<u8> {
    let clean: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    clean
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

const DCID: &str = "8394c8f03e515708";

// RFC 9001, appendix A.1.
#[test]
fn secrets_of_the_rfc() {
    let suite = Suite::Aes128Gcm;
    let secret = hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
    assert_eq!(
        expand_label(suite, &secret, b"quic key", 16),
        hex("1f369613dd76d5467730efcbe3b1a22d")
    );
    assert_eq!(
        expand_label(suite, &secret, b"quic iv", 12),
        hex("fa044b2f42a3fd3b46fb255c")
    );
    assert_eq!(
        expand_label(suite, &secret, b"quic hp", 16),
        hex("9f50449e04a0e810283a1e9933adedd2")
    );
    let server = hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b");
    assert_eq!(
        expand_label(suite, &server, b"quic key", 16),
        hex("cf3a5331653c364c88f0f379b6067e37")
    );
    assert_eq!(
        expand_label(suite, &server, b"quic hp", 16),
        hex("c206b8d9b9f0f37644430b490eeaa314")
    );
}

// RFC 9001, appendix A.2.
#[test]
fn the_client_initial_of_the_rfc() {
    let (client, _) = initial_keys(&hex(DCID)).unwrap();
    let mut bytes = hex("c300000001088394c8f03e5157080000449e00000002");
    let mut payload = hex(CLIENT_CRYPTO);
    payload.resize(1162, 0);
    bytes.extend_from_slice(&payload);
    let sample = hex("d1b1c98dd7689fb8ec11d242b123dc9b");
    assert_eq!(
        client.mask(&sample.try_into().unwrap()).to_vec(),
        hex("437b9aec36")
    );
    let sealed = client.seal(bytes, 18, 4, 2).unwrap();
    assert_eq!(sealed, hex(CLIENT_PACKET));

    let packet = client.unprotect(&sealed, 18).unwrap();
    assert_eq!(packet.first, 0xc3);
    assert_eq!(packet.number_length, 4);
    assert_eq!(packet.truncated, 2);
    assert_eq!(client.open(&packet, 2).unwrap(), payload);
    // Another packet number, or one changed byte, and it doesn't open.
    assert!(client.open(&packet, 3).is_none());
    let mut broken = sealed.clone();
    broken[500] ^= 1;
    let packet = client.unprotect(&broken, 18).unwrap();
    assert!(client.open(&packet, 2).is_none());
}

// RFC 9001, appendix A.3.
#[test]
fn the_server_initial_of_the_rfc() {
    let (client, server) = initial_keys(&hex(DCID)).unwrap();
    let mut bytes = hex("c1000000010008f067a5502a4262b50040750001");
    let payload = hex(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
         88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
         0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
         020304",
    );
    bytes.extend_from_slice(&payload);
    let sealed = server.seal(bytes, 18, 2, 1).unwrap();
    assert_eq!(sealed, hex(SERVER_PACKET));
    let packet = server.unprotect(&sealed, 18).unwrap();
    assert_eq!(packet.truncated, 1);
    assert_eq!(server.open(&packet, 1).unwrap(), payload);
    // The client's keys don't open it.
    let packet = client.unprotect(&sealed, 18).unwrap();
    assert!(client.open(&packet, packet.truncated).is_none());
}

// RFC 9001, appendix A.4.
#[test]
fn the_retry_of_the_rfc() {
    let body = hex("ff000000010008f067a5502a4262b5746f6b656e");
    assert_eq!(
        retry_tag(&hex(DCID), &body).to_vec(),
        hex("04a265ba2eff4d829058fb3f0f2496ba")
    );
}

// RFC 9001, appendix A.5.
#[test]
fn the_chacha20_packet_of_the_rfc() {
    let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let suite = Suite::ChaCha20;
    assert_eq!(
        expand_label(suite, &secret, b"quic ku", 32),
        hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
    );
    let keys = Keys::new(suite, &secret).unwrap();
    let mut bytes = hex("4200bff4");
    bytes.push(0x01);
    let sealed = keys.seal(bytes, 1, 3, 654_360_564).unwrap();
    assert_eq!(sealed, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
    let packet = keys.unprotect(&sealed, 1).unwrap();
    assert_eq!(packet.truncated, 49140);
    assert_eq!(keys.open(&packet, 654_360_564).unwrap(), vec![0x01]);
    // After a key update the header key stays, and the packet key changes.
    let next = keys.next().unwrap();
    let again = next.unprotect(&sealed, 1).unwrap();
    assert_eq!(again.truncated, 49140);
    assert!(next.open(&again, 654_360_564).is_none());
}

#[test]
fn aes_256_goes_back_and_forth() {
    let keys = Keys::new(Suite::Aes256Gcm, &[7; 48]).unwrap();
    let mut bytes = vec![0x41, 1, 2, 3, 4, 5, 6, 7, 8, 0, 9];
    bytes.extend_from_slice(b"some frames");
    let sealed = keys.seal(bytes.clone(), 9, 2, 9).unwrap();
    let packet = keys.unprotect(&sealed, 9).unwrap();
    assert_eq!(packet.bytes[..11], bytes[..11]);
    assert_eq!(keys.open(&packet, 9).unwrap(), b"some frames");
    // Too short a payload for a sample.
    assert!(keys.seal(vec![0x40, 0, 1], 1, 1, 0).is_none());
    assert!(keys.unprotect(&[0x40, 1, 2, 3], 1).is_none());
}

#[test]
fn tokens() {
    let token = reset_token(&[1; 32], &[2; 8]);
    assert_eq!(token, reset_token(&[1; 32], &[2; 8]));
    assert_ne!(token, reset_token(&[1; 32], &[3; 8]));
    assert!(same(&token, &token));
    assert!(!same(&token, &token[1..]));
}
