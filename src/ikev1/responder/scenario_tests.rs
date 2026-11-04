//! The responder after its answer, as the readers of an enabled exchange table and its caller drive it: a gateway
//! Quick Mode held, released, proven, abandoned, cancelled, parked, deferred; copies of its message 1 and its message
//! 3 read by a serving turn; the resends of message 2. The gateway is the real gateway-side code
//! ([`QuickInitiator`] on the gateway's [`Phase1State`]); no socket, no thread, no sleep: a scripted socket and the
//! table's [`TestClock`].

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::cache::{
    DeferReason, EndReason, IllegalTransition, Outcome, PendingResponder, Proof, ResponderEvents, ResponderId, ResponderState, Transition, ANSWERED_FOR, ANSWER_SPACING,
    DEFER_MAX, ENDS_REMEMBERED, LAST_BLOCK_COVERED_MIN, PARKED_FOR, PEER_QM_HOLD_MAX, RESP_RETAIN,
};
use super::tests::{accepted, gateways_v6, kept, msgid_of, offered_spi, on_the_wire, ours_v6, pair, plain, refused, v6, Counting, Qm1, Tunnel, ANY_V4, GATEWAYS_V4, GCM, OURS_V4};
use super::*;
use crate::entropy::SeedEntropy;
use crate::ikev1::exchange::{self as table, Attribution, Classified, ErrorNotice, ExchangeTable, Ignored, Message3, PeerSpi, ResponderDrop, REFUSAL_RESEND_SPACING};
use crate::ikev1::informational::{self, TurnReport};
use crate::ikev1::msgid::{AtDeadline, MidKind, MidState, ACCEPT_SPACING, MID_CAP, NI_KEPT, RECONSIDER_GAP};
use crate::ikev1::phase1::TestClock;
use crate::ikev1::quick::QuickInitiator;
use crate::ikev1::rtt::RoundTrips;
use crate::ikev2::natt::unwrap_ike_4500;

use ChildFamily::{Ipv6, Primary};
use ResponderState::{Answered, Held, Parked};

const GATEWAY: &str = "192.0.2.1:500";

fn gateway() -> SocketAddr {
    GATEWAY.parse().unwrap()
}

/// An `IkeSocket` that hands out the datagrams it was given, then times out, and keeps what was sent to it -- or
/// refuses every send.
#[derive(Default)]
struct Wire {
    incoming: RefCell<VecDeque<Vec<u8>>>,
    sent: RefCell<Vec<(Vec<u8>, SocketAddr)>>,
    refuses: Cell<bool>,
}

impl Wire {
    fn carrying(datagrams: &[Vec<u8>]) -> Self {
        Self { incoming: RefCell::new(datagrams.iter().cloned().collect()), ..Self::default() }
    }

    fn refusing() -> Self {
        Self { refuses: Cell::new(true), ..Self::default() }
    }

    /// What was sent, as ISAKMP messages: on a floated tunnel each must carry the non-ESP marker and go to port
    /// 4500, and the marker is taken off.
    fn messages(&self, floated: bool) -> Vec<Vec<u8>> {
        self.sent
            .borrow()
            .iter()
            .map(|(datagram, dest)| {
                if floated {
                    assert_eq!(dest.port(), crate::natt_port(), "a floated tunnel sends on 4500");
                    unwrap_ike_4500(datagram).expect("the non-ESP marker").to_vec()
                } else {
                    datagram.clone()
                }
            })
            .collect()
    }
}

impl IkeSocket for Wire {
    fn send_to(&self, buf: &[u8], dest: SocketAddr) -> io::Result<usize> {
        if self.refuses.get() {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        self.sent.borrow_mut().push((buf.to_vec(), dest));
        Ok(buf.len())
    }
    fn set_read_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let Some(datagram) = self.incoming.borrow_mut().pop_front() else { return Err(io::ErrorKind::WouldBlock.into()) };
        buf[..datagram.len()].copy_from_slice(&datagram);
        Ok((datagram.len(), gateway()))
    }
}

/// An `IkeSocket` whose every send first runs `before` -- the clock moving on, a reader at work meanwhile -- and then
/// goes, kept in `sent`, or fails.
struct Stalled<'a> {
    before: Box<dyn Fn() + 'a>,
    fails: bool,
    sent: RefCell<Vec<Vec<u8>>>,
}

impl<'a> Stalled<'a> {
    fn new(fails: bool, before: impl Fn() + 'a) -> Self {
        Self { before: Box::new(before), fails, sent: RefCell::default() }
    }
}

impl IkeSocket for Stalled<'_> {
    fn send_to(&self, buf: &[u8], _dest: SocketAddr) -> io::Result<usize> {
        (self.before)();
        if self.fails {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        self.sent.borrow_mut().push(buf.to_vec());
        Ok(buf.len())
    }
    fn set_read_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

/// Entropy that no reader may draw from: what reads a copy of a message 1 or a message 3 derives nothing anew.
struct NoDraws;

impl Entropy for NoDraws {
    fn fill(&mut self, _out: &mut [u8]) {
        panic!("a reader drew from the entropy: something was derived anew");
    }
}

/// A client with its exchange table on, configured for both families (both answerable), its gateway, and the clock.
struct World {
    client: Phase1State,
    gw: Phase1State,
    clock: TestClock,
    tunnel: Tunnel,
    seed: Cell<u64>,
}

impl World {
    fn new(floated: bool) -> Self {
        let (client, gw, clock) = pair(floated);
        Self { client, gw, clock, tunnel: Tunnel::of(vec![plain(), v6(GCM, None)]), seed: Cell::new(0xC5B0) }
    }

    fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// The gateway's rekey of the family's SA, built by the gateway-side initiator (AES-GCM, no PFS, 3600 s).
    fn rekey(&self, family: ChildFamily, seed: u64) -> (Vec<u8>, QuickInitiator) {
        let mut e = SeedEntropy::new(seed);
        match family {
            Primary => quick::initiate_quick_with_pfs(&self.gw, &mut e, GCM, GATEWAYS_V4, OURS_V4, None, 3600),
            Ipv6 => quick::initiate_quick_ipv6(&self.gw, &mut e, GCM, gateways_v6(), ours_v6(), None, 3600),
        }
        .unwrap()
    }

    /// The gateway's rekey of the IPv4 SA, field by field ([`Qm1`]), with `padding` octets of padding, fewer than a
    /// cipher block: its nonce made as many octets longer than the 16 drawn from `seed` as that takes, 15 at most
    /// (RFC 2409 §5: 8 to 256 octets).
    fn rekey_padded(&self, padding: usize, seed: u64) -> Vec<u8> {
        let block = self.gw.enc_block;
        assert!(padding < block, "{padding} octets of padding, a block or more");
        let mut qm1 = Qm1::rekeying_on(self.client.floated, &plain(), seed);
        let longer = (padding_of(&self.gw, &qm1.message(&self.gw)) + block - padding) % block;
        qm1.ni.resize(qm1.ni.len() + longer, 0x4E);
        let message = qm1.message(&self.gw);
        assert_eq!(padding_of(&self.gw, &message), padding);
        message
    }

    /// The gateway-side initiator of `qm1` as the gateway sent it (no PFS): a fresh one for each message 2 tried.
    fn initiator(&self, qm1: &[u8]) -> QuickInitiator {
        QuickInitiator::of_message_1(&self.gw, qm1, GCM, None)
    }

    fn read(&self, message: &[u8]) -> Classified {
        table::classify(&self.client, &on_the_wire(&self.client, message), None)
    }

    fn answer(&self, quick: &PeerQuick) -> QuickVerdict {
        let seed = self.seed.get();
        self.seed.set(seed + 1);
        answer_quick(&self.client, &mut SeedEntropy::new(seed), &self.tunnel.expect(self.clock.now()), quick)
    }

    /// `message` read as the readers read it, its entry taken from the inbox (the only one), and answered.
    fn offer(&self, message: &[u8]) -> QuickVerdict {
        let msgid = msgid_of(message);
        assert_eq!(self.read(message), Classified::PeerQuick { msgid }, "the readers keep it");
        let [quick] = <[PeerQuick; 1]>::try_from(self.client.take_peer_quick_modes()).expect("one entry");
        self.answer(&quick)
    }

    fn hold(&self, message: &[u8]) -> Box<HeldQuick> {
        accepted(self.offer(message))
    }

    fn release(&self, held: Box<HeldQuick>) -> (AnsweredQuick, Vec<u8>) {
        let wire = Wire::default();
        let answered = (*held).release(&wire, &self.client, gateway(), self.clock.now()).expect("released");
        let [sent] = <[Vec<u8>; 1]>::try_from(wire.messages(self.client.floated)).expect("one message 2");
        (answered, sent)
    }

    /// One serving turn over `messages` (as datagrams of this tunnel): what it reported and sent. Nothing a turn reads
    /// here may draw from the entropy.
    fn serve(&self, messages: &[&[u8]]) -> (TurnReport, Vec<Vec<u8>>) {
        let wire = Wire::carrying(&messages.iter().map(|m| on_the_wire(&self.client, m)).collect::<Vec<_>>());
        let report = informational::serve_turn(&wire, &self.client, &mut NoDraws, gateway(), 8, Duration::from_millis(20)).unwrap();
        (report, wire.messages(self.client.floated))
    }

    /// The ledger's state of `msgid` now (swept first: a record reads as the last call told the time left it).
    fn state(&self, msgid: u32) -> Option<MidState> {
        self.client.exchanges.sweep(self.clock.now());
        self.client.exchanges.id_record(msgid).map(|record| record.state)
    }

    /// The ledger made to forget every record not in progress, ours first: as many Informationals of the gateway's
    /// as it holds records, at the clock's time, under even ids (every Quick Mode here has an odd one).
    fn crowd_out_the_ledger(&self) {
        let now = self.clock.now();
        for n in 1..=MID_CAP as u32 {
            self.client.exchanges.record_authenticated(2 * n, MidKind::Informational, [7; 32], now, now);
        }
    }
}

/// `message` with one more cipher block of `fill` after its last: the same authenticated content (the payload chain
/// ends before it), another last cipher block -- one anybody on the path can append, the header's length raised.
fn appended(message: &[u8], fill: u8) -> Vec<u8> {
    let mut longer = message.to_vec();
    longer.extend_from_slice(&[fill; 16]);
    let length = longer.len() as u32;
    longer[24..28].copy_from_slice(&length.to_be_bytes());
    longer
}

/// The octets of padding of `message`, a message 1 of the gateway's (`gw`): what its body holds after the payload chain.
fn padding_of(gw: &Phase1State, message: &[u8]) -> usize {
    let iv0 = crypto1::phase2_iv(gw.prf, &gw.phase1_iv, msgid_of(message), gw.enc_block);
    let (_header, payloads, _next) = phase2::decrypt_payloads(message, &gw.enc_key, gw.enc_block, &iv0).unwrap();
    phase2::padding_len(message, &payloads)
}

/// `message`, a message 1 of the gateway's (`gw`), encrypted again by the gateway with its padding made of `fill`
/// octets: the same length and authenticated content, another last cipher block -- what a gateway that pads each copy
/// anew would send, and what a last block put in place of the gateway's that decrypts to the octets of the chain it
/// carries is too. Its padding is one octet at least and shorter than a block, as the gateway-side code pads.
fn repadded(gw: &Phase1State, message: &[u8], fill: u8) -> Vec<u8> {
    let iv0 = crypto1::phase2_iv(gw.prf, &gw.phase1_iv, msgid_of(message), gw.enc_block);
    let padding = padding_of(gw, message);
    assert!((1..gw.enc_block).contains(&padding), "a message 1 padded with {padding} octets");
    let mut plaintext = crypto1::cbc_decrypt(gw.enc_block, &gw.enc_key, &iv0, &message[IsakmpHeader::LEN..]).unwrap();
    let chain = plaintext.len() - padding;
    plaintext[chain..].fill(fill);
    let mut copy = message[..IsakmpHeader::LEN].to_vec();
    copy.extend(crypto1::cbc_encrypt(gw.enc_block, &gw.enc_key, &iv0, &plaintext).unwrap());
    copy
}

/// The payload chain of `qm2` decrypted under `iv`.
fn decrypted(st: &Phase1State, qm2: &[u8], iv: &[u8]) -> Vec<Payload> {
    phase2::decrypt_payloads(qm2, &st.enc_key, st.enc_block, iv).unwrap().1
}

/// The last cipher block of `message`.
fn last_block(message: &[u8]) -> Vec<u8> {
    crypto1::next_iv(&message[IsakmpHeader::LEN..], crypto1::AES_BLOCK)
}

/// A message 3 of the gateway's under `msgid` with the HASH `hash`, encrypted under `iv`, the header flags `flags`
/// besides ENCRYPTION.
fn message_3(gw: &Phase1State, msgid: u32, hash: Vec<u8>, iv: &[u8], flags: u8) -> Vec<u8> {
    let mut header = quick::qm_header(gw.cky_i, gw.cky_r, msgid);
    header.flags = flags;
    phase2::encrypt_payloads(header, &gw.enc_key, gw.enc_block, iv, &[(payload::HASH, hash)]).unwrap().0
}

/// An authenticated Informational of the gateway's under `msgid` carrying `payloads` (RFC 2409 §5.7).
fn gateway_informational(gw: &Phase1State, msgid: u32, payloads: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let header = IsakmpHeader {
        init_cookie: gw.cky_i,
        resp_cookie: gw.cky_r,
        next_payload: payload::NONE,
        version: IsakmpHeader::VERSION_1_0,
        exchange_type: exchange::INFORMATIONAL,
        flags: 0,
        message_id: msgid,
        length: 0,
    };
    let iv0 = crypto1::phase2_iv(gw.prf, &gw.phase1_iv, msgid, gw.enc_block);
    phase2::build_encrypted(header, gw.prf, &gw.skeyid_a, &gw.enc_key, gw.enc_block, &iv0, payloads).unwrap().0
}

fn no_events(msgid: u32) -> ResponderEvents {
    ResponderEvents { msgid, ..ResponderEvents::default() }
}

// ---- Held, released, proven ----

/// Held, released, proven by its message 3, on a plain and on a floated tunnel: the exchange is held -- in progress in
/// the ledger until the hold bound, parked at it --, message 2 leaves exactly as held, answered -- in progress until
/// [`ANSWERED_FOR`] --, the gateway's initiator takes it, and its message 3, read by a serving turn, is recorded once
/// for the caller without a change of state; a copy of it is nothing new; the caller proves the exchange, and a
/// message 3 read after that is ignored.
#[test]
fn a_held_answer_released_and_its_message_3_read_are_recorded_for_the_caller_to_prove() {
    for floated in [false, true] {
        let w = World::new(floated);
        let (qm1, qi) = w.rekey(Primary, 0xB100);
        let held = w.hold(&qm1);
        let (id, msgid, qm2, inbound_spi) = (held.id(), held.msgid(), held.qm2().to_vec(), held.local_spi());
        let t_hold = w.clock.now();
        assert_eq!(w.client.responder_pending(Primary), Some(PendingResponder { id, msgid, state: Held, inbound_spi }), "floated {floated}");
        let record = w.client.exchanges.id_record(msgid).unwrap();
        assert_eq!(
            (record.state, record.at_deadline),
            (MidState::Active { deadline: t_hold + PEER_QM_HOLD_MAX }, AtDeadline::Park { until: t_hold + PEER_QM_HOLD_MAX + PARKED_FOR })
        );
        let (report, sent) = w.serve(&[&qm1]);
        assert_eq!((report.datagrams_read, sent.len()), (1, 0), "floated {floated}: a copy while held gets nothing");
        assert_eq!(w.read(&qm1), Classified::Ignored(Ignored::Responder(ResponderDrop::CopyWhileHeld)));
        w.advance(Duration::from_millis(90));
        let (_answered, sent) = w.release(held);
        assert_eq!(sent, qm2, "floated {floated}: message 2 exactly as held");
        let t_answer = w.clock.now();
        assert_eq!(w.client.responder_state(msgid), Some(Answered));
        let record = w.client.exchanges.id_record(msgid).unwrap();
        assert_eq!((record.state, record.at_deadline), (MidState::Active { deadline: t_answer + ANSWERED_FOR }, AtDeadline::Done));
        let (qm3, ..) = qi.complete_with_lifetime(&sent).expect("the gateway takes message 2");
        let (report, sent) = w.serve(&[&qm3]);
        assert_eq!((report.datagrams_read, report.answered_again, sent.len()), (1, 0, 0), "floated {floated}");
        assert_eq!(w.client.take_responder_events(Primary), Some(ResponderEvents { qm3_seen: true, ..no_events(msgid) }));
        assert_eq!(w.client.responder_state(msgid), Some(Answered), "a fact, not a change of state");
        assert_eq!(w.read(&qm3), Classified::Message3 { msgid, read: Message3::Again });
        assert_eq!(w.client.take_responder_events(Primary), Some(no_events(msgid)), "nothing new");
        assert_eq!(w.client.conclude_responder(id, Outcome::Proven(Proof::Qm3)), Ok(ResponderState::Proven(Proof::Qm3)));
        assert_eq!(w.state(msgid), Some(MidState::Done));
        assert_eq!(w.client.responder_pending(Primary), None);
        assert_eq!(w.client.take_responder_events(Primary), None);
        assert_eq!(w.read(&qm3), Classified::Message3 { msgid, read: Message3::AfterProof });
        assert_eq!(w.client.exchanges.responder_counters().qm3, 3);
    }
}

/// Message 2 lost: the gateway sends its message 1 again, bit for bit, and gets the message 2 held, byte for byte --
/// the same SPI, nonce and keys, nothing drawn -- at most once per 200 ms, whatever sent message 2 last; the
/// gateway's initiator takes it.
#[test]
fn a_copy_of_message_1_after_message_2_was_lost_gets_the_message_2_held_byte_for_byte() {
    for floated in [false, true] {
        let w = World::new(floated);
        let (qm1, qi) = w.rekey(Primary, 0xB200);
        let held = w.hold(&qm1);
        let (msgid, qm2) = (held.msgid(), held.qm2().to_vec());
        let (_answered, _lost) = w.release(held);
        w.advance(ANSWER_SPACING - Duration::from_millis(1));
        let (report, sent) = w.serve(&[&qm1]);
        assert_eq!((report.answered_again, sent.len()), (0, 0), "floated {floated}: within 200 ms of the release");
        w.advance(Duration::from_millis(1));
        let (report, sent) = w.serve(&[&qm1, &qm1]);
        assert_eq!((report.datagrams_read, report.answered_again), (2, 1), "floated {floated}: one answer for two copies");
        assert_eq!(sent, [qm2.as_slice()], "floated {floated}: the message 2 held, byte for byte");
        w.advance(ANSWER_SPACING);
        assert_eq!(w.serve(&[&qm1]).1, [qm2.as_slice()], "floated {floated}: and again 200 ms later");
        w.advance(ANSWER_SPACING);
        // The liveness checks are readers too.
        let wire = Wire::carrying(&[on_the_wire(&w.client, &qm1)]);
        let liveness = informational::peek(&wire, &w.client, &mut NoDraws, gateway(), Duration::from_millis(5), 0x1111_0001, None).unwrap();
        assert_eq!(liveness, informational::Liveness::Alive);
        assert_eq!(wire.messages(floated), [qm2.as_slice()], "floated {floated}: peek answers it too");
        let counters = w.client.exchanges.responder_counters();
        assert_eq!((counters.answered_again, counters.copies_unanswered), (3, 2));
        qi.complete_with_lifetime(&qm2).expect("the gateway takes it");
        assert_eq!(w.client.responder_state(msgid), Some(Answered));
    }
}

/// A copy of message 1 under another last cipher block -- the same content and length, its padding other octets, as a
/// gateway that pads each copy anew would send it, here with as much padding as still leaves
/// [`LAST_BLOCK_COVERED_MIN`] octets of the payload chain in its last block -- gets the same plaintext encrypted under
/// its own last block (the same SPI, nonce and identities, nothing drawn), which that copy's initiator takes and the
/// first one's does not; the message 3 that answers either encryption authenticates and is recorded. A copy under a
/// third last block is not answered, nor is one with a block appended; each of the two copies gets its own encryption
/// again, byte for byte, at most once per 200 ms.
#[test]
fn a_copy_under_another_last_block_is_answered_under_its_own_and_message_3_is_checked_against_both() {
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB300);
    let anew = repadded(&w.gw, &genuine, 0xA5);
    assert_eq!(anew.len(), genuine.len());
    assert_ne!(last_block(&anew), last_block(&genuine), "another last block");
    let held = w.hold(&genuine);
    let msgid = held.msgid();
    let (_answered, first) = w.release(held);
    w.advance(ANSWER_SPACING);
    let (_, sent) = w.serve(&[&anew]);
    let [second] = <[Vec<u8>; 1]>::try_from(sent).expect("answered");
    assert_ne!(second, first);
    assert_eq!(decrypted(&w.gw, &second, &last_block(&anew)), decrypted(&w.gw, &first, &last_block(&genuine)), "the same message 2 under another IV");
    assert!(w.initiator(&genuine).complete_with_lifetime(&second).is_err(), "encrypted under the other copy's block");
    let (qm3_second, ..) = w.initiator(&anew).complete_with_lifetime(&second).expect("the other copy's initiator takes the second encryption");
    let (qm3_first, ..) = w.initiator(&genuine).complete_with_lifetime(&first).expect("the first copy's takes the first");
    assert_ne!(qm3_second, qm3_first);
    assert_eq!(w.read(&qm3_second), Classified::Message3 { msgid, read: Message3::First }, "checked against the second encryption");
    assert_eq!(w.read(&qm3_first), Classified::Message3 { msgid, read: Message3::Again }, "and against the first");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.read(&repadded(&w.gw, &genuine, 0x5A)), Classified::Ignored(Ignored::Responder(ResponderDrop::CopyNoRoom)), "a third last block");
    assert_eq!(w.read(&appended(&genuine, 0x5A)), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "a block appended");
    assert_eq!(w.serve(&[&genuine]).1, [first.as_slice()]);
    assert_eq!(w.serve(&[&anew]).1, Vec::<Vec<u8>>::new(), "within 200 ms");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.serve(&[&anew]).1, [second], "the second encryption, kept too");
}

/// A copy of message 1 under another last cipher block gets an encryption of message 2 of its own only when that
/// block carries [`LAST_BLOCK_COVERED_MIN`] (4) octets of the payload chain or more -- with padding of 1 octet up to a
/// cipher block less 4, re-padded by the gateway (or a last block put in place of the gateway's that decrypts to those
/// octets, which reads the same) --; with 3, 2 or 1 such octets, or none -- a block appended, the header's length
/// raised --, it is another message, on a plain and on a floated tunnel, however many come. Answered, its encryption
/// is what the next copy within 200 ms waits for and what the resend sends, which that copy's initiator reads; dropped,
/// nothing is sent for it and it moves neither the spacing of the answers -- the gateway's own copy right after it gets
/// message 2 at once, the encryption the release sent -- nor the encryption a resend sends: with that message 2 lost,
/// the resend is still the release's, which the gateway reads.
#[test]
fn a_copy_under_another_last_block_gets_its_own_message_2_only_with_four_octets_of_the_chain_in_that_block() {
    #[derive(Clone, Copy, Debug)]
    enum Gets {
        ItsOwn,
        Nothing,
    }
    type Make = fn(&Phase1State, &[u8], u8) -> Vec<u8>;
    let ms = Duration::from_millis;
    let (block, min) = (crypto1::AES_BLOCK, LAST_BLOCK_COVERED_MIN);
    let anew: Make = repadded;
    let longer: Make = |_gw, message, fill| appended(message, fill);
    let rows: [(&str, usize, Make, bool, Gets); 10] = [
        ("re-padded, 1 octet of padding", 1, anew, false, Gets::ItsOwn),
        ("re-padded, 4 octets of the chain in the last block", block - min, anew, false, Gets::ItsOwn),
        ("re-padded, 4 octets of the chain in the last block, floated", block - min, anew, true, Gets::ItsOwn),
        ("re-padded, 3 octets of the chain in the last block", block - min + 1, anew, false, Gets::Nothing),
        ("re-padded, 2 octets of the chain in the last block", block - 2, anew, false, Gets::Nothing),
        ("re-padded, 1 octet of the chain in the last block", block - 1, anew, false, Gets::Nothing),
        ("re-padded, 1 octet of the chain in the last block, floated", block - 1, anew, true, Gets::Nothing),
        ("a block appended to a message with no padding: a whole block of it", 0, longer, false, Gets::Nothing),
        ("a block appended to a message with 4 octets of the chain in its last block", block - min, longer, false, Gets::Nothing),
        ("a block appended, floated", block - min, longer, true, Gets::Nothing),
    ];
    for (row, (what, padding, make, floated, gets)) in rows.into_iter().enumerate() {
        let seed = 0xB310 + 2 * row as u64;
        let w = World::new(floated);
        assert_eq!(w.gw.enc_block, block);
        let genuine = w.rekey_padded(padding, seed);
        let (_answered, released) = w.release(w.hold(&genuine));
        w.advance(ANSWER_SPACING);
        let (report, sent) = w.serve(&[&make(&w.gw, &genuine, 0xA5), &make(&w.gw, &genuine, 0x5A)]);
        let counters = w.client.exchanges.responder_counters();
        let read = (report.datagrams_read, report.answered_again, counters.other_messages, counters.answered_again, counters.copies_unanswered);
        match gets {
            Gets::ItsOwn => {
                // The second copy, under a third last block, comes within 200 ms of the first one's answer.
                assert_eq!(read, (2, 1, 0, 1, 1), "{what}");
                let [own] = <[Vec<u8>; 1]>::try_from(sent).expect(what);
                assert_ne!(own, released, "{what}");
                w.initiator(&make(&w.gw, &genuine, 0xA5)).complete_with_lifetime(&own).expect(what);
                assert!(w.serve(&[&genuine]).1.is_empty(), "{what}: the gateway's own copy, within 200 ms of that answer");
            }
            Gets::Nothing => {
                assert_eq!(read, (2, 0, 2, 0, 0), "{what}: nothing for it");
                assert!(sent.is_empty(), "{what}");
                assert_eq!(w.read(&make(&w.gw, &genuine, 0x3C)), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "{what}");
                assert_eq!(w.serve(&[&genuine]).1, [released.as_slice()], "{what}: the gateway's own copy, answered at once with the release's message 2");
            }
        }

        // Message 2 lost, such a copy after the release: the resend sends the encryption handed out last.
        let mut w = World::new(floated);
        w.client.rtt = RoundTrips::with_floor(ms(500));
        let genuine = w.rekey_padded(padding, seed + 1);
        let copy = make(&w.gw, &genuine, 0xA5);
        let (mut answered, lost) = w.release(w.hold(&genuine));
        let sent_at = w.clock.now();
        w.advance(ANSWER_SPACING);
        let sent = w.serve(&[&copy]).1;
        assert_eq!(answered.next_resend(w.clock.now()), Some(sent_at + ms(500)), "{what}");
        w.advance(ms(300));
        let wire = Wire::default();
        assert!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "{what}: the resend, at 500 ms");
        let [resent] = <[Vec<u8>; 1]>::try_from(wire.messages(floated)).expect("one resend");
        match gets {
            Gets::ItsOwn => {
                assert_eq!(sent, [resent.as_slice()], "{what}: the copy's encryption");
                w.initiator(&copy).complete_with_lifetime(&resent).expect(what);
            }
            Gets::Nothing => {
                assert!(sent.is_empty(), "{what}");
                assert_eq!(resent, lost, "{what}: the release's encryption");
                w.initiator(&genuine).complete_with_lifetime(&resent).expect("which the gateway reads");
            }
        }
    }
}

// ---- Message 3 ----

/// Every datagram under the id of a responder exchange that is no copy of its message 1: its message 3 is recorded
/// only when it authenticates (HASH(3) under the last block of a message 2 sent) and only as a fact -- with the
/// Commit bit as that fact alone, never as a message 3 --; anything else is dropped and counted, and none changes the
/// state; while message 2 is held nothing is its message 3, not even the one that would be once it left; after an
/// abandon a late message 3 activates nothing. Nothing is ever sent.
#[test]
fn a_message_3_is_recorded_only_when_it_authenticates_and_never_changes_the_state() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum At {
        Held,
        Answered,
        Proven,
    }
    type Make = fn(&World, &HeldView) -> Vec<u8>;
    struct HeldView {
        msgid: u32,
        ni: Vec<u8>,
        nr: Vec<u8>,
        qm2_last_block: Vec<u8>,
    }
    fn hash3(w: &World, h: &HeldView) -> Vec<u8> {
        quick::hash3(w.gw.prf, &w.gw.skeyid_a, h.msgid, &h.ni, &h.nr)
    }
    type Want = (Classified, ResponderEvents, ResponderState);
    type Row = (&'static str, At, Make, fn(u32) -> Want);
    let rows: Vec<Row> = vec![
        ("its message 3, answered", At::Answered, |w, h| message_3(&w.gw, h.msgid, hash3(w, h), &h.qm2_last_block, 0), |id| {
            (Classified::Message3 { msgid: id, read: Message3::First }, ResponderEvents { qm3_seen: true, ..no_events(id) }, Answered)
        }),
        ("its message 3 with the Commit bit", At::Answered, |w, h| message_3(&w.gw, h.msgid, hash3(w, h), &h.qm2_last_block, flags::COMMIT), |id| {
            (Classified::Message3 { msgid: id, read: Message3::WithCommit }, ResponderEvents { commit_seen: true, ..no_events(id) }, Answered)
        }),
        ("a HASH(3) over another nonce", At::Answered, |w, h| {
            let other = quick::hash3(w.gw.prf, &w.gw.skeyid_a, h.msgid, &h.ni, &[0x42; 16]);
            message_3(&w.gw, h.msgid, other, &h.qm2_last_block, 0)
        }, |id| (Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), no_events(id), Answered)),
        ("its HASH(3) under the IV of a first message", At::Answered, |w, h| {
            let iv0 = crypto1::phase2_iv(w.gw.prf, &w.gw.phase1_iv, h.msgid, w.gw.enc_block);
            message_3(&w.gw, h.msgid, hash3(w, h), &iv0, 0)
        }, |id| (Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), no_events(id), Answered)),
        ("its message 3 without the ENCRYPTION flag", At::Answered, |w, h| {
            let mut m = message_3(&w.gw, h.msgid, hash3(w, h), &h.qm2_last_block, 0);
            m[19] &= !flags::ENCRYPTION;
            m
        }, |id| (Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), no_events(id), Answered)),
        ("a bare header", At::Answered, |w, h| {
            let mut m = message_3(&w.gw, h.msgid, hash3(w, h), &h.qm2_last_block, 0);
            m.truncate(IsakmpHeader::LEN);
            m[24..28].copy_from_slice(&(IsakmpHeader::LEN as u32).to_be_bytes());
            m
        }, |id| {
            (Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), no_events(id), Answered)
        }),
        ("held: what would be its message 3 once message 2 left", At::Held, |w, h| message_3(&w.gw, h.msgid, hash3(w, h), &h.qm2_last_block, 0), |id| {
            (Classified::Ignored(Ignored::Responder(ResponderDrop::WhileHeld)), no_events(id), Held)
        }),
        ("proven: its message 3", At::Proven, |w, h| message_3(&w.gw, h.msgid, hash3(w, h), &h.qm2_last_block, 0), |id| {
            (Classified::Message3 { msgid: id, read: Message3::AfterProof }, no_events(id), ResponderState::Proven(Proof::Esp))
        }),
    ];
    let mut wrong = Vec::new();
    for (what, at, make, want) in rows {
        let w = World::new(false);
        let held = w.hold(&w.rekey(Primary, 0xB400).0);
        let view = HeldView { msgid: held.msgid(), ni: held.ni().to_vec(), nr: held.nr().to_vec(), qm2_last_block: held.qm2_last_block().to_vec() };
        let (msgid, id) = (view.msgid, held.id());
        let _keep = match at {
            At::Held => Some(held),
            _ => {
                w.release(held);
                if at == At::Proven {
                    w.client.conclude_responder(id, Outcome::Proven(Proof::Esp)).unwrap();
                }
                None
            }
        };
        let before = w.client.exchanges.responder_counters();
        let datagram = make(&w, &view);
        let (want_read, want_events, want_state) = want(msgid);
        let (_, sent) = w.serve(&[&datagram]);
        let got = w.read(&datagram);
        let events = w.client.take_responder_events(Primary).unwrap_or(no_events(msgid));
        // The serving turn read it once already: the second read is a copy of it.
        let want_read = match want_read {
            Classified::Message3 { msgid, read: Message3::First } => Classified::Message3 { msgid, read: Message3::Again },
            other => other,
        };
        if got != want_read || events != want_events || w.client.responder_state(msgid) != Some(want_state) || !sent.is_empty() {
            wrong.push(format!("{what}: {got:?} / {events:?} / {:?} / {} sent", w.client.responder_state(msgid), sent.len()));
        }
        let after = w.client.exchanges.responder_counters();
        let dropped = (after.qm3_invalid - before.qm3_invalid, after.qm3_while_held - before.qm3_while_held);
        let want_dropped = match want_read {
            Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)) => (2, 0),
            Classified::Ignored(Ignored::Responder(ResponderDrop::WhileHeld)) => (0, 2),
            _ => (0, 0),
        };
        if dropped != want_dropped {
            wrong.push(format!("{what}: counted {dropped:?}, not {want_dropped:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // Abandoned: the late message 3, valid as it is, activates nothing and is not even read as a message 3.
    let w = World::new(false);
    let (qm1, qi) = w.rekey(Primary, 0xB410);
    let held = w.hold(&qm1);
    let (msgid, id) = (held.msgid(), held.id());
    let (_answered, qm2) = w.release(held);
    assert_eq!(w.client.conclude_responder(id, Outcome::Abandoned(EndReason::NoProof)), Ok(ResponderState::Abandoned(EndReason::NoProof)));
    let (qm3, ..) = qi.complete_with_lifetime(&qm2).unwrap();
    let (report, sent) = w.serve(&[&qm3]);
    assert_eq!((report.datagrams_read, sent.len()), (1, 0));
    assert_eq!(w.read(&qm3), Classified::Ignored(Ignored::Unauthenticated), "no exchange of that id any more");
    assert_eq!(w.client.responder_state(msgid), Some(ResponderState::Abandoned(EndReason::NoProof)));
    assert_eq!((w.client.responder_pending(Primary), w.client.take_responder_events(Primary)), (None, None));
}

// ---- Copies of message 1 after the exchange ended, and other messages under its id ----

/// After the exchange ended, a copy of its message 1 is answered only while it is proven, with its message 2, for
/// [`RESP_RETAIN`]; once abandoned or cancelled -- message 2 dropped at once -- and once the retention ran out, it
/// gets silence, and no new answer: the entry handed to the responder again is not in progress.
#[test]
fn a_copy_of_message_1_after_the_end_gets_message_2_only_while_proven() {
    type End = (&'static str, Option<Outcome>, Duration, bool);
    let ends: [End; 6] = [
        ("proven", Some(Outcome::Proven(Proof::Esp)), ANSWER_SPACING, true),
        ("proven, a nanosecond before the retention ends", Some(Outcome::Proven(Proof::Qm3)), RESP_RETAIN - Duration::from_nanos(1), true),
        ("proven, the retention over", Some(Outcome::Proven(Proof::Qm3)), RESP_RETAIN, false),
        ("abandoned", Some(Outcome::Abandoned(EndReason::NoProof)), ANSWER_SPACING, false),
        ("cancelled", Some(Outcome::Cancelled(EndReason::NewDeleted)), ANSWER_SPACING, false),
        ("answered, nobody ending it: abandoned at its deadline", None, ANSWERED_FOR, false),
    ];
    for (what, outcome, after, answered) in ends {
        let w = World::new(false);
        let (qm1, _) = w.rekey(Primary, 0xB500);
        let entry = kept(&w.client, &qm1);
        let held = accepted(w.answer(&entry));
        let (msgid, id) = (held.msgid(), held.id());
        let (_answered, qm2) = w.release(held);
        if let Some(outcome) = outcome {
            w.client.conclude_responder(id, outcome).unwrap();
        }
        w.advance(after);
        let (_, sent) = w.serve(&[&qm1]);
        assert_eq!(sent, if answered { vec![qm2] } else { vec![] }, "{what}");
        let verdict = w.answer(&entry);
        assert!(matches!(verdict, QuickVerdict::Silent(Silence::NotInProgress)), "{what}: {verdict:?}");
        if outcome.is_none() {
            assert_eq!(w.client.responder_state(msgid), Some(ResponderState::Abandoned(EndReason::Deadline)), "{what}");
        }
    }
}

/// Another message 1 under the id of a responder exchange -- another nonce -- is dropped and counted, while it is held
/// and once answered: nothing is sent, the exchange does not change.
#[test]
fn another_message_1_under_the_id_of_a_responder_exchange_is_dropped() {
    for released in [false, true] {
        let w = World::new(false);
        let genuine = Qm1::rekeying(&plain(), 0xB600);
        let held = w.hold(&genuine.message(&w.gw));
        let msgid = held.msgid();
        let _kept = if released {
            w.release(held);
            w.advance(ANSWER_SPACING);
            None
        } else {
            Some(held)
        };
        let mut other = genuine.clone();
        other.ni = vec![0x77; 16];
        let (_, sent) = w.serve(&[&other.message(&w.gw)]);
        assert!(sent.is_empty(), "released {released}");
        assert_eq!(w.read(&other.message(&w.gw)), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)));
        assert_eq!(w.client.exchanges.responder_counters().other_messages, 2);
        assert_eq!(w.client.responder_state(msgid), Some(if released { Answered } else { Held }));
        assert!(w.client.take_responder_events(Primary).unwrap().is_empty());
    }
}

// ---- Held past its bound, reconsidered, burned ----

/// A held exchange whose daemon never speaks is parked at its bound (nothing was sent): a copy of its message 1 read
/// less than a second after that gets silence, one read a second after is taken up again and answered anew (a new
/// SPI and nonce: no message 2 ever left), twice; parked a third time it is over, and its copies get silence. A
/// release of a parked answer sends nothing.
#[test]
fn a_held_exchange_past_its_bound_is_parked_reconsidered_twice_then_over() {
    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xB700);
    let msgid = msgid_of(&qm1);
    let mut spis = Vec::new();
    let mut held = w.hold(&qm1);
    for spell in 0..=2u8 {
        spis.push(held.local_spi());
        assert_eq!(w.client.exchanges.id_record(msgid).map(|record| record.tries), Some(spell));
        w.advance(PEER_QM_HOLD_MAX);
        assert_eq!(w.client.responder_state(msgid), Some(Parked), "spell {spell}");
        assert_eq!(w.client.responder_pending(Primary), None);
        let wire = Wire::default();
        assert_eq!((*held).release(&wire, &w.client, gateway(), w.clock.now()).err(), Some(ReleaseError::NotHeld(Some(Parked))));
        assert!(wire.sent.borrow().is_empty());
        if spell == 2 {
            break;
        }
        assert!(matches!(w.state(msgid), Some(MidState::Parked { .. })), "spell {spell}: {:?}", w.state(msgid));
        w.advance(RECONSIDER_GAP - Duration::from_millis(1));
        assert!(matches!(w.read(&qm1), Classified::Ignored(Ignored::Admission(_))), "spell {spell}: too soon");
        w.advance(Duration::from_millis(1));
        held = w.hold(&qm1);
    }
    assert_eq!(w.state(msgid), Some(MidState::Done), "taken up twice: over");
    w.advance(RECONSIDER_GAP);
    assert!(matches!(w.read(&qm1), Classified::Ignored(Ignored::Admission(_))));
    assert!(w.client.take_peer_quick_modes().is_empty());
    assert!(spis[0] != spis[1] && spis[1] != spis[2], "answered anew each time: {spis:x?}");
}

/// A message parked at its hold bound and answered anew is another answer: a late release of the first one -- the
/// daemon's, after the hold ran out -- sends nothing and leaves the second one held, and a park or an end named by
/// the first one is refused and leaves the second as it was; the second one's own release sends its own message 2.
#[test]
fn an_answer_parked_and_given_anew_is_never_touched_through_the_first_one() {
    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xC300);
    let msgid = msgid_of(&qm1);
    let first = w.hold(&qm1);
    let stale = first.id();
    w.advance(PEER_QM_HOLD_MAX);
    assert_eq!(w.client.responder_state(msgid), Some(Parked), "the hold ran out");
    w.advance(RECONSIDER_GAP);
    let second = w.hold(&qm1);
    let t_second = w.clock.now();
    let (current, spi, qm2) = (second.id(), second.local_spi(), second.qm2().to_vec());
    assert!(stale != current && first.local_spi() != spi && first.nr() != second.nr(), "answered anew: another hold, SPI and nonce");
    let pending = Some(PendingResponder { id: current, msgid, state: Held, inbound_spi: spi });
    assert_eq!(w.client.responder_pending(Primary), pending);

    let wire = Wire::default();
    assert_eq!((*first).release(&wire, &w.client, gateway(), w.clock.now()).err(), Some(ReleaseError::NotHeld(Some(Parked))));
    assert!(wire.sent.borrow().is_empty(), "nothing sent for the first answer");
    assert_eq!(w.client.park_responder(stale), Err(IllegalTransition { msgid, from: Some(Parked), to: Transition::Park }));
    let ends = [
        (Outcome::Cancelled(EndReason::Disconnect), Transition::Cancel),
        (Outcome::Abandoned(EndReason::NoProof), Transition::Abandon),
        (Outcome::Proven(Proof::Qm3), Transition::Prove),
    ];
    for (outcome, to) in ends {
        assert_eq!(w.client.conclude_responder(stale, outcome), Err(IllegalTransition { msgid, from: Some(Parked), to }), "{outcome:?}");
    }
    assert_eq!(w.client.responder_pending(Primary), pending, "the second answer as it was");
    assert_eq!(w.client.exchanges.id_record(msgid).map(|record| record.state), Some(MidState::Active { deadline: t_second + PEER_QM_HOLD_MAX }));

    let (answered, sent) = w.release(second);
    assert_eq!((answered.id(), sent), (current, qm2), "its own message 2");
    assert_eq!(w.client.conclude_responder(current, Outcome::Proven(Proof::Qm3)), Ok(ResponderState::Proven(Proof::Qm3)));
}

/// An exchange the responder saw end for good is not answered anew while the responder's cache remembers its end,
/// even once the ledger and the nonce memory forgot it and a copy of its message 1 is read as a new message: nothing
/// is drawn, no other SPI, nonce or keys. That end is the last of the three bounded memories that hold the exchange
/// (the ledger record, the family's last [`NI_KEPT`] nonces, the last [`ENDS_REMEMBERED`] ends): past all three, the
/// message is answered anew (`a_message_whose_exchange_ended_is_answered_anew_once_its_end_is_forgotten_too`).
#[test]
fn a_message_whose_exchange_ended_is_not_answered_anew_while_its_end_is_remembered() {
    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xC400);
    let held = w.hold(&qm1);
    let (msgid, id) = (held.msgid(), held.id());
    w.release(held);
    w.client.conclude_responder(id, Outcome::Abandoned(EndReason::NoProof)).unwrap();
    w.crowd_out_the_ledger();
    for n in 0..NI_KEPT {
        w.client.exchanges.remember_ni(Primary, &[n as u8; 16]);
    }
    assert_eq!(w.client.exchanges.id_record(msgid), None, "the ledger forgot it");
    w.advance(ACCEPT_SPACING);
    assert_eq!(w.read(&qm1), Classified::PeerQuick { msgid }, "read as a new message 1");
    let [entry] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("one entry");
    let mut entropy = Counting::new(0xC401);
    let verdict = answer_quick(&w.client, &mut entropy, &w.tunnel.expect(w.clock.now()), &entry);
    assert!(matches!(verdict, QuickVerdict::Silent(Silence::AlreadyAnswered)), "{verdict:?}");
    assert_eq!(entropy.fills, 0, "nothing drawn");
    assert_eq!((w.client.responder_state(msgid), w.client.responder_pending(Primary)), (Some(ResponderState::Abandoned(EndReason::NoProof)), None));
}

/// The limit of those memories (docs sections 7 and 8.4): once [`ENDS_REMEMBERED`] more exchanges ended after it --
/// and the ledger and the nonce memory forgot it too --, the message 1 of an exchange that ended, replayed, is read as
/// a new message and answered anew: another SPI and nonce, its family's exchange pending. Released, nothing the
/// gateway sends proves it, and the caller abandons it with no proof; the family is free again.
#[test]
fn a_message_whose_exchange_ended_is_answered_anew_once_its_end_is_forgotten_too() {
    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xC400);
    let held = w.hold(&qm1);
    let (msgid, id, first_spi, first_nr) = (held.msgid(), held.id(), held.local_spi(), held.nr().to_vec());
    w.release(held);
    w.client.conclude_responder(id, Outcome::Abandoned(EndReason::NoProof)).unwrap();
    for n in 0..ENDS_REMEMBERED as u64 {
        w.advance(ACCEPT_SPACING);
        let later = w.hold(&w.rekey(Primary, 0xC410 + n).0);
        assert_eq!(w.client.responder_state(msgid), Some(ResponderState::Abandoned(EndReason::NoProof)), "{n} ends later: still remembered");
        w.client.conclude_responder(later.id(), Outcome::Cancelled(EndReason::NotInstalled)).unwrap();
    }
    assert_eq!(w.client.responder_state(msgid), None, "its end forgotten");
    w.crowd_out_the_ledger();
    for n in 0..NI_KEPT {
        w.client.exchanges.remember_ni(Primary, &[n as u8; 16]);
    }
    assert_eq!(w.client.exchanges.id_record(msgid), None, "the ledger forgot it");
    w.advance(ACCEPT_SPACING);
    assert_eq!(w.read(&qm1), Classified::PeerQuick { msgid }, "read as a new message 1");
    let [entry] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("one entry");
    let again = accepted(w.answer(&entry));
    assert!(again.local_spi() != first_spi && again.nr() != first_nr.as_slice(), "answered anew: another SPI and nonce");
    let again_id = again.id();
    assert_eq!(w.client.responder_pending(Primary).map(|pending| pending.msgid), Some(msgid), "its family's exchange pending");
    w.release(again);
    w.advance(PEER_QM_PROOF_WAIT);
    assert_eq!(w.client.take_responder_events(Primary), Some(no_events(msgid)), "nothing proves it");
    assert_eq!(w.client.conclude_responder(again_id, Outcome::Abandoned(EndReason::NoProof)), Ok(ResponderState::Abandoned(EndReason::NoProof)));
    assert_eq!(w.client.responder_pending(Primary), None, "the family free again");
}

/// The limit of the guard of an offer of ours sent back by its SPI (docs section 7): for a family whose two selectors
/// are the same -- both 0.0.0.0/0 -- one of this side's own messages 1 sent back once the ledger forgot it was ours,
/// its SPI no SA's this side holds any more, cannot be told from a gateway's message 1 replayed: it is answered, its
/// SPI taken as the gateway's and another SPI and nonce drawn for this side, and, released, nothing proves it -- the
/// gateway never installed what it answers --, so the caller abandons it with no proof. While its SPI is still held
/// it is not answered (`our_own_message_1_sent_back_after_the_ledger_forgot_it_is_not_answered`).
#[test]
fn our_own_message_1_sent_back_with_both_selectors_the_same_is_answered_once_its_spi_is_held_no_more() {
    let mut w = World::new(false);
    w.tunnel = Tunnel::of(vec![ExpectedQuick::ipv4(GCM, None, ANY_V4, ANY_V4, None)]);
    let (ours, _qi) = quick::initiate_quick_with_pfs(&w.client, &mut SeedEntropy::new(0xC500), GCM, ANY_V4, ANY_V4, None, 3600).unwrap();
    let (msgid, spi) = (msgid_of(&ours), offered_spi(&w.client, &ours));
    assert!(!w.tunnel.local_spis.contains(&spi) && !w.tunnel.peer_spis.contains(&spi), "its SPI held no more");
    w.advance(Duration::from_secs(21));
    w.crowd_out_the_ledger();
    assert_eq!(w.client.exchanges.id_record(msgid), None, "the ledger forgot it was ours");
    let held = w.hold(&ours);
    assert_eq!((held.family(), held.peer_spi()), (Primary, spi), "answered as a gateway's: its own SPI taken as the gateway's");
    assert_ne!(held.local_spi(), spi);
    let id = held.id();
    w.release(held);
    w.advance(PEER_QM_PROOF_WAIT);
    assert_eq!(w.client.take_responder_events(Primary), Some(no_events(msgid)), "nothing proves it");
    assert_eq!(w.client.conclude_responder(id, Outcome::Abandoned(EndReason::NoProof)), Ok(ResponderState::Abandoned(EndReason::NoProof)));
    assert_eq!(w.client.responder_pending(Primary), None);
}

/// A message 2 that left is never answered anew: once released, the entry handed to the responder again is the
/// answer given ([`Silence::AlreadyAnswered`]) while the exchange is in progress, and not in progress once it ended --
/// whatever ended it; a held one handed in again is already answered too. Parking is refused once message 2 left.
#[test]
fn a_message_2_that_left_is_never_replaced_by_another() {
    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xB800);
    let entry = kept(&w.client, &qm1);
    let held = accepted(w.answer(&entry));
    let (msgid, id) = (held.msgid(), held.id());
    assert!(matches!(w.answer(&entry), QuickVerdict::Silent(Silence::AlreadyAnswered)));
    w.release(held);
    assert!(matches!(w.answer(&entry), QuickVerdict::Silent(Silence::AlreadyAnswered)));
    assert_eq!(w.client.park_responder(id), Err(IllegalTransition { msgid, from: Some(Answered), to: Transition::Park }));
    w.client.conclude_responder(id, Outcome::Cancelled(EndReason::Disconnect)).unwrap();
    assert!(matches!(w.answer(&entry), QuickVerdict::Silent(Silence::NotInProgress)));
}

// ---- Admission: spacing, nonce replay, the deferred slot, the cache ----

/// [`ACCEPT_SPACING`] after a family's gateway Quick Mode ended, a message 1 of the family waits: it is not answered,
/// not offered again before the spacing passed, and answered once it did; the other family is not held back.
#[test]
fn a_message_1_right_after_its_familys_last_exchange_ended_waits_for_the_spacing() {
    let w = World::new(false);
    let first = w.hold(&w.rekey(Primary, 0xB900).0);
    let first_id = first.id();
    w.release(first);
    w.client.conclude_responder(first_id, Outcome::Proven(Proof::Esp)).unwrap();
    w.advance(ACCEPT_SPACING / 2);
    let (next, _) = w.rekey(Primary, 0xB901);
    let verdict = w.offer(&next);
    assert!(matches!(verdict, QuickVerdict::Silent(Silence::Deferred(DeferReason::Spacing))), "{verdict:?}");
    accepted(w.offer(&w.rekey(Ipv6, 0xB902).0));
    w.advance(ACCEPT_SPACING / 2 - Duration::from_nanos(1));
    assert!(w.client.take_peer_quick_modes().is_empty(), "not yet");
    w.advance(Duration::from_nanos(1));
    let [again] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("offered again");
    assert_eq!(again.msgid, msgid_of(&next));
    accepted(w.answer(&again));
}

/// A message 1 whose nonce the gateway sent in a Quick Mode before is a replay, after the ledger forgot that exchange
/// too: under its own Message ID and under another, it never reaches the responder.
#[test]
fn a_replayed_message_1_is_refused_by_its_nonce_after_the_ledger_forgot_its_id() {
    let w = World::new(false);
    let genuine = Qm1::rekeying(&plain(), 0xBA00);
    let message = genuine.message(&w.gw);
    let held = w.hold(&message);
    let (msgid, id) = (held.msgid(), held.id());
    w.release(held);
    w.client.conclude_responder(id, Outcome::Abandoned(EndReason::NoProof)).unwrap();
    let now = w.clock.now();
    for n in 1..=MID_CAP as u32 {
        w.client.exchanges.record_authenticated(2 * n, MidKind::Informational, [7; 32], now, now);
    }
    assert_eq!(w.client.exchanges.id_record(msgid), None, "the ledger forgot it");
    let mut other_id = genuine.clone();
    other_id.msgid = 0x6A6A_6A6B;
    for replay in [message, other_id.message(&w.gw)] {
        assert_eq!(w.read(&replay), Classified::Ignored(Ignored::NonceReplay));
    }
    assert!(w.client.take_peer_quick_modes().is_empty());
}

/// One message 1 per family waits while the family is busy: the latest read wins and the one it displaces is parked
/// (it may be taken up again); it is not offered while the family is busy, and is offered and answered once the family
/// is free -- not counted as a reconsideration; the other family is independent; one that waited [`DEFER_MAX`] is
/// dropped, its exchange parked at that instant.
#[test]
fn a_message_1_for_a_busy_family_waits_in_its_one_slot_the_latest_winning() {
    let w = World::new(false);
    let busy = w.hold(&w.rekey(Primary, 0xBB00).0);
    let busy_id = busy.id();
    let (displaced, _) = w.rekey(Primary, 0xBB01);
    assert!(matches!(w.offer(&displaced), QuickVerdict::Silent(Silence::Deferred(DeferReason::Busy))));
    w.advance(Duration::from_millis(10));
    let (latest, _) = w.rekey(Primary, 0xBB02);
    assert!(matches!(w.offer(&latest), QuickVerdict::Silent(Silence::Deferred(DeferReason::Busy))));
    assert_eq!(w.client.exchanges.deferred_held(), [msgid_of(&latest)], "the latest wins");
    assert!(matches!(w.state(msgid_of(&displaced)), Some(MidState::Parked { .. })), "the displaced one may be taken up again");
    assert!(w.client.take_peer_quick_modes().is_empty(), "not offered while the family is busy");
    let other = w.hold(&w.rekey(Ipv6, 0xBB03).0);
    assert_eq!(w.client.responder_pending(Ipv6).map(|p| p.msgid), Some(other.msgid()), "the other family is independent");
    assert_eq!(w.client.exchanges.deferred_held(), [msgid_of(&latest)]);
    w.client.conclude_responder(busy_id, Outcome::Cancelled(EndReason::NotInstalled)).unwrap();
    w.advance(ACCEPT_SPACING);
    let [offered] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("offered once the family is free");
    assert_eq!(offered.msgid, msgid_of(&latest));
    let held = accepted(w.answer(&offered));
    assert_eq!(w.client.exchanges.id_record(held.msgid()).map(|record| record.tries), Some(0), "the wait was not a reconsideration");

    let (waits, _) = w.rekey(Primary, 0xBB04);
    let read_at = w.clock.now();
    assert!(matches!(w.offer(&waits), QuickVerdict::Silent(Silence::Deferred(DeferReason::Busy))));
    let record = w.client.exchanges.id_record(msgid_of(&waits)).unwrap();
    assert_eq!((record.state, record.at_deadline), (MidState::Active { deadline: read_at + DEFER_MAX }, AtDeadline::Park { until: read_at + DEFER_MAX + PARKED_FOR }));
    w.advance(DEFER_MAX);
    assert!(w.client.take_peer_quick_modes().is_empty());
    assert!(w.client.exchanges.deferred_held().is_empty(), "dropped once it waited its time");
    assert!(matches!(w.state(msgid_of(&waits)), Some(MidState::Parked { .. })));
}

/// A family with no current SA to renew: its message 1 waits (never refused), and is answered once the caller lists
/// the family answerable again.
#[test]
fn a_message_1_for_a_family_not_ready_waits_until_it_is() {
    let mut w = World::new(false);
    w.tunnel = Tunnel::of(vec![plain(), v6(GCM, None).answerable(false)]);
    let (qm1, _) = w.rekey(Ipv6, 0xBB10);
    assert!(matches!(w.offer(&qm1), QuickVerdict::Silent(Silence::Deferred(DeferReason::NotReady))));
    let [again] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("offered: the table does not know the family's state");
    assert!(matches!(w.answer(&again), QuickVerdict::Silent(Silence::Deferred(DeferReason::NotReady))), "still not ready");
    w.tunnel = Tunnel::of(vec![plain(), v6(GCM, None)]);
    let [ready] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).unwrap();
    accepted(w.answer(&ready));
}

/// A message 1 handed out of its family's slot again and still not answerable waits as it did: the same wait, its
/// time counting from its first read, its ledger deadline unchanged, never traced as a new one -- turn after turn,
/// through the responder too; a copy read later, and another message, are waits of their own.
#[test]
fn a_message_1_offered_again_and_still_not_answerable_still_waits_as_it_was() {
    let mut w = World::new(false);
    w.tunnel = Tunnel::of(vec![plain(), v6(GCM, None).answerable(false)]);
    let (qm1, _) = w.rekey(Ipv6, 0xC600);
    let msgid = msgid_of(&qm1);
    let read_at = w.clock.now();
    assert!(matches!(w.offer(&qm1), QuickVerdict::Silent(Silence::Deferred(DeferReason::NotReady))));
    let waits = |turn: &str| {
        assert_eq!(w.client.exchanges.deferred_held(), [msgid], "{turn}");
        assert_eq!(w.client.exchanges.id_record(msgid).map(|record| record.state), Some(MidState::Active { deadline: read_at + DEFER_MAX }), "{turn}");
    };
    for turn in 0..3 {
        w.advance(Duration::from_millis(160));
        let [again] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("offered every turn");
        assert_eq!(again.arrived, read_at);
        assert_eq!(w.client.exchanges.defer_peer_quick(Ipv6, &again), table::Deferral::StillWaits, "turn {turn}");
        waits(&format!("turn {turn}"));
    }
    let [again] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).unwrap();
    assert!(matches!(w.answer(&again), QuickVerdict::Silent(Silence::Deferred(DeferReason::NotReady))));
    waits("through the responder");
    let [again] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).unwrap();
    let later = PeerQuick { arrived: w.clock.now(), ..again.clone() };
    assert_eq!(w.client.exchanges.defer_peer_quick(Ipv6, &later), table::Deferral::Waits, "a copy read later");
    let [again] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).unwrap();
    let (other, _) = w.rekey(Ipv6, 0xC601);
    let other = super::tests::unread_entry(&w.gw, &other, w.clock.now());
    assert_eq!(w.client.exchanges.defer_peer_quick(Ipv6, &other), table::Deferral::Waits, "another message");
    assert_eq!(w.client.exchanges.defer_peer_quick(Ipv6, &again), table::Deferral::Waits, "the slot was another message's since");
}

/// A cache that holds as many exchanges in progress as it may: the next message 1 waits, never displacing one in
/// progress, and is answered once one ended.
#[test]
fn a_message_1_waits_while_the_cache_is_full_of_exchanges_in_progress() {
    let w = World::new(false);
    w.client.exchanges.set_responder_cache_limits(1, cache::CACHE_BYTES);
    let first = w.hold(&w.rekey(Primary, 0xBC00).0);
    let (first_msgid, first_id) = (first.msgid(), first.id());
    let (qm1, _) = w.rekey(Ipv6, 0xBC01);
    assert!(matches!(w.offer(&qm1), QuickVerdict::Silent(Silence::Deferred(DeferReason::CacheFull))));
    assert!(w.client.take_peer_quick_modes().is_empty(), "not offered while the cache is full");
    assert_eq!(w.client.responder_state(first_msgid), Some(Held), "the one in progress stays");
    w.client.park_responder(first_id).unwrap();
    let [offered] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).unwrap();
    accepted(w.answer(&offered));
    assert_eq!(w.client.exchanges.responder_cache_held().0, 1);
}

// ---- Resends of message 2 ----

/// The resends of message 2 follow the round trip of the path: the first after the estimate -- or the floor without
/// one, never below it --, the next twice as long after, at most two, every one before [`PEER_QM_PROOF_WAIT`] ends.
#[test]
fn the_resends_of_message_2_follow_the_round_trip_and_fit_the_proof_window() {
    let ms = Duration::from_millis;
    type Case = (&'static str, Option<Duration>, Vec<Duration>, Vec<Duration>);
    let cases: Vec<Case> = vec![
        ("the floor of a second, nothing measured: the second resend would end the window", None, vec![], vec![ms(1000)]),
        ("a floor of 100 ms, nothing measured", Some(ms(100)), vec![], vec![ms(100), ms(300)]),
        ("a fast path under the floor of a second", None, vec![ms(200)], vec![ms(1000)]),
        ("a measured 300 ms: a timer of 900 ms", Some(ms(100)), vec![ms(300)], vec![ms(900), ms(2700)]),
        ("a measured second: a timer of 3 s, past the window", Some(ms(100)), vec![ms(1000)], vec![]),
    ];
    for (what, floor, samples, want) in cases {
        let rtt = floor.map_or_else(RoundTrips::default, RoundTrips::with_floor);
        for sample in samples {
            rtt.sampled(sample);
        }
        assert_eq!(rtt.responder_resends(PEER_QM_PROOF_WAIT, cache::QM2_RESENDS), want, "{what}");
    }
}

/// An answered exchange resends its message 2, byte for byte, when each resend is due and not before; none after the
/// last, none once the exchange ended, and none within 200 ms of a message 2 a reader sent for a copy of message 1.
#[test]
fn message_2_is_resent_when_due_and_never_after_the_end() {
    let ms = Duration::from_millis;
    let mut w = World::new(false);
    w.client.rtt = RoundTrips::with_floor(ms(250));
    let (qm1, _) = w.rekey(Primary, 0xBD00);
    let held = w.hold(&qm1);
    let (mut answered, qm2) = w.release(held);
    let sent_at = w.clock.now();
    assert_eq!(answered.next_resend(sent_at), Some(sent_at + ms(250)));
    let wire = Wire::default();
    w.advance(ms(249));
    assert!(!answered.resend_due(w.clock.now(), &wire, gateway()).unwrap());
    w.advance(ms(1));
    assert!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap());
    assert_eq!(wire.messages(false), [qm2.as_slice()]);
    assert!(!answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "once");
    assert_eq!(answered.next_resend(w.clock.now()), Some(sent_at + ms(750)));
    w.advance(ms(400));
    assert_eq!(w.serve(&[&qm1]).1, [qm2.as_slice()], "a copy of message 1 at 650 ms");
    w.advance(ms(100));
    assert!(!answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "100 ms after that answer: skipped");
    assert_eq!(answered.next_resend(w.clock.now()), None, "no resend left");
    assert_eq!(wire.messages(false).len(), 1);

    // Ended before its resends were due: none goes.
    let (qm1, _) = w.rekey(Ipv6, 0xBD01);
    let (mut answered, _) = w.release(w.hold(&qm1));
    w.client.conclude_responder(answered.id(), Outcome::Proven(Proof::Esp)).unwrap();
    w.advance(ms(100));
    assert_eq!(answered.next_resend(w.clock.now()), None);
    let wire = Wire::default();
    assert!(!answered.resend_due(w.clock.now(), &wire, gateway()).unwrap());
    assert!(wire.sent.borrow().is_empty());
}

/// A resend sends the encryption of message 2 handed out last: once the gateway's own copy of message 1 got message 2
/// under its last cipher block, the resend is that encryption -- which the gateway reads --, not the one under the
/// raced copy's block, which it cannot; once the raced copy is answered again, the next resend follows it (POLICY).
#[test]
fn a_resend_sends_the_encryption_of_message_2_handed_out_last() {
    let ms = Duration::from_millis;
    let mut w = World::new(false);
    w.client.rtt = RoundTrips::with_floor(ms(500));
    let (genuine, _) = w.rekey(Primary, 0xC700);
    assert!(padding_of(&w.gw, &genuine) + LAST_BLOCK_COVERED_MIN <= w.gw.enc_block, "enough of the chain in its last block for an encryption of its own");
    let raced = appended(&genuine, 0xA5);
    let (mut answered, first) = w.release(w.hold(&raced));
    w.advance(ANSWER_SPACING);
    let [second] = <[Vec<u8>; 1]>::try_from(w.serve(&[&genuine]).1).expect("the gateway's own copy answered");
    assert_ne!(second, first);
    let wire = Wire::default();
    w.advance(ms(300));
    assert!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "the first resend, at 500 ms");
    assert_eq!(wire.messages(false), [second.as_slice()], "under the gateway's own last block");
    w.initiator(&genuine).complete_with_lifetime(&second).expect("which the gateway reads");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.serve(&[&raced]).1, [first.as_slice()]);
    w.advance(ms(800));
    assert!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "the second resend, at 1500 ms");
    assert_eq!(wire.messages(false), [second, first]);
}

// ---- Release ----

/// A release sends nothing once the exchange is not held -- parked by the caller or cancelled --, and one whose send
/// fails leaves the exchange parked: nothing left, so a copy of its message 1 may be answered anew.
#[test]
fn a_release_sends_message_2_only_for_an_exchange_held_and_parks_it_when_the_send_fails() {
    type Before = fn(&World, ResponderId);
    let rows: [(&str, Before, Option<ResponderState>); 2] = [
        ("parked by the caller", |w, id| assert_eq!(w.client.park_responder(id), Ok(Parked)), Some(Parked)),
        ("cancelled", |w, id| {
            w.client.conclude_responder(id, Outcome::Cancelled(EndReason::TornDown)).unwrap();
        }, Some(ResponderState::Cancelled(EndReason::TornDown))),
    ];
    for (what, before, state) in rows {
        let w = World::new(false);
        let held = w.hold(&w.rekey(Primary, 0xBE00).0);
        before(&w, held.id());
        let wire = Wire::default();
        assert_eq!((*held).release(&wire, &w.client, gateway(), w.clock.now()).err(), Some(ReleaseError::NotHeld(state)), "{what}");
        assert!(wire.sent.borrow().is_empty(), "{what}");
    }
    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xBE01);
    let held = w.hold(&qm1);
    let msgid = held.msgid();
    let refusing = Wire::refusing();
    assert_eq!((*held).release(&refusing, &w.client, gateway(), w.clock.now()).err(), Some(ReleaseError::NotSent(io::ErrorKind::ConnectionRefused)));
    assert_eq!(w.client.responder_state(msgid), Some(Parked));
    assert!(matches!(w.state(msgid), Some(MidState::Parked { .. })));
    w.advance(RECONSIDER_GAP);
    accepted(w.offer(&qm1));
}

/// The hold bound falling while message 2 is being sent changes nothing of the release: the exchange is answered
/// before the send, so a message 2 that went is answered -- never "not held" --, a copy of message 1 gets it again and
/// nothing is answered anew; one whose send failed is parked with nothing sent, and may be answered anew; one whose
/// send failed after a reader answered a copy of message 1 with it meanwhile is answered, and released.
#[test]
fn the_hold_bound_falling_during_the_send_never_leaves_a_message_2_sent_and_not_held() {
    let just_before_the_bound = PEER_QM_HOLD_MAX - Duration::from_nanos(1);
    let w = World::new(false);
    let (qm1, qi) = w.rekey(Primary, 0xC900);
    let held = w.hold(&qm1);
    let (msgid, qm2) = (held.msgid(), held.qm2().to_vec());
    w.advance(just_before_the_bound);
    let released_at = w.clock.now();
    let wire = Stalled::new(false, || w.advance(Duration::from_millis(2)));
    let answered = (*held).release(&wire, &w.client, gateway(), released_at).expect("answered before the send");
    assert_eq!(wire.sent.borrow().as_slice(), [qm2.as_slice()]);
    assert_eq!(w.client.exchanges.responder_state_of(answered.id()), Some(Answered));
    assert_eq!(w.client.exchanges.id_record(msgid).map(|record| record.state), Some(MidState::Active { deadline: released_at + ANSWERED_FOR }));
    w.advance(ANSWER_SPACING);
    assert_eq!(w.serve(&[&qm1]).1, [qm2.as_slice()], "a copy gets the message 2 that went");
    assert!(w.client.take_peer_quick_modes().is_empty(), "nothing to answer anew");
    qi.complete_with_lifetime(&qm2).expect("the gateway takes it");

    let w = World::new(false);
    let (qm1, _) = w.rekey(Primary, 0xC901);
    let held = w.hold(&qm1);
    let msgid = held.msgid();
    w.advance(just_before_the_bound);
    let wire = Stalled::new(true, || w.advance(Duration::from_millis(2)));
    assert_eq!((*held).release(&wire, &w.client, gateway(), w.clock.now()).err(), Some(ReleaseError::NotSent(io::ErrorKind::ConnectionRefused)));
    assert!(wire.sent.borrow().is_empty());
    assert_eq!(w.client.responder_state(msgid), Some(Parked));
    assert!(matches!(w.state(msgid), Some(MidState::Parked { .. })), "{:?}", w.state(msgid));
    w.advance(RECONSIDER_GAP);
    accepted(w.offer(&qm1));

    let w = World::new(false);
    let (qm1, qi) = w.rekey(Primary, 0xC902);
    let held = w.hold(&qm1);
    let (msgid, qm2) = (held.msgid(), held.qm2().to_vec());
    let by_reader = RefCell::new(Vec::new());
    let wire = Stalled::new(true, || {
        w.advance(ANSWER_SPACING);
        by_reader.replace(w.serve(&[&qm1]).1);
    });
    let answered = (*held).release(&wire, &w.client, gateway(), w.clock.now()).expect("message 2 went for the copy");
    assert_eq!(by_reader.borrow().as_slice(), [qm2.as_slice()], "the copy got the message 2 held");
    assert_eq!((answered.msgid(), w.client.responder_state(msgid)), (msgid, Some(Answered)));
    qi.complete_with_lifetime(&qm2).expect("the gateway takes it");
}

// ---- Facts for the caller ----

/// Both families at once are independent: each is held, answered and ended on its own, and what is said of one is
/// recorded on that one only -- an error Notify naming the inbound SPI of one, or under its Message ID, is about it
/// alone, and the caller's cancel of it leaves the other in progress; an ISAKMP Delete is a fact of both.
#[test]
fn two_families_are_independent_and_an_error_notify_is_recorded_on_the_exchange_it_names() {
    let w = World::new(false);
    let primary = w.hold(&w.rekey(Primary, 0xBF00).0);
    let ipv6 = w.hold(&w.rekey(Ipv6, 0xBF01).0);
    let (p_msgid, v_msgid, v_id, v_spi) = (primary.msgid(), ipv6.msgid(), ipv6.id(), ipv6.local_spi());
    w.release(ipv6);
    assert_eq!(w.client.responder_pending(Primary).map(|p| p.state), Some(Held));
    assert_eq!(w.client.responder_pending(Ipv6).map(|p| p.state), Some(Answered));
    let naming_spi = gateway_informational(&w.gw, 0x5E5E_0001, &[(payload::NOTIFY, informational::notify_body(protocol::ESP, &v_spi.to_be_bytes(), 14, &[]))]);
    let under_id = gateway_informational(&w.gw, p_msgid, &[(payload::NOTIFY, informational::notify_body(protocol::ISAKMP, &[], 16, &[]))]);
    let (_, sent) = w.serve(&[&naming_spi, &under_id]);
    assert!(sent.is_empty());
    assert_eq!(w.client.take_responder_events(Ipv6), Some(ResponderEvents { peer_rejected: Some(14), ..no_events(v_msgid) }));
    assert_eq!(w.client.take_responder_events(Primary), Some(ResponderEvents { peer_rejected: Some(16), ..no_events(p_msgid) }));
    assert_eq!(w.client.conclude_responder(v_id, Outcome::Cancelled(EndReason::PeerRejected)), Ok(ResponderState::Cancelled(EndReason::PeerRejected)));
    assert_eq!(w.client.responder_pending(Primary).map(|p| (p.msgid, p.state)), Some((p_msgid, Held)), "the other one stays");
    assert_eq!(w.client.responder_pending(Ipv6), None);
    w.advance(ACCEPT_SPACING);
    let ipv6 = w.hold(&w.rekey(Ipv6, 0xBF02).0);
    let isakmp_delete = gateway_informational(&w.gw, 0x5E5E_0003, &[(payload::DELETE, {
        let mut body = 1u32.to_be_bytes().to_vec();
        body.extend_from_slice(&[protocol::ISAKMP, 16, 0, 1]);
        body.extend_from_slice(&[w.gw.cky_i, w.gw.cky_r].concat());
        body
    })]);
    w.serve(&[&isakmp_delete]);
    assert_eq!(w.client.take_responder_events(Primary), Some(ResponderEvents { torn_down: true, ..no_events(p_msgid) }));
    assert_eq!(w.client.take_responder_events(Ipv6), Some(ResponderEvents { torn_down: true, ..no_events(ipv6.msgid()) }));
    assert_eq!(w.client.responder_state(p_msgid), Some(Held), "a fact: nothing changes here");
}

/// An answered exchange whose time ran out ([`ANSWERED_FOR`]) is over the moment it did, whether or not anything read
/// the cache since: an error Notify naming its inbound SPI is about no exchange, and nothing is recorded on it.
#[test]
fn an_exchange_whose_time_ran_out_is_given_no_fact() {
    type Probe = fn(&World, u32, u32) -> bool;
    let probes: [(&str, Probe); 2] = [
        ("an error Notify naming its SPI is attributed to it", |w, _, spi| {
            let notice = ErrorNotice { msg_type: 14, protocol: protocol::ESP, spi: PeerSpi::new(&spi.to_be_bytes()).unwrap(), msgid: 0x5E5E_0101 };
            w.client.exchanges.attribute_error_notify(&notice, false, None) != Attribution::None
        }),
        ("a refusal is recorded on it", |w, msgid, _| w.client.exchanges.note_responder_rejected(msgid, 14)),
    ];
    for (what, probe) in probes {
        let w = World::new(false);
        let held = w.hold(&w.rekey(Primary, 0xC500).0);
        let (msgid, spi) = (held.msgid(), held.local_spi());
        w.release(held);
        w.advance(ANSWERED_FOR);
        w.client.exchanges.sweep(w.clock.now());
        assert!(!probe(&w, msgid, spi), "{what}");
        assert_eq!(w.client.responder_state(msgid), Some(ResponderState::Abandoned(EndReason::Deadline)), "{what}");
    }
}

/// A Commit bit is a fact of the exchange, whichever copy carried it: on a copy of message 1 refused in silence for
/// the budget before the clean copy was answered (the table's memory), and on a copy read while the exchange is
/// answered -- which gets no message 2 and changes nothing else.
#[test]
fn a_commit_bit_on_any_copy_of_message_1_reaches_the_caller() {
    let w = World::new(false);
    for n in 0..crate::ikev1::exchange::REFUSALS_PER_WINDOW as u64 {
        let mut other = Qm1::rekeying(&plain(), 0xC000 + n);
        other.set_attribute(esp_attr::ENCAP_MODE, 2);
        refused(w.offer(&other.message(&w.gw)));
    }
    let qm1 = Qm1::rekeying(&plain(), 0xC010);
    let (clean, flagged) = super::tests::clean_and_flagged(&w.gw, &qm1);
    let entry = super::tests::unread_entry(&w.gw, &flagged, w.clock.now());
    assert!(matches!(w.answer(&entry), QuickVerdict::Silent(Silence::RateLimited(RefusalNotify::InvalidFlags))));
    let held = w.hold(&clean);
    assert_eq!(w.client.take_responder_events(Primary), Some(ResponderEvents { commit_seen: true, ..no_events(held.msgid()) }));

    let w = World::new(false);
    let qm1 = Qm1::rekeying(&plain(), 0xC020);
    let (clean, flagged) = super::tests::clean_and_flagged(&w.gw, &qm1);
    let held = w.hold(&clean);
    let msgid = held.msgid();
    w.release(held);
    w.advance(ANSWER_SPACING);
    let (_, sent) = w.serve(&[&flagged]);
    assert!(sent.is_empty(), "no message 2 for a copy with the Commit bit");
    assert_eq!(w.read(&flagged), Classified::Ignored(Ignored::Responder(ResponderDrop::CopyWithCommit)));
    assert_eq!(w.client.take_responder_events(Primary), Some(ResponderEvents { commit_seen: true, ..no_events(msgid) }));
    assert_eq!(w.client.responder_state(msgid), Some(Answered));
    assert_eq!(w.serve(&[&clean]).1.len(), 1, "the copy without the bit is answered");
}

// ---- Refusals kept ----

/// A copy of a refused message 1 read by a serving turn gets the refusal kept, byte for byte, at most once per 200 ms
/// and not counted against the budget: the refusals of three other messages still go after two such resends. A copy
/// with the Commit bit refused with INVALID-FLAGS is answered the same way; the copy without the bit is a message 1
/// of its own.
#[test]
fn a_copy_of_a_refused_message_1_gets_the_refusal_kept_from_the_readers() {
    let w = World::new(false);
    let mut bad = Qm1::rekeying(&plain(), 0xC100);
    bad.set_attribute(esp_attr::ENCAP_MODE, 2);
    let message = bad.message(&w.gw);
    let refusal = refused(w.offer(&message));
    let (report, sent) = w.serve(&[&message]);
    assert_eq!((report.answered_again, sent.len()), (0, 0), "within 200 ms of the refusal");
    assert_eq!(w.read(&message), Classified::Ignored(Ignored::Responder(ResponderDrop::RefusalTooSoon)));
    for _ in 0..2 {
        w.advance(Duration::from_millis(200));
        let (report, sent) = w.serve(&[&message, &message]);
        assert_eq!((report.answered_again, sent), (1, vec![refusal.datagram.clone()]));
    }
    for n in 0..3 {
        let mut other = Qm1::rekeying(&plain(), 0xC110 + n);
        other.set_attribute(esp_attr::ENCAP_MODE, 2);
        assert!(!refused(w.offer(&other.message(&w.gw))).repeat, "the budget was not spent by the resends");
    }

    let w = World::new(false);
    let qm1 = Qm1::rekeying(&plain(), 0xC120);
    let (clean, flagged) = super::tests::clean_and_flagged(&w.gw, &qm1);
    let refusal = refused(w.offer(&flagged));
    assert_eq!(refusal.notify, RefusalNotify::InvalidFlags);
    w.advance(Duration::from_millis(200));
    assert_eq!(w.serve(&[&flagged]).1, [refusal.datagram]);
    assert_eq!(w.read(&clean), Classified::PeerQuick { msgid: qm1.msgid });
}

/// A copy with the Commit bit refused with INVALID-FLAGS, then the message answered without it: the refusal is dropped
/// at the hold -- a flagged copy gets silence while the exchange is in progress (its bit noted) and once it ended for
/// good (abandoned, cancelled, proven and forgotten), never that refusal again, however often it comes.
#[test]
fn the_refusal_of_a_flagged_copy_is_not_sent_again_once_the_message_is_answered() {
    let ends: [(&str, Outcome, Duration); 3] = [
        ("abandoned", Outcome::Abandoned(EndReason::CommitSeen), ANSWER_SPACING),
        ("cancelled", Outcome::Cancelled(EndReason::CommitSeen), ANSWER_SPACING),
        ("proven, its retention over", Outcome::Proven(Proof::Esp), RESP_RETAIN),
    ];
    for (what, outcome, after) in ends {
        let w = World::new(false);
        let qm1 = Qm1::rekeying(&plain(), 0xC800);
        let (clean, flagged) = super::tests::clean_and_flagged(&w.gw, &qm1);
        assert_eq!(refused(w.offer(&flagged)).notify, RefusalNotify::InvalidFlags);
        let held = w.hold(&clean);
        assert!(held.commit_seen());
        assert!(w.client.exchanges.kept_refusal(qm1.msgid, &held.fingerprint(), true).is_none(), "{what}: dropped at the hold");
        w.advance(REFUSAL_RESEND_SPACING);
        assert!(w.serve(&[&flagged]).1.is_empty(), "{what}: held");
        let (answered, _) = w.release(held);
        w.client.conclude_responder(answered.id(), outcome).unwrap();
        w.advance(after);
        for n in 0..3 {
            w.advance(REFUSAL_RESEND_SPACING);
            let (report, sent) = w.serve(&[&flagged]);
            assert_eq!((report.datagrams_read, report.answered_again, sent.len()), (1, 0, 0), "{what}: copy {n}");
        }
    }
}

// ---- A passive table ----

/// A passive table keeps no responder exchange and never reads its clock for one: nothing can be held, pending,
/// deferred, concluded or parked, no facts, no state.
#[test]
fn a_passive_table_holds_no_responder_exchange() {
    let (mut client, gw) = super::super::informational::tests::phase1_pair();
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    let at = Instant::now();
    client.exchanges = ExchangeTable::with_clock(Box::new(move || {
        counted.fetch_add(1, Ordering::Relaxed);
        at
    }));
    let message = Qm1::rekeying(&plain(), 0xC200).message(&gw);
    let entry = super::tests::unread_entry(&gw, &message, at);
    let retained = Retained { plaintext: vec![1], first_payload: payload::HASH, ni: vec![2; 16], nr: vec![3; 16], variants: Vec::new() };
    assert!(client.exchanges.hold_responder(entry.msgid, Primary, entry.fingerprint, 0x1234, retained, false).is_err());
    assert_eq!(client.exchanges.defer_peer_quick(Primary, &entry), table::Deferral::Parked);
    assert!(client.exchanges.deferred_held().is_empty());
    for family in [Primary, Ipv6] {
        assert_eq!((client.responder_pending(family), client.take_responder_events(family)), (None, None));
    }
    assert_eq!(client.responder_state(entry.msgid), None);
    let unheld = ResponderId::unheld(entry.msgid);
    assert!(client.conclude_responder(unheld, Outcome::Proven(Proof::Qm3)).is_err());
    assert!(client.park_responder(unheld).is_err());
    assert!(client.exchanges.begin_release(unheld).is_err() && client.exchanges.release_failed(unheld).is_err());
    assert!(matches!(client.exchanges.responder_exchange(entry.msgid), table::ResponderLookup::Unknown));
    assert!(client.take_peer_quick_modes().is_empty());
    let mut entropy = Counting::new(0xC201);
    assert!(matches!(answer_quick(&client, &mut entropy, &Tunnel::of(vec![plain()]).expect(at), &entry), QuickVerdict::Silent(Silence::Passive)));
    assert_eq!((entropy.fills, reads.load(Ordering::Relaxed), client.exchanges.ids_held()), (0, 0, 0));
}

// ---- B3: how the responder treats copies of a gateway's message 1 (brief of 2026-10-22, point 3) ----
//
// These reproductions review the second encryption of message 2 the responder may make for a copy of message 1 under
// another last cipher block, against RFC 2409 §5.5/Appendix B. Each doc comment names which of three things it shows:
// LOSS OF AVAILABILITY (a legitimate exchange fails, or a legitimate message gets no answer), UNAUTHENTICATED
// ACCEPTANCE (bytes no HASH covers -- padding, the header's length -- change what the responder does), or CRYPTOGRAPHIC
// EXPOSURE (anything a third party learns, or any key/nonce/SPI reuse). A test marked `#[ignore]` would show a defect
// described in `stage-notes/B3-copies-report.md`; none is (no production code changes in this stage).

/// `message` with its last cipher block replaced by `block`, the length unchanged (RFC 2409 Appendix B: the header
/// length "MUST include the length of the pad", here unchanged, so the datagram still parses): the forged last block a
/// third party on the path can put in place of the sender's.
fn with_last_block(message: &[u8], block: &[u8]) -> Vec<u8> {
    let mut forged = message.to_vec();
    let n = forged.len();
    forged[n - crypto1::AES_BLOCK..].copy_from_slice(block);
    forged
}

/// The SPI of the first proposal of the first SA payload of a message-2 payload chain.
fn sa_spi(payloads: &[Payload]) -> Vec<u8> {
    let sa = payloads.iter().find(|p| p.payload_type == payload::SA).expect("an SA payload");
    SaPayload::parse(&sa.data).expect("an SA that parses").proposals[0].spi.clone()
}

/// The nonce (Nr) of a message-2 payload chain.
fn nonce(payloads: &[Payload]) -> Vec<u8> {
    payloads.iter().find(|p| p.payload_type == payload::NONCE).expect("a NONCE payload").data.clone()
}

/// The HASH payload (HASH(2)) of a message-2 payload chain.
fn hash(payloads: &[Payload]) -> Vec<u8> {
    payloads.iter().find(|p| p.payload_type == payload::HASH).expect("a HASH payload").data.clone()
}

/// The ID payload bodies (IDci, IDcr) of a message-2 payload chain, in order.
fn ids(payloads: &[Payload]) -> Vec<Vec<u8>> {
    payloads.iter().filter(|p| p.payload_type == payload::ID).map(|p| p.data.clone()).collect()
}

/// Draws replacement last cipher blocks from a seeded generator until one makes `genuine` -- its last block replaced,
/// the length unchanged -- authenticate as a copy of its message 1 (HASH(1) verifies and its fingerprint is
/// unchanged), using the lowest-level checks the full reader runs ([`phase2::parse_encrypted`] and
/// [`msgid::fingerprint`]). Returns the forged datagram and the number of tries. A last block put in place of the
/// sender's leaves the plaintext blocks before it as they were and decrypts to random octets (CBC), so this succeeds
/// when those octets match the `n` octets of the payload chain that block carries: once in 2^(8n) tries.
fn forge_last_block(w: &World, genuine: &[u8], seed: u64, cap: u64) -> (Vec<u8>, u64) {
    let (prf, skeyid_a, enc_key, block) = (w.client.prf, &w.client.skeyid_a, &w.client.enc_key, w.client.enc_block);
    let msgid = msgid_of(genuine);
    let iv0 = crypto1::phase2_iv(prf, &w.client.phase1_iv, msgid, block);
    let genuine_print = {
        let (_h, payloads, _n) = phase2::parse_encrypted(genuine, prf, skeyid_a, enc_key, block, &iv0).expect("the genuine message authenticates");
        msgid::fingerprint(msgid, &payloads)
    };
    let mut entropy = SeedEntropy::new(seed);
    for tries in 1..=cap {
        let mut candidate_block = [0u8; crypto1::AES_BLOCK];
        entropy.fill(&mut candidate_block);
        let candidate = with_last_block(genuine, &candidate_block);
        if let Ok((_h, payloads, _n)) = phase2::parse_encrypted(&candidate, prf, skeyid_a, enc_key, block, &iv0) {
            if msgid::fingerprint(msgid, &payloads) == genuine_print {
                return (candidate, tries);
            }
        }
    }
    panic!("no forgery found in {cap} tries");
}

/// R1 -- an identical duplicate of message 1 gets the message 2 held, byte for byte: the same SPI, nonce and HASH(2),
/// nothing drawn from the entropy ([`NoDraws`] guards the serving turn), and the keys of the new SA were taken once
/// from the [`HeldQuick`], never from the cache (the cache holds no key). Shows CRYPTOGRAPHIC EXPOSURE: NONE -- the same
/// ciphertext, no reuse of a key, nonce or SPI, nothing a third party learns.
#[test]
fn r1_an_identical_duplicate_gets_the_held_message_2_and_derives_nothing() {
    for floated in [false, true] {
        let w = World::new(floated);
        let (qm1, qi) = w.rekey(Primary, 0xB150);
        let mut held = w.hold(&qm1);
        let msgid = held.msgid();
        let keys = held.take_keys().expect("the keys of the new SA, held once");
        assert!(!held.keys_held(), "floated {floated}: the keys are taken once");
        let qm2 = held.qm2().to_vec();
        let (_answered, sent) = w.release(held);
        assert_eq!(sent, qm2, "floated {floated}: message 2 exactly as held");
        w.advance(ANSWER_SPACING);
        let (report, again) = w.serve(&[&qm1]);
        assert_eq!((report.answered_again, again.as_slice()), (1, [qm2.clone()].as_slice()), "floated {floated}: byte for byte");
        // The same SPI, nonce and HASH(2) at the payload level, and the keys held are that SA's.
        let iv = last_block(&qm1);
        let (first, second) = (decrypted(&w.gw, &qm2, &iv), decrypted(&w.gw, &again[0], &iv));
        assert_eq!((sa_spi(&first), nonce(&first), hash(&first)), (sa_spi(&second), nonce(&second), hash(&second)), "floated {floated}");
        assert_eq!(keys.local_spi, u32::from_be_bytes(sa_spi(&first).try_into().unwrap()), "floated {floated}: the held keys are the message-2 SA's");
        qi.complete_with_lifetime(&again[0]).expect("the gateway takes the duplicate's answer");
        assert_eq!(w.client.responder_state(msgid), Some(Answered), "floated {floated}");
    }
}

/// R2 -- a same-length copy under another last cipher block, its padding other octets, gets an encryption of message 2
/// of its own only when its last block still carries at least [`LAST_BLOCK_COVERED_MIN`] octets of the payload chain:
/// with 1 octet of padding (deep inside the bound) its content equals the first encryption's (SPI, nonce, HASH(2),
/// IDs -- nothing derived, only the IV differs), and that copy's own initiator takes it, not the genuine one's; with 13,
/// 14 or 15 octets of padding it is dropped as another message. Shows CRYPTOGRAPHIC EXPOSURE: a second ciphertext of
/// the same plaintext under an IV the gateway chose (>= 4 chain octets: only the key holder), argued in the report.
#[test]
fn r2_a_copy_with_other_padding_within_the_bound_shares_the_content_under_another_iv() {
    let w = World::new(false);
    let genuine = w.rekey_padded(1, 0xB250);
    let anew = repadded(&w.gw, &genuine, 0xA5);
    assert_eq!(anew.len(), genuine.len());
    assert_ne!(last_block(&anew), last_block(&genuine), "another last block");
    let (_answered, first) = w.release(w.hold(&genuine));
    w.advance(ANSWER_SPACING);
    let [second] = <[Vec<u8>; 1]>::try_from(w.serve(&[&anew]).1).expect("answered under its own last block");
    let (a, b) = (decrypted(&w.gw, &first, &last_block(&genuine)), decrypted(&w.gw, &second, &last_block(&anew)));
    assert_eq!((sa_spi(&a), nonce(&a), hash(&a), ids(&a)), (sa_spi(&b), nonce(&b), hash(&b), ids(&b)), "the same content, another IV");
    assert!(w.initiator(&genuine).complete_with_lifetime(&second).is_err(), "sealed under the copy's own last block");
    w.initiator(&anew).complete_with_lifetime(&second).expect("the copy's own initiator takes it");

    for p in [crypto1::AES_BLOCK - 3, crypto1::AES_BLOCK - 2, crypto1::AES_BLOCK - 1] {
        let w = World::new(false);
        let genuine = w.rekey_padded(p, 0xB260 + p as u64);
        w.release(w.hold(&genuine));
        w.advance(ANSWER_SPACING);
        let anew = repadded(&w.gw, &genuine, 0xA5);
        assert!(w.serve(&[&anew]).1.is_empty(), "padding {p}: no encryption of its own");
        assert_eq!(w.read(&anew), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "padding {p}");
    }
}

/// R3 -- altered last blocks and header-length lies, against an exchange already answered: a block appended with the
/// header length raised (a padding-only last block) is dropped as another message (the 4-octet bound: no covered
/// octets); the last cipher block replaced by random octets fails HASH(1) and is no message; and every header-length
/// lie is caught before any decryption -- [`IsakmpHeader::parse`] rejects a length that disagrees with the datagram, so
/// the length the guard reads ([`phase2::padding_len`] takes the whole datagram) is always the length the decryption
/// used. No copy under a new last block bypasses the 4-octet bound. Shows UNAUTHENTICATED ACCEPTANCE: NONE here (every
/// altered copy is dropped); the report states why no length disagreement is reachable.
#[test]
fn r3_altered_last_blocks_and_header_length_lies_never_bypass_the_bound() {
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB350);
    let (_answered, _qm2) = w.release(w.hold(&genuine));
    w.advance(ANSWER_SPACING);

    // (a) a block appended, the header length raised to match: a whole block of padding, no covered octets -> dropped.
    assert_eq!(w.read(&appended(&genuine, 0x5A)), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "a block appended");

    // (b) the last cipher block replaced by random octets, the length unchanged: HASH(1) fails -> not a message 1, nor
    // a message 3 (no sent variant's IV decrypts it to a HASH(3)).
    let replaced = with_last_block(&genuine, &[0x5A; crypto1::AES_BLOCK]);
    assert_eq!(replaced.len(), genuine.len(), "the length unchanged");
    assert_eq!(w.read(&replaced), Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), "a random replaced last block");

    // (c) header-length lies.
    let with_length = |message: &[u8], length: u32| {
        let mut lied = message.to_vec();
        lied[24..28].copy_from_slice(&length.to_be_bytes());
        lied
    };
    // smaller than the datagram, and larger than the datagram: the header's length disagrees with the buffer.
    let shorter = with_length(&genuine, genuine.len() as u32 - crypto1::AES_BLOCK as u32);
    let longer = with_length(&genuine, genuine.len() as u32 + crypto1::AES_BLOCK as u32);
    assert_eq!(w.read(&shorter), Classified::Ignored(Ignored::NotIsakmp), "a length smaller than the datagram");
    assert_eq!(w.read(&longer), Classified::Ignored(Ignored::NotIsakmp), "a length larger than the datagram");
    // a block appended but the header length NOT raised (it now lies smaller than the buffer): rejected the same way.
    let appended_unmatched = with_length(&appended(&genuine, 0x5A), genuine.len() as u32);
    assert_eq!(w.read(&appended_unmatched), Classified::Ignored(Ignored::NotIsakmp), "an appended block the header length does not cover");
    // a body not a multiple of the cipher block (one octet dropped, the header length corrected to the buffer so it
    // parses): the decryption refuses it -> no message.
    let mut ragged = genuine.clone();
    ragged.pop();
    let ragged = with_length(&ragged, ragged.len() as u32);
    assert_eq!(w.read(&ragged), Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), "a body not block-aligned");
}

/// R4 -- the cost of forging a last block the responder authenticates, grounding the 2^(8n) claim of the guard with
/// numbers: for a gateway message 1 whose last block carries n = 1 and n = 2 octets of the payload chain (padding 15
/// and 14), a seeded search finds a replaced last block that authenticates in about 2^8 and 2^16 tries. The found
/// forgery is confirmed through the full reader ([`World::read`]): it authenticates, yet -- carrying fewer than
/// [`LAST_BLOCK_COVERED_MIN`] chain octets -- it is dropped as another message, so it gets no encryption of its own.
/// Shows UNAUTHENTICATED ACCEPTANCE: the responder accepts a last block whose padding no HASH covers; what that buys an
/// injector is the first-copy race (R5), not a second variant here. For n = 3 and n = 4 the work is 2^24 and 2^32 (not
/// searched).
#[test]
fn r4_forging_an_authenticating_last_block_costs_two_to_the_eight_n() {
    for (n, seed, cap) in [(1usize, 0xB450u64, 1u64 << 16), (2, 0xB451, 1 << 22)] {
        let w = World::new(false);
        let genuine = w.rekey_padded(crypto1::AES_BLOCK - n, 0xB460 + n as u64);
        let (_answered, _qm2) = w.release(w.hold(&genuine));
        w.advance(ANSWER_SPACING);
        let (forged, tries) = forge_last_block(&w, &genuine, seed, cap);
        assert_ne!(last_block(&forged), last_block(&genuine), "a different last block");
        assert_eq!(forged.len(), genuine.len(), "the same length");
        // The report cites this count; it is deterministic for the seed.
        eprintln!("R4 n={n}: a forged last block that authenticates found in {tries} tries (about 2^{})", 8 * n);
        let expected = 1u64 << (8 * n);
        assert!(tries >= expected / 16 && tries <= expected * 16, "n={n}: {tries} tries, about 2^{}", 8 * n);
        // Confirmed through the full reader: it authenticates (reaches the copy path) but the 4-octet bound drops it.
        assert_eq!(w.read(&forged), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "n={n}: dropped by the bound");
    }
}

/// R5(a) -- an altered copy that arrives BEFORE the legitimate one, within the bound: the genuine message 1 is lost, a
/// forged copy (the genuine plus an appended block) is the FIRST copy read, which has no padding bound ([`read_message_1`]).
/// It is accepted and held, its message 2 sealed under the forged last block; the genuine initiator cannot take that
/// message 2, the forged copy's can. When the genuine message 1 arrives (its retransmission) with padding within the
/// bound (<= a block less 4) it gets an encryption of its own and completes, its message 3 recorded. Shows LOSS OF
/// AVAILABILITY: NONE in this case -- the exchange recovers; the limit case is the next test.
#[test]
fn r5a_a_forged_first_copy_is_held_and_the_genuine_recovers_within_the_bound() {
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB700);
    let forged = appended(&genuine, 0xA5);
    let held = w.hold(&forged);
    let msgid = held.msgid();
    let (_answered, qm2) = w.release(held);
    assert!(w.initiator(&genuine).complete_with_lifetime(&qm2).is_err(), "sealed under the forged last block");
    w.initiator(&forged).complete_with_lifetime(&qm2).expect("the forged copy's own initiator takes it");
    assert_eq!(w.client.responder_state(msgid), Some(Answered));
    assert_eq!(w.client.take_responder_events(Primary), Some(no_events(msgid)), "nothing proves it yet");
    w.advance(ANSWER_SPACING);
    let [second] = <[Vec<u8>; 1]>::try_from(w.serve(&[&genuine]).1).expect("the genuine recovers within the bound");
    let (qm3, ..) = w.initiator(&genuine).complete_with_lifetime(&second).expect("the genuine initiator completes");
    assert_eq!(w.read(&qm3), Classified::Message3 { msgid, read: Message3::First }, "its message 3 recorded");
}

/// R5(a), the limit -- the same forged first copy, but the genuine message 1's padding is 13 octets (below the
/// 4-octet bound): when it arrives it gets no encryption of its own and is dropped as another message, so the
/// exchange cannot complete. Shows LOSS OF AVAILABILITY of one Quick Mode, for an injector that saw the genuine
/// message 1 and has the capability (already assumed) to drop or delay it. A limit of the second encryption, not a
/// promise.
#[test]
fn r5a_the_recovery_of_the_genuine_after_a_forged_first_copy_is_a_limit_not_a_promise() {
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN + 1, 0xB710);
    let forged = appended(&genuine, 0xA5);
    let held = w.hold(&forged);
    let msgid = held.msgid();
    let (_answered, qm2) = w.release(held);
    assert!(w.initiator(&genuine).complete_with_lifetime(&qm2).is_err(), "the genuine cannot take the forged copy's message 2");
    w.advance(ANSWER_SPACING);
    assert!(w.serve(&[&genuine]).1.is_empty(), "the genuine message 1 gets no encryption of its own");
    assert_eq!(w.read(&genuine), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "dropped by the bound");
    assert_eq!(w.client.responder_state(msgid), Some(Answered), "answered, waiting for a proof that cannot come");
    assert_eq!(w.client.take_responder_events(Primary), Some(no_events(msgid)), "no proof: the exchange ends unproven (at the proof wait / answered bound)");
}

/// R5(b) -- the forged first copy made by a replaced last block (R4's search, n = 1): accepted and held exactly as
/// R5(a) (the first copy has no padding bound), its message 2 under the forged block, which the genuine initiator
/// cannot take. The genuine message 1, whose padding is 15 for the forgery to be an n = 1 one, is below the bound and
/// cannot recover: LOSS OF AVAILABILITY of one Quick Mode, with the cost of the forgery stated (about 2^8).
#[test]
fn r5b_a_forged_first_copy_from_a_replaced_last_block_holds_the_exchange() {
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - 1, 0xB720);
    let msgid = msgid_of(&genuine);
    // The search needs an exchange to read the forgery back against; build it on a throwaway world of the same keys
    // would differ, so forge against this world directly before anything is held (the search only reads, never holds).
    let (forged, tries) = forge_last_block(&w, &genuine, 0xF100, 1 << 16);
    eprintln!("R5(b): the n=1 forgery found in {tries} tries");
    assert!(tries <= 1 << 14, "an n=1 forgery is about 2^8 tries, found in {tries}");
    let held = w.hold(&forged);
    assert_eq!(held.msgid(), msgid);
    let (_answered, qm2) = w.release(held);
    assert!(w.initiator(&genuine).complete_with_lifetime(&qm2).is_err(), "sealed under the forged last block");
    w.initiator(&forged).complete_with_lifetime(&qm2).expect("the forged copy's own initiator takes it");
    w.advance(ANSWER_SPACING);
    assert!(w.serve(&[&genuine]).1.is_empty(), "the genuine message 1 (padding 15) cannot recover");
    assert_eq!(w.read(&genuine), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)));
    assert_eq!(w.client.take_responder_events(Primary), Some(no_events(msgid)), "no proof");
}

/// R5(c) -- a forged copy that arrives AFTER the exchange was answered by the genuine message 1: dropped as another
/// message, moving nothing -- the resend still sends the genuine encryption, the 200 ms spacing is untouched, and only
/// `other_messages` is counted. Shows LOSS OF AVAILABILITY: NONE -- the genuine exchange is unaffected.
#[test]
fn r5c_a_forged_copy_after_the_genuine_was_answered_moves_nothing() {
    let ms = Duration::from_millis;
    let mut w = World::new(false);
    w.client.rtt = RoundTrips::with_floor(ms(500));
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB730);
    let (mut answered, released) = w.release(w.hold(&genuine));
    w.advance(ANSWER_SPACING);
    let before = w.client.exchanges.responder_counters();
    assert_eq!(w.read(&appended(&genuine, 0xA5)), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "the forged copy dropped");
    let after = w.client.exchanges.responder_counters();
    assert_eq!(
        (after.other_messages - before.other_messages, after.answered_again - before.answered_again, after.copies_unanswered - before.copies_unanswered),
        (1, 0, 0),
        "only other_messages moves"
    );
    // A byte-identical genuine retransmission is still answered with the release's message 2 (the spacing not disturbed).
    w.advance(ms(300));
    let wire = Wire::default();
    assert!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "the resend at 500 ms");
    assert_eq!(wire.messages(false), [released.as_slice()], "the genuine encryption, the forged copy moved nothing");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.serve(&[&genuine]).1, [released.as_slice()], "a genuine copy still answered with the same message 2");
}

/// R6 -- exhaustion of the variants: two distinct valid last blocks fill the two [`QM2_VARIANTS`]; a third distinct
/// valid last block gets no room (`CopyNoRoom`). Byte-identical retransmissions of EITHER known copy are still answered
/// at once (after 200 ms) with that copy's own encryption; a message 3 under either context is recorded; the unasked
/// resend sends the variant handed out last; and an injected altered copy (an R3 shape) between moves nothing. Shows
/// LOSS OF AVAILABILITY: the report states that a gateway which re-pads every copy anew gets nothing for the copies past
/// the second (a byte-identical copy is always answered).
#[test]
fn r6_two_variants_fill_the_room_and_both_known_copies_are_served() {
    let ms = Duration::from_millis;
    let mut w = World::new(false);
    w.client.rtt = RoundTrips::with_floor(ms(500));
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB600);
    let copy_b = repadded(&w.gw, &genuine, 0xA5);
    let copy_c = repadded(&w.gw, &genuine, 0x5A);
    assert!(
        last_block(&copy_b) != last_block(&genuine) && last_block(&copy_c) != last_block(&genuine) && last_block(&copy_b) != last_block(&copy_c),
        "three distinct last blocks"
    );
    let (mut answered, v0) = w.release(w.hold(&genuine));
    let msgid = answered.msgid();
    w.advance(ANSWER_SPACING);
    let [v1] = <[Vec<u8>; 1]>::try_from(w.serve(&[&copy_b]).1).expect("a second variant");
    assert_ne!(v1, v0);
    w.advance(ANSWER_SPACING);
    assert_eq!(w.read(&copy_c), Classified::Ignored(Ignored::Responder(ResponderDrop::CopyNoRoom)), "a third last block fills no room");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.serve(&[&genuine]).1, [v0.as_slice()], "the first variant, byte for byte");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.serve(&[&copy_b]).1, [v1.as_slice()], "the second variant, byte for byte");
    let (qm3_0, ..) = w.initiator(&genuine).complete_with_lifetime(&v0).unwrap();
    let (qm3_1, ..) = w.initiator(&copy_b).complete_with_lifetime(&v1).unwrap();
    assert_eq!(w.read(&qm3_0), Classified::Message3 { msgid, read: Message3::First }, "message 3 under the first context");
    assert_eq!(w.read(&qm3_1), Classified::Message3 { msgid, read: Message3::Again }, "and under the second");
    w.advance(ANSWER_SPACING);
    assert_eq!(w.read(&appended(&genuine, 0x3C)), Classified::Ignored(Ignored::Responder(ResponderDrop::OtherMessage)), "an injected altered copy");
    w.advance(ANSWER_SPACING);
    let wire = Wire::default();
    assert!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), "the resend is due");
    assert_eq!(wire.messages(false), [v1.as_slice()], "the resend sends the variant handed out last; the injected copy moved nothing");
}

/// R7 -- the validation context of message 3 for each variant ACTUALLY SENT: a copy under a new valid last block that
/// arrives within 200 ms of the last answer (TooSoon) creates NO variant, so a message 3 under the IV that variant
/// WOULD have produced is not recorded; the same copy 200 ms later does create the variant, and then that message 3 IS
/// recorded. A message 3 under a sent variant's IV with a wrong HASH(3) is rejected and counted. Shows UNAUTHENTICATED
/// ACCEPTANCE: NONE -- a message 3 is recorded only under the last cipher block of a variant actually sent, and only
/// when its HASH(3) verifies.
#[test]
fn r7_a_message_3_is_recorded_only_under_a_variant_actually_sent() {
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB750);
    let held = w.hold(&genuine);
    let msgid = held.msgid();
    let (plaintext, ni, nr) = (held.qm2_plaintext().to_vec(), held.ni().to_vec(), held.nr().to_vec());
    let (_answered, _v0) = w.release(held);
    let copy = repadded(&w.gw, &genuine, 0xA5);
    // The IV the copy's variant would produce: a deterministic seal of the retained plaintext under the copy's last block.
    let would_be_iv = {
        let padded = crypto1::pad_to_block(&plaintext, w.client.enc_block);
        let ct = crypto1::cbc_encrypt(w.client.enc_block, &w.client.enc_key, &last_block(&copy), &padded).unwrap();
        crypto1::next_iv(&ct, w.client.enc_block)
    };
    let hash3 = quick::hash3(w.gw.prf, &w.gw.skeyid_a, msgid, &ni, &nr);
    let msg3 = message_3(&w.gw, msgid, hash3.clone(), &would_be_iv, 0);
    // Within 200 ms of the release: the copy is TooSoon and creates no variant.
    assert_eq!(w.read(&copy), Classified::Ignored(Ignored::Responder(ResponderDrop::CopyTooSoon)), "too soon: no variant made");
    let before = w.client.exchanges.responder_counters();
    assert_eq!(w.read(&msg3), Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), "its message 3 is not recorded: no sent variant has that IV");
    assert_eq!(w.client.exchanges.responder_counters().qm3_invalid - before.qm3_invalid, 1);
    assert!(w.client.take_responder_events(Primary).is_none_or(|e| !e.qm3_seen), "no qm3 fact");
    // 200 ms later the copy creates the variant and is answered; then the same message 3 is recorded.
    w.advance(ANSWER_SPACING);
    let [v1] = <[Vec<u8>; 1]>::try_from(w.serve(&[&copy]).1).expect("the copy answered now");
    assert_eq!(last_block(&v1), would_be_iv, "the variant's qm2 last block is the IV we computed");
    assert_eq!(w.read(&msg3), Classified::Message3 { msgid, read: Message3::First }, "now recorded");
    assert!(w.client.take_responder_events(Primary).unwrap().qm3_seen);
    // A message 3 under a sent variant's IV with a wrong HASH(3): rejected and counted.
    let wrong = message_3(&w.gw, msgid, vec![0x42; hash3.len()], &would_be_iv, 0);
    let before = w.client.exchanges.responder_counters();
    assert_eq!(w.read(&wrong), Classified::Ignored(Ignored::Responder(ResponderDrop::NotMessage3)), "a wrong HASH(3) rejected");
    assert_eq!(w.client.exchanges.responder_counters().qm3_invalid - before.qm3_invalid, 1);
}

/// R8 -- the first copy's padding facts as a table (documentation by test, not new behaviour): for a genuine message 1
/// with padding 0, 1, 12, 13 and 15, and with the padding made of non-zero octets (RFC 2409 Appendix B says the pad
/// SHOULD be zero bytes), the FIRST copy read is accepted and held in every case -- [`read_message_1`] never looks at
/// the padding. Shows UNAUTHENTICATED ACCEPTANCE: the first copy's padding (bytes no HASH covers) is not checked at all;
/// what that buys an injector is R5. Pinned here so a later decision to make the first copy strict is a deliberate
/// change of a named test.
#[test]
fn r8_the_first_copy_is_accepted_whatever_its_padding() {
    for (n, p) in [0usize, 1, 12, 13, 15].into_iter().enumerate() {
        let w = World::new(false);
        let genuine = w.rekey_padded(p, 0xB800 + n as u64);
        assert_eq!(padding_of(&w.gw, &genuine), p, "padding {p}");
        let held = w.hold(&genuine);
        assert_eq!(w.client.responder_state(held.msgid()), Some(Held), "padding {p}: the first copy is accepted and held");
    }
    // The padding made of non-zero octets (RFC 2409 Appendix B: it SHOULD be zero): still accepted as the first copy.
    let w = World::new(false);
    let genuine = w.rekey_padded(crypto1::AES_BLOCK - LAST_BLOCK_COVERED_MIN, 0xB8F0);
    let nonzero = repadded(&w.gw, &genuine, 0xA5);
    let held = w.hold(&nonzero);
    assert_eq!(w.client.responder_state(held.msgid()), Some(Held), "non-zero padding octets: still accepted");
}

/// The padding facts [`padding_facts`] reads from a message 1 (said at debug level 1 for the first copy, so that a live run
/// shows what a real gateway sends before anyone decides to require it): how many octets there are after the payload
/// chain and whether they are all zero. The gateway-side code pads with zero octets; a gateway that pads with other
/// octets reads as not all zero, and a message with none reads as zero octets, all zero.
#[test]
fn the_padding_of_a_message_1_is_counted_and_told_zero_or_not() {
    let facts = |w: &World, message: &[u8]| {
        let msgid = msgid_of(message);
        let iv0 = crypto1::phase2_iv(w.client.prf, &w.client.phase1_iv, msgid, w.client.enc_block);
        let (_h, payloads, _next) = phase2::parse_encrypted(message, w.client.prf, &w.client.skeyid_a, &w.client.enc_key, w.client.enc_block, &iv0).expect("authenticates");
        padding_facts(&w.client, message, &iv0, &payloads)
    };
    for (n, p) in [0usize, 1, 12, 15].into_iter().enumerate() {
        let w = World::new(false);
        let genuine = w.rekey_padded(p, 0xB900 + n as u64);
        assert_eq!(facts(&w, &genuine), Some((p, true)), "padding {p}: the gateway-side code pads with zero octets");
        if p > 0 {
            assert_eq!(facts(&w, &repadded(&w.gw, &genuine, 0xA5)), Some((p, false)), "padding {p}: other octets");
        }
    }
}

// ---- The ISAKMP SA deleted by the gateway ----

/// What a serving turn reads before a row of the tests below: the gateway's authenticated Delete of the ISAKMP SA, or a
/// datagram that only looks like it -- which must change nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IsakmpRead {
    /// The gateway's Delete of the ISAKMP SA: an Informational under the Phase 1, its HASH(1) right.
    Delete,
    /// The same with a byte of its first cipher block changed: decrypted, its HASH payload is not the one sent.
    Altered,
    /// Its HASH(1) computed under another SKEYID_a.
    OtherHash,
    /// The same short of its last cipher block, its header's length told so.
    Truncated,
    /// An authenticated Delete of an ESP SA nothing holds.
    EspDelete,
    /// An authenticated Delete of the ISAKMP SA of another cookie pair.
    OtherIsakmpSa,
}

const ISAKMP_READS: [IsakmpRead; 6] = [IsakmpRead::Delete, IsakmpRead::Altered, IsakmpRead::OtherHash, IsakmpRead::Truncated, IsakmpRead::EspDelete, IsakmpRead::OtherIsakmpSa];

/// The body of a Delete payload of `gw`'s ISAKMP SA (RFC 2408 §3.15: the cookie pair as its 16-octet SPI).
fn isakmp_delete_body(gw: &Phase1State) -> Vec<u8> {
    let mut body = IPSEC_DOI.to_be_bytes().to_vec();
    body.extend_from_slice(&[protocol::ISAKMP, 16, 0, 1]);
    body.extend_from_slice(&[gw.cky_i, gw.cky_r].concat());
    body
}

impl IsakmpRead {
    /// The datagram, as the gateway `gw` sends it.
    fn datagram(self, gw: &Phase1State) -> Vec<u8> {
        let delete = |gw: &Phase1State| gateway_informational(gw, 0x5E5E_0F01, &[(payload::DELETE, isakmp_delete_body(gw))]);
        let other = |edit: fn(&mut Phase1State)| {
            let mut other = gw.clone();
            edit(&mut other);
            other
        };
        match self {
            IsakmpRead::Delete => delete(gw),
            IsakmpRead::Altered => {
                let mut altered = delete(gw);
                altered[IsakmpHeader::LEN] ^= 0x01;
                altered
            }
            IsakmpRead::OtherHash => delete(&other(|o| o.skeyid_a[0] ^= 0xFF)),
            IsakmpRead::Truncated => {
                let mut short = delete(gw);
                short.truncate(short.len() - gw.enc_block);
                let length = short.len() as u32;
                short[24..28].copy_from_slice(&length.to_be_bytes());
                short
            }
            IsakmpRead::EspDelete => {
                let mut body = IPSEC_DOI.to_be_bytes().to_vec();
                body.extend_from_slice(&[protocol::ESP, 4, 0, 1, 0x7A, 0x5E, 0x0F, 0x03]);
                gateway_informational(gw, 0x5E5E_0F05, &[(payload::DELETE, body)])
            }
            IsakmpRead::OtherIsakmpSa => delete(&other(|o| o.cky_r[0] ^= 0xFF)),
        }
    }
}

impl World {
    /// One serving turn over `messages` that may answer an R-U-THERE (its ACK draws a Message ID): what it sent.
    fn serve_drawing(&self, messages: &[&[u8]]) -> Vec<Vec<u8>> {
        let wire = Wire::carrying(&messages.iter().map(|m| on_the_wire(&self.client, m)).collect::<Vec<_>>());
        informational::serve_turn(&wire, &self.client, &mut SeedEntropy::new(0x15A0), gateway(), 8, Duration::from_millis(20)).unwrap();
        wire.messages(self.client.floated)
    }

    /// `read`, read by a serving turn: nothing is sent for it, and the ISAKMP SA is over only for the Delete itself.
    #[track_caller]
    fn reads(&self, read: IsakmpRead) {
        assert!(self.serve_drawing(&[&read.datagram(&self.gw)]).is_empty(), "{read:?}: nothing answered for it");
        assert_eq!(self.client.isakmp_over(), read == IsakmpRead::Delete, "{read:?}: the ISAKMP SA over only by its authenticated Delete");
    }

    /// Each message 1 the inbox gives now answered and, accepted, released: what went. `over`: whether the gateway deleted
    /// the ISAKMP SA, so that the inbox gives none, whatever it kept.
    #[track_caller]
    fn answer_what_is_kept(&self, over: bool) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        let kept = self.client.take_peer_quick_modes();
        assert_eq!(kept.is_empty(), over, "the inbox gives {} message(s) 1", kept.len());
        for quick in kept {
            if let QuickVerdict::Accept(held) = self.answer(&quick) {
                sent.push(self.release(held).1);
            }
        }
        sent
    }
}

/// What would go under the ISAKMP SA after the read ([`nothing_goes_under_an_isakmp_sa_the_gateway_deleted_and_what_only_looks_like_its_delete_changes_nothing`]).
#[derive(Clone, Copy, Debug)]
enum UnderIt {
    /// The release of a message 2 held.
    Release,
    /// This side's resend of a message 2 released, due.
    Resend,
    /// A copy of the message 1 of an exchange answered, read once the spacing of two sendings passed.
    CopyOfMessage1,
    /// A new message 1 of the gateway's, read, then answered and released.
    NewMessage1,
    /// A message 1 kept before the read, taken after it, answered and released.
    Message1Kept,
    /// A message 1 taken before the read, answered and released after it.
    Message1Taken,
    /// A message 1 that waited for its family, offered again once the family is free, answered and released.
    Message1Deferred,
    /// The gateway's R-U-THERE: its ACK.
    RUThere,
    /// A repeat of the message a final message of ours answered: that final message again.
    FinalAgain,
    /// A Quick Mode of ours.
    OurQuickMode,
    /// An R-U-THERE of ours (a liveness probe).
    Probe,
}

/// Once the gateway's authenticated Delete of the ISAKMP SA is read, nothing of this side's goes out under it -- no datagram
/// built with its keys (RFC 2408 §5.15: the SAs a Delete lists "cannot be used with the transmitting entity") --: no message
/// 2 released (the release refused, the exchange cancelled as the ISAKMP SA's end ends it), none resent at its plan, none
/// for a copy of a message 1, no answer to a message 1 read after, kept before, taken before or deferred, no R-U-THERE-ACK,
/// no final message of ours again, no Quick Mode of ours (`PeerTornDown`, nothing sent), no R-U-THERE of ours
/// (`PeerTornDown`). Each row is played after each read: what only looks like that Delete -- altered, under another
/// SKEYID_a, short of a block, a Delete of an ESP SA, another ISAKMP SA's -- changes nothing, and the same row sends what it
/// always sent. Nothing a read itself sends.
#[test]
fn nothing_goes_under_an_isakmp_sa_the_gateway_deleted_and_what_only_looks_like_its_delete_changes_nothing() {
    use UnderIt::*;
    let ms = Duration::from_millis;
    let rows = [Release, Resend, CopyOfMessage1, NewMessage1, Message1Kept, Message1Taken, Message1Deferred, RUThere, FinalAgain, OurQuickMode, Probe];
    for (n, under) in rows.into_iter().enumerate() {
        for read in ISAKMP_READS {
            let case = format!("{under:?} after {read:?}");
            let over = read == IsakmpRead::Delete;
            let seed = 0xF200 + 0x10 * n as u64;
            let mut w = World::new(false);
            let sent: Vec<Vec<u8>> = match under {
                Release => {
                    let held = w.hold(&w.rekey(Primary, seed).0);
                    let (id, qm2) = (held.id(), held.qm2().to_vec());
                    w.reads(read);
                    let wire = Wire::default();
                    let released = (*held).release(&wire, &w.client, gateway(), w.clock.now());
                    if over {
                        assert_eq!(released.err(), Some(ReleaseError::IsakmpOver), "{case}");
                        assert_eq!(w.client.exchanges.responder_state_of(id), Some(ResponderState::Cancelled(EndReason::TornDown)), "{case}");
                    } else {
                        assert!(released.is_ok(), "{case}");
                        assert_eq!(wire.messages(false), std::slice::from_ref(&qm2), "{case}: message 2 as held");
                    }
                    wire.messages(false)
                }
                Resend => {
                    w.client.rtt = RoundTrips::with_floor(ms(500));
                    let (mut answered, _) = w.release(w.hold(&w.rekey(Primary, seed).0));
                    w.reads(read);
                    w.advance(ms(600));
                    let wire = Wire::default();
                    assert_eq!(answered.next_resend(w.clock.now()).is_some(), !over, "{case}: a resend planned only while the ISAKMP SA lives");
                    assert_eq!(answered.resend_due(w.clock.now(), &wire, gateway()).unwrap(), !over, "{case}");
                    wire.messages(false)
                }
                CopyOfMessage1 => {
                    let (qm1, _) = w.rekey(Primary, seed);
                    let (_answered, _) = w.release(w.hold(&qm1));
                    w.reads(read);
                    w.advance(ANSWER_SPACING);
                    let read_as = w.read(&qm1);
                    assert_eq!(read_as == Classified::Ignored(Ignored::IsakmpOver), over, "{case}: {read_as:?}");
                    w.advance(ANSWER_SPACING);
                    w.serve(&[&qm1]).1
                }
                NewMessage1 => {
                    w.reads(read);
                    let (qm1, _) = w.rekey(Primary, seed);
                    let read_as = w.read(&qm1);
                    let expected = if over { Classified::Ignored(Ignored::IsakmpOver) } else { Classified::PeerQuick { msgid: msgid_of(&qm1) } };
                    assert_eq!(read_as, expected, "{case}");
                    w.answer_what_is_kept(over)
                }
                Message1Kept => {
                    let (qm1, _) = w.rekey(Primary, seed);
                    assert_eq!(w.read(&qm1), Classified::PeerQuick { msgid: msgid_of(&qm1) }, "{case}");
                    w.reads(read);
                    w.answer_what_is_kept(over)
                }
                Message1Taken => {
                    let (qm1, _) = w.rekey(Primary, seed);
                    assert_eq!(w.read(&qm1), Classified::PeerQuick { msgid: msgid_of(&qm1) }, "{case}");
                    let [quick] = <[PeerQuick; 1]>::try_from(w.client.take_peer_quick_modes()).expect("one entry");
                    w.reads(read);
                    match w.answer(&quick) {
                        QuickVerdict::Accept(held) => vec![w.release(held).1],
                        QuickVerdict::Silent(silence) => {
                            assert_eq!((over, silence), (true, Silence::IsakmpOver), "{case}");
                            Vec::new()
                        }
                        other => panic!("{case}: {other:?}"),
                    }
                }
                Message1Deferred => {
                    let first = w.hold(&w.rekey(Primary, seed).0);
                    let (second, _) = w.rekey(Primary, seed + 1);
                    assert!(matches!(w.offer(&second), QuickVerdict::Silent(Silence::Deferred(DeferReason::Busy))), "{case}");
                    assert_eq!(w.client.park_responder(first.id()), Ok(Parked), "{case}");
                    w.advance(ACCEPT_SPACING);
                    w.reads(read);
                    w.answer_what_is_kept(over)
                }
                RUThere => {
                    w.reads(read);
                    let probe = informational::build_r_u_there(&w.gw, &mut SeedEntropy::new(seed), 7).unwrap();
                    w.serve_drawing(&[&probe])
                }
                FinalAgain => {
                    let (theirs, _) = w.rekey(Primary, seed);
                    w.client.finals.retain(&theirs, b"a final message of ours");
                    w.reads(read);
                    w.serve(&[&theirs]).1
                }
                OurQuickMode => {
                    w.reads(read);
                    let wire = Wire::default();
                    let outcome = quick::create_child_with_lifetime(&wire, &w.client, &mut SeedEntropy::new(seed), gateway(), GCM, None, OURS_V4, GATEWAYS_V4, 3600, ms(5));
                    assert_eq!(matches!(outcome, Err(crate::transport::DriverError::Ike(IkeError::PeerTornDown))), over, "{case}: {:?}", outcome.err());
                    wire.messages(false)
                }
                Probe => {
                    w.reads(read);
                    let wire = Wire::default();
                    let seen = informational::probe(&wire, &w.client, &mut SeedEntropy::new(seed), gateway(), 3, ms(5), 0x1111_1111, None).unwrap();
                    let expected = if over { informational::Liveness::PeerTornDown } else { informational::Liveness::NoReply };
                    assert_eq!(seen, expected, "{case}");
                    wire.messages(false)
                }
            };
            assert_eq!(sent.is_empty(), over, "{case}: {} datagrams sent", sent.len());
        }
    }
}

/// How an exchange of the responder's in progress ends ([`once_the_isakmp_sa_is_over_every_end_of_an_exchange_in_progress_is_the_isakmp_sas`]).
#[derive(Clone, Copy, Debug)]
enum EndBy {
    /// Answered, abandoned by the caller (no proof).
    Abandon,
    /// Answered, proven by the caller (its message 3).
    Prove,
    /// Answered, cancelled by the caller for the disconnect.
    Disconnect,
    /// Held, parked by the caller.
    Park,
    /// Held, past its hold bound.
    HoldBound,
    /// Answered, past its time.
    AnsweredBound,
}

/// Once the gateway's authenticated Delete of the ISAKMP SA is read, an exchange of the responder's in progress ends as that
/// end ends it -- cancelled, `TornDown` -- whatever ends it: the caller's abandon, a late proof, the disconnect, a park, the
/// hold bound, the answered one's time; that end is never overwritten by what comes after it. What only looks like that
/// Delete changes nothing: each end is what it always was.
#[test]
fn once_the_isakmp_sa_is_over_every_end_of_an_exchange_in_progress_is_the_isakmp_sas() {
    use EndBy::*;
    let torn_down = ResponderState::Cancelled(EndReason::TornDown);
    let rows = [
        (Abandon, ResponderState::Abandoned(EndReason::NoProof)),
        (Prove, ResponderState::Proven(Proof::Qm3)),
        (Disconnect, ResponderState::Cancelled(EndReason::Disconnect)),
        (Park, Parked),
        (HoldBound, Parked),
        (AnsweredBound, ResponderState::Abandoned(EndReason::Deadline)),
    ];
    for (n, (end, live)) in rows.into_iter().enumerate() {
        for read in ISAKMP_READS {
            let case = format!("{end:?} after {read:?}");
            let over = read == IsakmpRead::Delete;
            let w = World::new(false);
            let held = w.hold(&w.rekey(Primary, 0xF300 + n as u64).0);
            let (id, msgid) = (held.id(), held.msgid());
            let _answered = matches!(end, Abandon | Prove | Disconnect | AnsweredBound).then(|| w.release(held));
            w.reads(read);
            let ended = match end {
                Abandon => Some(w.client.conclude_responder(id, Outcome::Abandoned(EndReason::NoProof))),
                Prove => Some(w.client.conclude_responder(id, Outcome::Proven(Proof::Qm3))),
                Disconnect => Some(w.client.conclude_responder(id, Outcome::Cancelled(EndReason::Disconnect))),
                Park => Some(w.client.park_responder(id)),
                HoldBound => {
                    w.advance(PEER_QM_HOLD_MAX);
                    None
                }
                AnsweredBound => {
                    w.advance(ANSWERED_FOR);
                    None
                }
            };
            let expected = if over { torn_down } else { live };
            if let Some(ended) = ended {
                assert_eq!(ended, Ok(expected), "{case}");
            }
            assert_eq!(w.client.responder_state(msgid), Some(expected), "{case}");
            assert_eq!(w.client.responder_pending(Primary), None, "{case}: nothing in progress");
            // Nothing asked after it overwrites that end.
            let again = w.client.conclude_responder(id, Outcome::Cancelled(EndReason::Disconnect));
            assert!(again.is_err(), "{case}: {again:?}");
            assert_eq!(w.client.responder_state(msgid), Some(expected), "{case}: never overwritten");
        }
    }
}
