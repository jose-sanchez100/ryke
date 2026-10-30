//! IKEv1 Quick Mode (RFC 2409 §5.5) — negotiates an ESP CHILD SA under the
//! Phase-1 SKEYIDs. Both the initiator and responder halves are provided; PSK,
//! no client IDs (the SA protects the tunnel endpoints). PFS is optional (the
//! `_with_pfs` initiator entry point / automatic on the responder side,
//! gated on whether the initiator's ESP proposal carries a GROUP DESCRIPTION
//! attribute) -- see the PFS section below.
//!
//! ```text
//! I → HDR*, HASH(1), SA, Ni, [KE]
//! R → HDR*, HASH(2), SA, Nr, [KE]
//! I → HDR*, HASH(3)
//! ```
//!
//! `HASH(1) = prf(SKEYID_a, M-ID | SA | Ni [| KE])`,
//! `HASH(2) = prf(SKEYID_a, M-ID | Ni_b | SA | Nr [| KE])`,
//! `HASH(3) = prf(SKEYID_a, 0 | M-ID | Ni_b | Nr_b)`.
//!
//! The ESP cipher is algorithm-agile (any [`SkCipher`] the caller picks --
//! AEAD or classic-CBC-with-separate-HMAC), the same cipher catalog
//! [`crate::esp::EspSa`] implements for IKEv2. KEYMAT is a single
//! `enc_key_len + salt_len + integ_key_len`-byte blob per SPI, derived from
//! `SKEYID_d` and the Quick-Mode nonces (no PFS) or additionally the
//! Quick-Mode DH shared secret (PFS, RFC 2409 §5.5's `g(qm)^xy` variant --
//! see [`crypto1::keymat_pfs`]). Unlike IKEv2 (where PFS only ever applies at
//! a later `CREATE_CHILD_SA` rekey -- see [`crate::ikev2::rekey`]), IKEv1
//! Quick Mode negotiates PFS on the *initial* Phase-2 exchange, so it's
//! testable at connect time.
//!
//! # SA lifetimes: negotiated here, counted by the caller
//!
//! A lifetime can be stated in seconds and in kilobytes, several pairs at once
//! ("100 MB or 24 hours": RFC 2407 §4.5.2; RFC 2409 App. A for Phase 1; the
//! DOI's §4.5 says of a Duration only that it defines "either a number of
//! seconds, or a number of Kbytes that can be protected" -- that the SA ends at
//! whichever comes first is the usual reading of "either ... or", not a rule the
//! RFCs spell out). This crate does not carry the ESP data plane (the caller runs
//! the traffic; [`crate::esp::EspSa`] only seals and opens what it is handed, and
//! stops at its sequence number, never at a byte count), so it negotiates a limit
//! and **hands it over** without counting against it (test: `esp`'s
//! `an_esp_sa_holds_no_byte_counter_and_no_lifetime`): the limit is a
//! [`SaLifetime`], and renewing the SA ahead of it, and ceasing to use it at it,
//! are the caller's -- each of the two limits on its own, the SA ending at
//! whichever is reached first, and every SA counted separately.
//!
//! **Phase 1** does not accept a volume limit at all, and that is settled: an
//! ISAKMP SA is limited in seconds only. A transform that states a kilobytes pair
//! is passed over by a responder (another transform of the offer is taken if
//! there is one; none is `NoProposalChosen`), and an answer whose transform states
//! one is refused by an initiator (`NoProposalChosen`), in Aggressive and in Main
//! Mode, rather than taken and then ignored (tests: `phase1`'s
//! `..states_a_volume_limit..`). This is a limit of this implementation, not of the
//! RFC: RFC 2409 App. A allows the pair, and the bytes an ISAKMP SA protects are
//! ones this crate does handle -- counting them is future work, not something the
//! protocol rules out. A pair that cannot be read stays `MalformedPayload`.
//!
//! **Phase 2, as an initiator**, offers one seconds pair and nothing else, so it
//! never asks the peer to hold it to a volume. A kilobytes pair in the answer is
//! the peer's own limit on the SA (RFC 2407 §4.5.4: a responder may complete the
//! negotiation but "use a shorter lifetime than what was offered"), and it is held,
//! not dropped: [`QuickInitiator::complete_with_lifetime`],
//! [`rekey_child_with_lifetime`] and its IPv6 counterparts, and
//! `Established::p2_lifetime_kilobytes` return it beside the seconds. It is never
//! read as seconds, whatever its position among the pairs; the seconds are still
//! the responder's own, never beyond what was offered (28800, the DOI default,
//! when it states none); and it changes nothing else of the exchange -- message 3
//! and the keys are those of the same answer without it. A pair that is not well
//! formed (Type, then a Duration that is not zero, empty or absurdly wide; no two
//! values for one unit) ends the exchange (tests:
//! `quick_mode_initiator_holds_the_volume_limit_the_answer_states` and
//! `a_rekey_or_a_new_ipv6_child_sa_hands_over_the_volume_limit_the_gateway_states`).
//!
//! The responder may state its limits in a **RESPONDER-LIFETIME** Notify
//! instead (RFC 2407 §4.5.4 says it SHOULD, if it wishes to notify the initiator
//! of a shorter lifetime; §4.6.3.1 gives the format), and a FortiGate states its
//! volume limit only that way,
//! its transform stating seconds alone. Message 2's Notifies are read once
//! HASH(2) has proved them the peer's, and before message 3 is built: each
//! unit a well-formed one states shortens the one the transform left us with,
//! or is added when there was none -- never lengthens it, and never counts as
//! the other unit. One that is cut short, is outside the IPsec DOI, is for
//! another protocol or names another SA than the one negotiated (by SPI, or by
//! ISAKMP cookies), whose data is not lifetime pairs alone, or that disagrees
//! with another, is `MalformedPayload` and ends the exchange: no message 3, no
//! SA, and for a rekey no Delete of the SA in use.
//! Only the authenticated peer can cause that. What this does not do: take a
//! RESPONDER-LIFETIME sent outside message 2 (an Informational, say), or one
//! for the ISAKMP SA (tests: `a_responder_lifetime_notify_..` and
//! `a_rekey_or_a_new_ipv6_child_sa_takes_the_responder_lifetime_notify_..`).
//!
//! **Phase 2, as a responder**, grants the volume limit it is offered, as stated,
//! and hands it over: the answer's transform carries its seconds pair (the
//! offer's, or its own 3600 when the offer states none) followed by the
//! kilobytes pair, and [`QuickResponder::negotiated_lifetime`] returns both. It
//! never lengthens what it was offered (RFC 2409 §5 is the only RFC text
//! against a responder changing an offer, "Responders MUST NOT modify attributes
//! of any offer, attribute encoding excepted"; RFC 2407 §4.5.4 carves out the
//! shorter lifetime, "a shorter lifetime than what was offered"; "never longer"
//! is this side's reading of the two together), a limit of its own
//! ([`respond_quick_capped`]) shortens the granted volume, and is stated even when
//! the offer had none. So an offer that includes a volume limit is no longer taken
//! as though it had none, and no limit is accepted in order to be forgotten: the
//! one that runs the data plane holds the SA to what was granted, as for the
//! initiator. The bundled `ikev1::server::Server` states the limit and exposes
//! it (`Server::child_lifetime`) but, having no data plane, does not itself
//! enforce it -- as it enforces no lifetime at all (tests:
//! `quick_mode_responder_grants_the_volume_limit_it_is_offered_and_hands_it_over`
//! and `a_responder_with_a_volume_limit_of_its_own_shortens_what_it_grants_and_never_lengthens_it`).

use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::crypto1::{self, Prf};
use super::exchange::{self as table, Attribution, AwaitedQuick, Classified};
use super::informational;
use super::isakmp::{self, exchange, payload, IsakmpHeader, Payload};
use super::msgid::{MidEnd, MidKind, MidRecord, MidState};
use super::payloads::{
    id_type, life, life_duration_value, parse_attributes, protocol, AttrValue, Attribute, Id, Proposal, SaPayload, Transform, IPSEC_DOI,
    SIT_IDENTITY_ONLY,
};
use super::phase1::Phase1State;
use super::phase2;
use super::rtt;
use crate::crypto::{DhGroup, IntegAlgorithm};
use crate::debug::ike_debug;
use crate::entropy::Entropy;
use crate::error::IkeError;
use crate::esp::{ChildSa, EspSa};
use crate::ikev2::natt::{unwrap_ike_4500, wrap_ike_4500};
use crate::ikev2::payload::transform_id;
use crate::ikev2::sk::SkCipher;
use crate::transport::{DriverError, IkeSocket};
use zeroize::Zeroize;

/// One direction's derived ESP key material -- cipher-tagged so the caller
/// (e.g. a kernel XFRM installer) knows how to interpret `enc`/`integ`
/// without re-deriving or re-negotiating anything. Zeroized on drop; `Debug`
/// never prints the raw bytes.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct ChildKeyMaterial {
    #[zeroize(skip)]
    pub cipher: SkCipher,
    pub enc: Vec<u8>,
    pub integ: Vec<u8>,
}

impl std::fmt::Debug for ChildKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildKeyMaterial")
            .field("cipher", &self.cipher)
            .field("enc", &format_args!("[{} bytes REDACTED]", self.enc.len()))
            .field("integ", &format_args!("[{} bytes REDACTED]", self.integ.len()))
            .finish()
    }
}

/// The result of a completed CHILD SA rekey: the new SPIs plus both
/// directions' fresh key material, ready for a caller to install as the
/// data plane's new SAs (this crate never installs kernel state itself --
/// see [`crate::esp::EspSa`]'s own doc for why).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyedChild {
    pub local_spi: u32,
    pub peer_spi: u32,
    pub key_out: ChildKeyMaterial,
    pub key_in: ChildKeyMaterial,
}

/// What a Quick Mode negotiated as the limit of one ESP SA (RFC 2407 §4.5): a
/// lifetime in seconds and, when one was stated, one in kilobytes. The two are
/// independent limits, and the SA ends at whichever is reached first (the usual
/// reading of "100 MB or 24 hours", RFC 2407 §4.5.2). This crate does not carry
/// the data plane, so it cannot count either: it hands them over, and the
/// caller that runs the traffic is the one that renews the SA ahead of them and
/// stops using it at the last (see the module's "SA lifetimes" section).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaLifetime {
    /// Seconds. The DOI default (28800) when nothing stated a time limit, and
    /// never more than what the initiator offered.
    pub seconds: u32,
    /// Kilobytes protected, when a limit in volume was stated. A kilobyte is
    /// the unit the peer counted in: RFC 2407 does not say whether that is 1000
    /// or 1024 octets, and a caller that must not protect more than the peer's
    /// count reads it as 1000.
    pub kilobytes: Option<u32>,
}

/// IPsec ESP SA attribute types (RFC 2407 §4.5) — a *different* registry from the
/// Phase-1 IKE attributes: here KEY_LENGTH is 6, not 14.
pub(super) mod esp_attr {
    pub const LIFE_TYPE: u16 = 1;
    pub const LIFE_DURATION: u16 = 2;
    /// PFS group -- present on the ESP proposal transform only when PFS is
    /// wanted; its mere presence is the signal both `initiate_quick_with_pfs`
    /// and `respond_quick` key off of. The two RFCs number this attribute
    /// differently: RFC 2407 §4.5 gives Group Description as type 3, RFC 2409
    /// Appendix A as type 4 (the Phase-1 `GROUP_DESC`, `payloads::attr::GROUP_DESC`,
    /// is 4). Quick Mode here sends and reads 3 on the wire.
    pub const GROUP_DESC: u16 = 3;
    pub const ENCAP_MODE: u16 = 4;
    pub const KEY_LENGTH: u16 = 6;
    /// Separate integrity algorithm for a classic (non-AEAD) cipher (RFC 2407
    /// §4.5) -- absent for an AEAD cipher, which needs no separate check.
    pub const AUTH_ALGORITHM: u16 = 5;
}
pub(super) const ENCAP_TUNNEL: u16 = 1;
/// UDP-encapsulated tunnel mode (RFC 3947 §5.1's UDP-Encapsulated-Tunnel, 3,
/// registered in §9, as opposed to the legacy private-range 61443 some pre-RFC
/// drafts used) --
/// used instead of `ENCAP_TUNNEL` whenever `Phase1State::floated` is `true`,
/// mirroring isakmpd's own `ike_quick_mode.c` switch (confirmed by reading
/// it: it selects the RFC-final value there too, never the draft one, since
/// this crate only advertises the RFC 3947 Vendor ID -- see
/// `phase1::NATT_RFC_VENDOR_ID`'s doc).
pub(super) const UDP_ENCAP_TUNNEL: u16 = 3;
/// RFC 2407 §4.5: the lifetime of an SA that states none.
pub(super) const DEFAULT_LIFE_SECONDS: u32 = 28_800;
/// What a responder here grants an offer that states no lifetime in seconds --
/// its own policy, and shorter than [`DEFAULT_LIFE_SECONDS`], which RFC 2407
/// §4.5.4 lets it be.
const RESPONDER_LIFE_SECONDS: u32 = 3600;
/// The attributes a responder may change on its own (RFC 2407 §4.5.4), hence
/// the ones an answer is not compared on.
pub(super) const LIFETIME_ATTRS: [u16; 2] = [esp_attr::LIFE_TYPE, esp_attr::LIFE_DURATION];

/// This registry (RFC 2407 §4.5's ESP `AUTH_ALGORITHM` attribute values) is
/// numbered independently of IKEv2's own INTEG transform IDs
/// ([`crate::ikev2::payload::transform_id::AUTH_HMAC_SHA2_256_128`] etc.) --
/// e.g. HMAC-SHA2-256 is value 5 here but transform ID 12 there. Confirmed
/// against a real FortiGate's own IKE debug log (`type = AUTH_ALG,
/// val=SHA2_256`, ESP_AES_CBC proposal).
fn esp_auth_algorithm(integ: IntegAlgorithm) -> u16 {
    match integ {
        IntegAlgorithm::HmacMd5_96 => 1,
        IntegAlgorithm::HmacSha1_96 => 2,
        IntegAlgorithm::HmacSha2_256_128 => 5,
        IntegAlgorithm::HmacSha2_384_192 => 6,
        IntegAlgorithm::HmacSha2_512_256 => 7,
    }
}

fn integ_from_esp_auth_algorithm(v: u16) -> Option<IntegAlgorithm> {
    match v {
        1 => Some(IntegAlgorithm::HmacMd5_96),
        2 => Some(IntegAlgorithm::HmacSha1_96),
        5 => Some(IntegAlgorithm::HmacSha2_256_128),
        6 => Some(IntegAlgorithm::HmacSha2_384_192),
        7 => Some(IntegAlgorithm::HmacSha2_512_256),
        _ => None,
    }
}

/// The ESP transform ID for `cipher` -- the same unified IANA "Transform Type
/// 1" numbering [`transform_id`] already uses for IKEv2 (RFC 4835/8221
/// unified the IKEv1 ESP and IKEv2 registries for every algorithm `ryke`
/// implements), just narrowed to `u8` for IKEv1's `Transform::transform_id` field.
fn esp_transform_id(cipher: SkCipher) -> u8 {
    (match cipher {
        SkCipher::Aes128Gcm | SkCipher::Aes192Gcm | SkCipher::Aes256Gcm => transform_id::AES_GCM_16,
        SkCipher::ChaCha20Poly1305 => transform_id::CHACHA20_POLY1305,
        SkCipher::Aes128Cbc(_) | SkCipher::Aes192Cbc(_) | SkCipher::Aes256Cbc(_) => transform_id::AES_CBC,
        SkCipher::TripleDesCbc(_) => transform_id::TRIPLE_DES,
    }) as u8
}

fn find(ps: &[Payload], t: u8) -> Option<&Payload> {
    ps.iter().find(|p| p.payload_type == t)
}

/// The limits one transform states, each `None` when it states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StatedLifetime {
    pub(super) seconds: Option<u32>,
    pub(super) kilobytes: Option<u32>,
}

/// The SA lifetime, in seconds and in kilobytes, that `t` states -- each `None`
/// when it states no such limit. RFC 2407 §4.5: an SA Life Duration "MUST always
/// follow an SA Life Type which describes the units of duration" (seconds or
/// kilobytes); §4.5.2: a list "MUST" be parsed when it carries several such
/// pairs (e.g. 100 MB *or* 24 hours), so long as they don't conflict; §4.5.3: a
/// Type we don't define aborts the negotiation. Errors are `MalformedPayload`: a
/// Type that is not immediately followed by its Duration, a Duration with no
/// Type, a Type that is not a basic attribute or not seconds/kilobytes, a
/// Duration that is empty, wider than eight octets or zero, and two different
/// durations for one unit. The two limits are independent: neither is ever read
/// as the other, whatever their order -- see the module's "SA lifetimes"
/// section.
pub(super) fn stated_lifetime(t: &Transform) -> Result<StatedLifetime, IkeError> {
    stated_lifetime_in(&t.attributes)
}

/// [`stated_lifetime`] over a bare attribute list -- a transform's, or the data
/// of a RESPONDER-LIFETIME Notify ([`responder_lifetime`]).
fn stated_lifetime_in(attributes: &[Attribute]) -> Result<StatedLifetime, IkeError> {
    let (mut seconds, mut kilobytes): (Option<u32>, Option<u32>) = (None, None);
    let mut pending: Option<u16> = None;
    for a in attributes {
        if pending.is_some() && a.attr_type != esp_attr::LIFE_DURATION {
            return Err(IkeError::MalformedPayload("SA Life Type not immediately followed by its SA Life Duration"));
        }
        match a.attr_type {
            esp_attr::LIFE_TYPE => match a.value {
                AttrValue::Short(kind @ (life::SECONDS | life::KILOBYTES)) => pending = Some(kind),
                AttrValue::Short(_) => return Err(IkeError::MalformedPayload("unsupported SA Life Type")),
                AttrValue::Long(_) => return Err(IkeError::MalformedPayload("SA Life Type sent as a variable-length attribute")),
            },
            esp_attr::LIFE_DURATION => {
                let Some(kind) = pending.take() else {
                    return Err(IkeError::MalformedPayload("SA Life Duration with no SA Life Type before it"));
                };
                let value = life_duration_value(&a.value).ok_or(IkeError::MalformedPayload("SA Life Duration of unusable length"))?;
                if value == 0 {
                    return Err(IkeError::MalformedPayload("SA Life Duration of zero"));
                }
                let slot = if kind == life::SECONDS { &mut seconds } else { &mut kilobytes };
                match *slot {
                    Some(previous) if previous != value => return Err(IkeError::MalformedPayload("conflicting SA Life Durations for one unit")),
                    _ => *slot = Some(value),
                }
            }
            _ => {}
        }
    }
    if pending.is_some() {
        return Err(IkeError::MalformedPayload("SA Life Type not immediately followed by its SA Life Duration"));
    }
    Ok(StatedLifetime { seconds, kilobytes })
}

/// The lifetime an already-validated answer (`ps`, see [`check_answer`]) leaves
/// us with. RFC 2407 §4.5.4: the responder may complete the negotiation but "use a
/// shorter lifetime than what was offered" -- so its seconds pair (28800
/// seconds, the DOI default, when it states none) counts, but never beyond
/// `offered`: what we offered is our own limit, and a longer answer only says
/// the peer would keep the SA longer. A kilobytes pair is not a number of
/// seconds, and is not lost either: it is the volume limit the SA was granted
/// under, held as stated. What we offer states seconds only, so a volume limit
/// in an answer is one the peer added -- only ever a shorter life for the SA,
/// which is what §4.5.4 lets a responder do. `offered` is also what an answer we
/// can't read leaves us with. `phase1::negotiated_p1_lifetime` is the Phase-1
/// counterpart, which has no default lifetime to fall back on and no volume.
fn negotiated_p2_lifetime(ps: &[Payload], offered: u32) -> SaLifetime {
    let unread = SaLifetime { seconds: offered, kilobytes: None };
    let Ok(sa) = single_sa(ps) else { return unread };
    let Some(transform) = sa.proposals.first().and_then(|p| p.transforms.first()) else { return unread };
    let Ok(stated) = stated_lifetime(transform) else { return unread };
    SaLifetime { seconds: stated.seconds.unwrap_or(DEFAULT_LIFE_SECONDS).min(offered), kilobytes: stated.kilobytes }
}

/// RFC 2407 §4.6.3.1's RESPONDER-LIFETIME status Notify Message Type.
pub(super) const RESPONDER_LIFETIME: u16 = 24576;

/// The lifetime the RESPONDER-LIFETIME Notifies of an authentic message 2
/// (`ps`) state for the SA it answers, each unit `None` when none states it.
/// RFC 2407 §4.5.4: a responder that shortens the lifetime and wishes to notify
/// the initiator "SHOULD" send one in the exchange carrying its SA payload, and a
/// FortiGate states its volume limit this way only, its transform stating
/// seconds alone. Per §4.6.3.1 the
/// Notify's DOI is the IPsec DOI, its Protocol ID that of the chosen SA (ESP,
/// the only one offered), its SPI "the sender's inbound IPSEC SPI" -- the
/// `peer_spi` this answer chose -- "or the ISAKMP cookies" (16 octets, those
/// of the ISAKMP SA the exchange runs under: in a Quick Mode that negotiates
/// one SA they can name no other), and its data an attribute list of lifetime
/// pairs, read by the rules of a transform's ([`stated_lifetime_in`]), with
/// nothing else in it. Notifies of other types are left alone, as before.
///
/// Every departure from that is `MalformedPayload`: a Notify cut short, one in
/// another DOI or for another protocol, one naming another SA (another SPI,
/// our own inbound one included, or other cookies), an attribute list that
/// does not parse, is empty, holds anything but lifetime pairs or breaks their
/// rules, and two Notifies stating different values for one unit (§4.5.2:
/// conflicting lifetimes are not taken). The caller has already verified
/// HASH(2), which covers these payloads, so only the authenticated peer can
/// cause this; it is not passed over, since that would leave the SA with no
/// limit where the gateway holds one.
fn responder_lifetime(ps: &[Payload], peer_spi: u32, cky_i: [u8; 8], cky_r: [u8; 8]) -> Result<StatedLifetime, IkeError> {
    let malformed = |why: &'static str| {
        ike_debug!("Quick Mode: RESPONDER-LIFETIME refused: {why}");
        IkeError::MalformedPayload(why)
    };
    let mut held = StatedLifetime { seconds: None, kilobytes: None };
    for body in ps.iter().filter(|p| p.payload_type == payload::NOTIFY).map(|p| p.data.as_slice()) {
        let Some(fixed) = body.get(..8) else {
            // Too short to carry a Notify Message Type, so not known to be a
            // RESPONDER-LIFETIME -- but not a well-formed Notify of any type
            // either, and one that may have been meant as one.
            return Err(malformed("Notify shorter than its fixed fields"));
        };
        if u16::from_be_bytes([fixed[6], fixed[7]]) != RESPONDER_LIFETIME {
            continue;
        }
        if u32::from_be_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]) != IPSEC_DOI {
            return Err(malformed("RESPONDER-LIFETIME outside the IPsec DOI"));
        }
        if fixed[4] != protocol::ESP {
            return Err(malformed("RESPONDER-LIFETIME for a protocol this Quick Mode did not negotiate"));
        }
        let spi_size = usize::from(fixed[5]);
        let Some(spi) = body.get(8..8 + spi_size) else {
            return Err(malformed("RESPONDER-LIFETIME SPI runs past the Notify"));
        };
        let cookies: Vec<u8> = cky_i.iter().chain(&cky_r).copied().collect();
        let names_this_sa = match spi_size {
            4 => spi == peer_spi.to_be_bytes(),
            16 => spi == cookies.as_slice(),
            _ => return Err(malformed("RESPONDER-LIFETIME SPI neither four nor sixteen octets")),
        };
        if !names_this_sa {
            return Err(malformed("RESPONDER-LIFETIME for an SA other than the one this Quick Mode negotiated"));
        }
        let attributes = parse_attributes(&body[8 + spi_size..]).map_err(|_| malformed("RESPONDER-LIFETIME attribute list cut short"))?;
        if attributes.is_empty() {
            return Err(malformed("RESPONDER-LIFETIME stating no lifetime"));
        }
        if attributes.iter().any(|a| !LIFETIME_ATTRS.contains(&a.attr_type)) {
            return Err(malformed("RESPONDER-LIFETIME carrying an attribute that is not a lifetime"));
        }
        let stated = stated_lifetime_in(&attributes)?;
        for (slot, value) in [(&mut held.seconds, stated.seconds), (&mut held.kilobytes, stated.kilobytes)] {
            match (*slot, value) {
                (Some(previous), Some(value)) if previous != value => return Err(malformed("RESPONDER-LIFETIME Notifies that disagree")),
                (_, Some(value)) => *slot = Some(value),
                (_, None) => {}
            }
        }
    }
    Ok(held)
}

/// `negotiated` shortened by what a RESPONDER-LIFETIME `stated`: each unit on
/// its own, the lower of the two, and a limit `negotiated` lacks taken as
/// stated -- never lengthened, and never one unit read as or added to the
/// other.
fn shortened(negotiated: SaLifetime, stated: StatedLifetime) -> SaLifetime {
    let lower = |a: Option<u32>, b: Option<u32>| match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    SaLifetime {
        seconds: stated.seconds.map_or(negotiated.seconds, |s| negotiated.seconds.min(s)),
        kilobytes: lower(negotiated.kilobytes, stated.kilobytes),
    }
}

/// The one SA payload of a Quick Mode message (RFC 2409 §5.5 also shows a Quick
/// Mode negotiating several SAs, SA0 and SA1; exactly one is this side's own
/// rule): a message with none is `MissingPayload`, with several `NoProposalChosen`
/// -- which of them was meant is not ours to guess.
fn single_sa(ps: &[Payload]) -> Result<SaPayload, IkeError> {
    let mut sas = ps.iter().filter(|p| p.payload_type == payload::SA);
    let first = sas.next().ok_or(IkeError::MissingPayload("SA"))?;
    if sas.next().is_some() {
        return Err(IkeError::NoProposalChosen);
    }
    SaPayload::parse(&first.data)
}

pub(super) fn qm_header(cky_i: [u8; 8], cky_r: [u8; 8], msgid: u32) -> IsakmpHeader {
    IsakmpHeader {
        init_cookie: cky_i,
        resp_cookie: cky_r,
        next_payload: payload::NONE,
        version: IsakmpHeader::VERSION_1_0,
        exchange_type: exchange::QUICK,
        flags: 0,
        message_id: msgid,
        length: 0,
    }
}

/// An ESP SA proposal carrying our inbound SPI under `cipher`, tunnel mode --
/// a well-formed proposal a peer like strongSwan (or a real gateway, e.g. a
/// FortiGate demanding ESP_AES_CBC/HMAC-SHA2-256 rather than the AES-GCM this
/// module used to hardcode) will select, given the right `cipher`. Carries a
/// KEY_LENGTH attribute for every cipher except 3DES (fixed-size, no
/// KEY_LENGTH by convention) and, for a classic (non-AEAD) cipher, a separate
/// AUTH_ALGORITHM attribute (an AEAD cipher needs no separate integrity
/// check, so gets none). When `pfs_group` is `Some`, also carries a GROUP
/// DESCRIPTION attribute naming the DH group PFS will use -- the signal the
/// peer keys its own PFS participation off of. `floated` (RFC 3947, see
/// `phase1::Phase1State::floated`'s doc) switches the ENCAP_MODE attribute to
/// [`UDP_ENCAP_TUNNEL`] instead of [`ENCAP_TUNNEL`] -- this is purely a
/// declaration on the wire; the actual UDP-in-ESP framing is entirely a
/// kernel XFRM matter on the `free-vpn-v2` side (`daemon::xfrm::apply_natt`),
/// unaffected by this attribute's value either way.
fn esp_sa(spi: u32, cipher: SkCipher, pfs_group: Option<DhGroup>, floated: bool, life_duration: u32) -> SaPayload {
    let encap_mode = if floated { UDP_ENCAP_TUNNEL } else { ENCAP_TUNNEL };
    esp_sa_numbered(spi, 1, 1, cipher, pfs_group, encap_mode, SaLifetime { seconds: life_duration, kilobytes: None })
}

/// The one ESP transform `esp_sa` proposes (and a responder here answers)
/// for `cipher`, `pfs_group` and `encap_mode`, seconds-lifetime `life_duration`,
/// numbered `num`. It is also what a transform must equal, lifetimes apart, for
/// [`select_offer`] to take it: each attribute once, basic-encoded, and no
/// attribute that isn't part of the suite.
pub(super) fn esp_transform(num: u8, cipher: SkCipher, pfs_group: Option<DhGroup>, encap_mode: u16, life_duration: u32) -> Transform {
    esp_transform_limited(num, cipher, pfs_group, encap_mode, life_duration, None)
}

/// [`esp_transform`] that also states a volume limit of `kilobytes` -- a second
/// lifetime pair after the seconds one (RFC 2407 §4.5.2), the SA ending at
/// whichever is reached first (the usual reading, not RFC text). Only a
/// responder states one (what it grants, see
/// [`respond_quick_capped`]): an offer of ours never does.
fn esp_transform_limited(num: u8, cipher: SkCipher, pfs_group: Option<DhGroup>, encap_mode: u16, life_duration: u32, kilobytes: Option<u32>) -> Transform {
    let mut attributes = vec![
        Attribute::short(esp_attr::ENCAP_MODE, encap_mode),
        Attribute::short(esp_attr::LIFE_TYPE, life::SECONDS),
        Attribute::long_u32(esp_attr::LIFE_DURATION, life_duration),
    ];
    if let Some(kilobytes) = kilobytes {
        attributes.push(Attribute::short(esp_attr::LIFE_TYPE, life::KILOBYTES));
        attributes.push(Attribute::long_u32(esp_attr::LIFE_DURATION, kilobytes));
    }
    if !matches!(cipher, SkCipher::TripleDesCbc(_)) {
        attributes.push(Attribute::short(esp_attr::KEY_LENGTH, (cipher.key_len() * 8) as u16));
    }
    if let Some(integ) = cipher.integ_algorithm() {
        attributes.push(Attribute::short(esp_attr::AUTH_ALGORITHM, esp_auth_algorithm(integ)));
    }
    if let Some(group) = pfs_group {
        attributes.push(Attribute::short(esp_attr::GROUP_DESC, group.transform_id()));
    }
    Transform { num, transform_id: esp_transform_id(cipher), attributes }
}

/// An SA payload with the single ESP proposal `proposal_num` carrying our
/// inbound `spi` and the single transform `transform_num` -- a responder
/// answers with the numbers of the proposal and transform it took (RFC 2408
/// §4.2: it "SHOULD retain the Proposal # and Transform # fields").
fn esp_sa_numbered(
    spi: u32,
    proposal_num: u8,
    transform_num: u8,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    encap_mode: u16,
    lifetime: SaLifetime,
) -> SaPayload {
    SaPayload {
        doi: IPSEC_DOI,
        situation: SIT_IDENTITY_ONLY,
        proposals: vec![Proposal {
            num: proposal_num,
            protocol_id: protocol::ESP,
            spi: spi.to_be_bytes().to_vec(),
            transforms: vec![esp_transform_limited(transform_num, cipher, pfs_group, encap_mode, lifetime.seconds, lifetime.kilobytes)],
        }],
    }
}

/// An ID payload body for an IPv4 subnet traffic selector (`IDci`/`IDcr`).
pub(super) fn ts_id(addr: [u8; 4], mask: [u8; 4]) -> Vec<u8> {
    let mut data = addr.to_vec();
    data.extend_from_slice(&mask);
    Id { id_type: id_type::IPV4_ADDR_SUBNET, protocol: 0, port: 0, data }.to_bytes()
}

/// An ID payload body for an IPv6 subnet traffic selector: network address +
/// netmask, 16 bytes each (RFC 2407 §4.6.2.7) -- the IPv6 twin of [`ts_id`].
/// A host selector is `prefix_len` 128, same convention as the IPv4 side's
/// `/32` narrowing to the assigned address.
pub(super) fn ts_id_v6(addr: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let prefix_len = prefix_len.min(128);
    let mask = if prefix_len == 0 { 0 } else { u128::MAX << (128 - prefix_len) };
    let mut data = (u128::from(addr) & mask).to_be_bytes().to_vec();
    data.extend_from_slice(&mask.to_be_bytes());
    Id { id_type: id_type::IPV6_ADDR_SUBNET, protocol: 0, port: 0, data }.to_bytes()
}

/// The `SkCipher` an ESP transform names -- what a responder keys its own side
/// with, rather than assuming a fixed cipher. `key_len` falls back to a
/// sensible default (192 bits for 3DES, 256 otherwise) when KEY_LENGTH is
/// left out; [`acceptable_transform`] then refuses such a transform, since
/// RFC 2407 §4.5 wants the length stated for a variable-length cipher.
fn transform_cipher(t: &Transform) -> Option<SkCipher> {
    let encr_id = t.transform_id as u16;
    let default_bits = if encr_id == transform_id::TRIPLE_DES { 192 } else { 256 };
    let key_bits = t.attr(esp_attr::KEY_LENGTH).unwrap_or(default_bits);
    let integ_id = t.attr(esp_attr::AUTH_ALGORITHM).and_then(integ_from_esp_auth_algorithm).map(IntegAlgorithm::transform_id);
    SkCipher::from_encr_integ(encr_id, key_bits, integ_id)
}

/// What a responder here takes from one offered ESP transform, if it can honour
/// it (RFC 2407 §4.5.3: a transform with an attribute or value it does not
/// support is not one it can accept).
struct AcceptableTransform {
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    encap_mode: u16,
    life_seconds: u32,
    /// The volume limit the offer states, if it does.
    life_kilobytes: Option<u32>,
}

/// `Some` when `t` is a transform this side can build: tunnel mode, plain or
/// UDP-encapsulated (RFC 2407 §4.5, RFC 3947 §5.1 -- transport mode, unknown
/// modes and a missing mode, which the DOI leaves "host-dependent", are not
/// honoured); a cipher we implement; nothing but the attributes of that
/// suite, each once and basic-encoded (compared with the transform
/// [`esp_transform`] would build, lifetimes apart -- which is also what turns
/// a PFS group we don't implement, dropped from that transform, into a
/// mismatch rather than into "no PFS"); and lifetime pairs that parse (see
/// [`stated_lifetime`]).
fn acceptable_transform(t: &Transform) -> Option<AcceptableTransform> {
    let encap_mode = t.attr(esp_attr::ENCAP_MODE).filter(|m| matches!(*m, ENCAP_TUNNEL | UDP_ENCAP_TUNNEL))?;
    let pfs_group = t.attr(esp_attr::GROUP_DESC).and_then(DhGroup::from_transform_id);
    let cipher = transform_cipher(t)?;
    if !t.matches_offer(&esp_transform(t.num, cipher, pfs_group, encap_mode, 0), &LIFETIME_ATTRS) {
        return None;
    }
    let stated = stated_lifetime(t).ok()?;
    Some(AcceptableTransform { cipher, pfs_group, encap_mode, life_seconds: stated.seconds.unwrap_or(RESPONDER_LIFE_SECONDS), life_kilobytes: stated.kilobytes })
}

/// The one ESP proposal and transform a responder takes from an initiator's
/// offer.
struct Selection {
    proposal_num: u8,
    transform_num: u8,
    peer_spi: u32,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    encap_mode: u16,
    life_seconds: u32,
    life_kilobytes: Option<u32>,
}

/// Pick what to answer from the SA payload of Quick Mode message 1. RFC 2408
/// §4.2: the receiver "MUST select a single transform for each protocol" of
/// the proposal it takes -- here the first acceptable transform of the first
/// acceptable proposal, in the initiator's order (its own preference order,
/// as `isakmpd`'s `message_negotiate_sa` reads it). An ESP proposal shares its
/// Proposal # with another one when the initiator asks for both protections
/// together (RFC 2408 §4.2: same number, AND); a suite this side cannot build
/// is passed over. Nothing acceptable is `NoProposalChosen`, and so is an
/// SA in another DOI or situation (RFC 2407 §4.2, §4.6.1).
fn select_offer(ps: &[Payload]) -> Result<Selection, IkeError> {
    let sa = single_sa(ps)?;
    if sa.doi != IPSEC_DOI || sa.situation != SIT_IDENTITY_ONLY {
        return Err(IkeError::NoProposalChosen);
    }
    for proposal in &sa.proposals {
        let Ok(spi) = <[u8; 4]>::try_from(proposal.spi.as_slice()) else { continue };
        if proposal.protocol_id != protocol::ESP || sa.proposals.iter().filter(|q| q.num == proposal.num).count() > 1 {
            continue;
        }
        for transform in &proposal.transforms {
            if let Some(a) = acceptable_transform(transform) {
                return Ok(Selection {
                    proposal_num: proposal.num,
                    transform_num: transform.num,
                    peer_spi: u32::from_be_bytes(spi),
                    cipher: a.cipher,
                    pfs_group: a.pfs_group,
                    encap_mode: a.encap_mode,
                    life_seconds: a.life_seconds,
                    life_kilobytes: a.life_kilobytes,
                });
            }
        }
    }
    Err(IkeError::NoProposalChosen)
}

/// Whether the identity a responder answered (`answered`, an ID payload body) names the selector this side
/// offered (`offered`). RFC 2409 §5.5 has the responder echo the initiator's identities. One address has two
/// encodings here: ID_IPV4_ADDR / ID_IPV6_ADDR, or a subnet whose mask covers only that address. RFC 2407
/// defines them as separate ID types (§4.6.2.2 and §4.6.2.6 for a single address, §4.6.2.5 and §4.6.2.7 for a
/// subnet) and does not say they are the same selector, so equating them is interop policy, not RFC text.
/// This side offers its assigned address as a /32 (/128) subnet; a gateway that writes a single
/// address in the first form answers it that way (strongSwan does, observed live 2026-09-29), which a byte
/// comparison refused as an SA "not offered".
///
/// Accepted: the same bytes (as always), and the one host that was offered as a /32 (/128) subnet, answered as
/// that same address in the single-address form with the same protocol and port. Nothing else is: another
/// address, a subnet wider than a host, the other family, a body that does not parse or has the wrong length
/// for its type, and the reverse (this side never offers a single address, so an answer in the subnet form for
/// one is not looked for).
pub(super) fn selector_id_matches(offered: &[u8], answered: &[u8]) -> bool {
    if offered == answered {
        return true;
    }
    let (Ok(o), Ok(a)) = (Id::parse(offered), Id::parse(answered)) else { return false };
    if o.protocol != a.protocol || o.port != a.port {
        return false;
    }
    match (o.id_type, a.id_type) {
        (id_type::IPV4_ADDR_SUBNET, id_type::IPV4_ADDR) => o.data.len() == 8 && o.data[4..] == [0xff; 4] && a.data[..] == o.data[..4],
        (id_type::IPV6_ADDR_SUBNET, id_type::IPV6_ADDR) => o.data.len() == 32 && o.data[16..] == [0xff; 16] && a.data[..] == o.data[..16],
        _ => false,
    }
}

/// Check the SA payload of Quick Mode message 2 against the one we sent
/// (`offered`) and return the SPI the responder chose for its inbound ESP SA.
/// RFC 2408 §4.2: "The initiator MUST verify that the Security Association
/// payload received from the responder matches one of the proposals sent
/// initially" -- an authentic HASH(2) says the message wasn't altered on the
/// way, not that it names what we proposed. So: one SA payload, in our DOI and
/// situation; one proposal, for ESP, with our Proposal # and a 4-octet SPI; one
/// transform, with our Transform #, transform ID and every attribute -- the
/// encapsulation mode (RFC 3947 §5.1 included), key length, integrity
/// algorithm and PFS group -- exactly as offered, in any order, and nothing we
/// didn't offer; only the lifetime pairs may differ (RFC 2407 §4.5.4), and
/// those must parse ([`stated_lifetime`]). `isakmpd`'s
/// `initiator_recv_HASH_SA_NONCE` leaves "Check that the chosen transform
/// matches an offer" as a comment, so this is stricter than that reference on
/// purpose.
fn check_answer(offered: &SaPayload, ps: &[Payload]) -> Result<u32, IkeError> {
    let refuse = |why: &str| {
        ike_debug!("Quick Mode: the answered SA is not the one offered: {why}");
        IkeError::NoProposalChosen
    };
    let answer = single_sa(ps).map_err(|e| {
        ike_debug!("Quick Mode: no single SA payload in the answer: {e}");
        e
    })?;
    if answer.doi != offered.doi || answer.situation != offered.situation {
        return Err(refuse("DOI or situation differ"));
    }
    let ([answered_p], [offered_p]) = (answer.proposals.as_slice(), offered.proposals.as_slice()) else {
        return Err(refuse("not exactly one proposal"));
    };
    if answered_p.num != offered_p.num || answered_p.protocol_id != offered_p.protocol_id {
        return Err(refuse("Proposal # or protocol differ"));
    }
    let Ok(spi) = <[u8; 4]>::try_from(answered_p.spi.as_slice()) else {
        return Err(refuse("the ESP SPI is not four octets"));
    };
    let ([answered_t], [offered_t]) = (answered_p.transforms.as_slice(), offered_p.transforms.as_slice()) else {
        return Err(refuse("not exactly one transform"));
    };
    if answered_t.num != offered_t.num {
        return Err(refuse("Transform # differs"));
    }
    if !answered_t.matches_offer(offered_t, &LIFETIME_ATTRS) {
        return Err(refuse(&format!("transform {:?} (id {}) against the offered {:?} (id {})", answered_t.attributes, answered_t.transform_id, offered_t.attributes, offered_t.transform_id)));
    }
    stated_lifetime(answered_t)?;
    Ok(u32::from_be_bytes(spi))
}

/// `HASH(3) = prf(SKEYID_a, 0 | M-ID | Ni_b | Nr_b)`.
pub(super) fn hash3(prf: Prf, skeyid_a: &[u8], msgid: u32, ni: &[u8], nr: &[u8]) -> Vec<u8> {
    let mut h = vec![0u8];
    h.extend_from_slice(&msgid.to_be_bytes());
    h.extend_from_slice(ni);
    h.extend_from_slice(nr);
    prf.mac(skeyid_a, &h)
}

/// The `(enc_material, integ_key)` split of a KEYMAT blob for `cipher` --
/// `enc_material` is `cipher.key_len() + cipher.salt_len()` bytes (the shape
/// [`EspSa::new_with_cipher`] wants), `integ_key` the trailing
/// `cipher.integ_algorithm()`'s key length (empty for AEAD).
pub(super) fn split_esp_keymat(cipher: SkCipher, km: &[u8]) -> (&[u8], &[u8]) {
    km.split_at(cipher.key_len() + cipher.salt_len())
}

pub(super) fn esp_keymat_len(cipher: SkCipher) -> usize {
    cipher.key_len() + cipher.salt_len() + cipher.integ_algorithm().map(IntegAlgorithm::key_len).unwrap_or(0)
}

/// Derive the ESP CHILD SA under `cipher`. KEYMAT depends only on
/// `SKEYID_d`, the Quick-Mode nonces and the SPI of the *receiving* SA, so
/// the derivation is symmetric: each side stamps outbound packets with the
/// peer's SPI and expects its own inbound.
fn derive_child(prf: Prf, skeyid_d: &[u8], cipher: SkCipher, ni: &[u8], nr: &[u8], local_spi: u32, peer_spi: u32) -> Result<ChildSa, IkeError> {
    let out_len = esp_keymat_len(cipher);
    let km_local = crypto1::keymat(prf, skeyid_d, protocol::ESP, &local_spi.to_be_bytes(), ni, nr, out_len);
    let km_peer = crypto1::keymat(prf, skeyid_d, protocol::ESP, &peer_spi.to_be_bytes(), ni, nr, out_len);
    let (enc_local, integ_local) = split_esp_keymat(cipher, &km_local);
    let (enc_peer, integ_peer) = split_esp_keymat(cipher, &km_peer);
    Ok(ChildSa {
        outbound: EspSa::new_with_cipher(peer_spi, cipher, enc_peer, integ_peer)?,
        inbound: EspSa::new_with_cipher(local_spi, cipher, enc_local, integ_local)?,
    })
}

/// Like [`derive_child`], but folding a PFS `shared_secret` into the KEYMAT
/// (see [`crypto1::keymat_pfs`]).
#[allow(clippy::too_many_arguments)]
fn derive_child_pfs(
    prf: Prf,
    skeyid_d: &[u8],
    cipher: SkCipher,
    shared_secret: &[u8],
    ni: &[u8],
    nr: &[u8],
    local_spi: u32,
    peer_spi: u32,
) -> Result<ChildSa, IkeError> {
    let out_len = esp_keymat_len(cipher);
    let km_local = crypto1::keymat_pfs(prf, skeyid_d, shared_secret, protocol::ESP, &local_spi.to_be_bytes(), ni, nr, out_len);
    let km_peer = crypto1::keymat_pfs(prf, skeyid_d, shared_secret, protocol::ESP, &peer_spi.to_be_bytes(), ni, nr, out_len);
    let (enc_local, integ_local) = split_esp_keymat(cipher, &km_local);
    let (enc_peer, integ_peer) = split_esp_keymat(cipher, &km_peer);
    Ok(ChildSa {
        outbound: EspSa::new_with_cipher(peer_spi, cipher, enc_peer, integ_peer)?,
        inbound: EspSa::new_with_cipher(local_spi, cipher, enc_local, integ_local)?,
    })
}

// ---- initiator ----

/// Post-message-1 Quick-Mode initiator state.
pub struct QuickInitiator {
    prf: Prf,
    skeyid_a: Vec<u8>,
    skeyid_d: Vec<u8>,
    enc_key: Vec<u8>,
    enc_block: usize,
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    msgid: u32,
    local_spi: u32,
    ni: Vec<u8>,
    iv1: Vec<u8>,
    /// The SA payload we sent -- the one proposal, one transform that message
    /// 2's answer is checked against ([`check_answer`]).
    offer: SaPayload,
    /// The ESP cipher we offered -- see `esp_sa`'s doc. A successful
    /// `complete()` implies the peer accepted this exact (sole) proposal (see
    /// `offer`), so this is trusted directly rather than re-parsed from the
    /// response, the same precedent `pfs` below already follows.
    cipher: SkCipher,
    /// Our ephemeral PFS share, if PFS was requested: the DH group plus our
    /// private key, needed once the response's KE payload arrives.
    pfs: Option<(DhGroup, [u8; 32])>,
    /// The ESP SA lifetime we offered -- needed by [`QuickInitiator::complete`]
    /// to read back what the responder actually negotiated (RFC 2407 §4.5.4;
    /// see `negotiated_p2_lifetime`'s doc).
    life_duration: u32,
    /// The IDci/IDcr payload bodies we offered -- [`QuickInitiator::complete`]
    /// checks the responder echoed these back (RFC 2409 §5.5: when
    /// the initiator sends client identities, the responder's message 2
    /// carries them too), the same bytes or the same single host written
    /// as a single address ([`selector_id_matches`]). An authentic HASH(2)
    /// only proves the response wasn't tampered with, not that it actually
    /// named what we offered.
    id_local: Vec<u8>,
    id_remote: Vec<u8>,
}

/// Build Quick-Mode message 1 (`HASH(1), SA, Ni, IDci, IDcr`) as the initiator,
/// choosing a fresh message-id and inbound ESP SPI, offering `cipher` for the
/// ESP CHILD SA. `ts_local`/`ts_remote` are the `(address, netmask)` traffic
/// selectors offered as IDci/IDcr. No PFS -- see [`initiate_quick_with_pfs`].
pub fn initiate_quick(
    st: &Phase1State,
    entropy: &mut impl Entropy,
    cipher: SkCipher,
    ts_local: ([u8; 4], [u8; 4]),
    ts_remote: ([u8; 4], [u8; 4]),
    life_duration: u32,
) -> Result<(Vec<u8>, QuickInitiator), IkeError> {
    initiate_quick_with_pfs(st, entropy, cipher, ts_local, ts_remote, None, life_duration)
}

/// Like [`initiate_quick`], but when `pfs_group` is `Some`, also generates an
/// ephemeral DH key pair in that group, advertises it as a GROUP DESCRIPTION
/// attribute on the ESP proposal, and adds a `KE` payload -- Perfect Forward
/// Secrecy for this CHILD SA (RFC 2409 §5.5's PFS variant). `None` reproduces
/// [`initiate_quick`]'s exact behavior.
#[allow(clippy::too_many_arguments)]
pub fn initiate_quick_with_pfs(
    st: &Phase1State,
    entropy: &mut impl Entropy,
    cipher: SkCipher,
    ts_local: ([u8; 4], [u8; 4]),
    ts_remote: ([u8; 4], [u8; 4]),
    pfs_group: Option<DhGroup>,
    life_duration: u32,
) -> Result<(Vec<u8>, QuickInitiator), IkeError> {
    initiate_quick_with_ids(
        st,
        entropy,
        cipher,
        ts_id(ts_local.0, ts_local.1),
        ts_id(ts_remote.0, ts_remote.1),
        pfs_group,
        life_duration,
    )
}

/// [`initiate_quick_with_pfs`] for an **IPv6** CHILD SA: `ts_local`/`ts_remote`
/// are `(network, prefix length)` selectors offered as IDci/IDcr (typically our
/// assigned address as a `/128` and `::/0`). IKEv1 has no CREATE_CHILD_SA --
/// an additional CHILD SA under the same Phase 1 is simply another Quick Mode
/// exchange, this one with IPv6 identities, exactly as a gateway that keeps its
/// IPv4 and IPv6 Phase 2 selectors separate (a FortiGate does) expects.
#[allow(clippy::too_many_arguments)]
pub fn initiate_quick_ipv6(
    st: &Phase1State,
    entropy: &mut impl Entropy,
    cipher: SkCipher,
    ts_local: (Ipv6Addr, u8),
    ts_remote: (Ipv6Addr, u8),
    pfs_group: Option<DhGroup>,
    life_duration: u32,
) -> Result<(Vec<u8>, QuickInitiator), IkeError> {
    initiate_quick_with_ids(
        st,
        entropy,
        cipher,
        ts_id_v6(ts_local.0, ts_local.1),
        ts_id_v6(ts_remote.0, ts_remote.1),
        pfs_group,
        life_duration,
    )
}

/// The address-family-agnostic body of the initiator entry points above:
/// `id_local`/`id_remote` are the ready-made IDci/IDcr payload bodies.
#[allow(clippy::too_many_arguments)]
pub(super) fn initiate_quick_with_ids(
    st: &Phase1State,
    entropy: &mut impl Entropy,
    cipher: SkCipher,
    id_local: Vec<u8>,
    id_remote: Vec<u8>,
    pfs_group: Option<DhGroup>,
    life_duration: u32,
) -> Result<(Vec<u8>, QuickInitiator), IkeError> {
    let mut spi_b = [0u8; 4];
    entropy.fill(&mut spi_b);
    let local_spi = u32::from_be_bytes(spi_b);
    let msgid = st.fresh_message_id(MidKind::Quick, entropy)?;
    let mut ni = vec![0u8; 16];
    entropy.fill(&mut ni);

    let pfs = pfs_group.map(|group| (group, entropy.next_array32()));

    let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, msgid, st.enc_block);
    let offer = esp_sa(local_spi, cipher, pfs_group, st.floated, life_duration);
    let mut after = vec![(payload::SA, offer.to_bytes()), (payload::NONCE, ni.clone())];
    if let Some((group, dh_private)) = &pfs {
        after.push((payload::KE, group.public(dh_private)));
    }
    after.push((payload::ID, id_local.clone()));
    after.push((payload::ID, id_remote.clone()));
    let (msg1, iv1) = phase2::build_encrypted(qm_header(st.cky_i, st.cky_r, msgid), st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0, &after)?;
    Ok((msg1, QuickInitiator {
        prf: st.prf,
        skeyid_a: st.skeyid_a.clone(),
        skeyid_d: st.skeyid_d.clone(),
        enc_key: st.enc_key.clone(),
        enc_block: st.enc_block,
        cky_i: st.cky_i,
        cky_r: st.cky_r,
        msgid,
        local_spi,
        ni,
        iv1,
        offer,
        cipher,
        pfs,
        life_duration,
        id_local,
        id_remote,
    }))
}

impl QuickInitiator {
    /// Process message 2 (`HASH(2), SA, Nr, [KE]`): verify `HASH(2)`, and
    /// return message 3 (`HASH(3)`), the established ESP CHILD SA, and the
    /// actually-negotiated lifetime (RFC 2407 §4.5.4 -- see
    /// `negotiated_p2_lifetime`'s doc).
    pub fn complete(self, msg2: &[u8]) -> Result<(Vec<u8>, ChildSa, u32), IkeError> {
        self.complete_with_lifetime(msg2).map(|(msg3, child, lifetime)| (msg3, child, lifetime.seconds))
    }

    /// [`Self::complete`], with the whole negotiated lifetime -- the seconds and
    /// the volume limit, when the answer stated one -- instead of the seconds
    /// alone.
    pub fn complete_with_lifetime(self, msg2: &[u8]) -> Result<(Vec<u8>, ChildSa, SaLifetime), IkeError> {
        let (_hdr, ps, iv2) = phase2::decrypt_payloads(msg2, &self.enc_key, self.enc_block, &self.iv1)?;
        let nr = find(&ps, payload::NONCE).ok_or(IkeError::MissingPayload("NONCE"))?.data.clone();
        isakmp::check_nonce_len(&nr)?;
        self.check_hash2(&ps)?;

        // An authentic HASH(2) only proves message 2 wasn't tampered with in
        // transit -- it doesn't prove the responder actually chose the one
        // ESP transform and traffic selectors we offered, rather than
        // something it merely also supports (see `id_local`'s doc, and
        // `ikev2::negotiate::ChosenSuite::matches_offer`'s identical
        // rationale on the IKEv2 side). `check_answer` compares the whole
        // SA -- cipher, PFS group, encapsulation mode and the rest -- with
        // the one sent.
        let peer_spi = check_answer(&self.offer, &ps)?;
        let peer_ids: Vec<Vec<u8>> = ps.iter().filter(|p| p.payload_type == payload::ID).map(|p| p.data.clone()).collect();
        if peer_ids.len() != 2 || !selector_id_matches(&self.id_local, &peer_ids[0]) || !selector_id_matches(&self.id_remote, &peer_ids[1]) {
            return Err(IkeError::NoProposalChosen);
        }
        // Read only now that HASH(2) has proved them the peer's, and before
        // anything is sent or derived: a malformed one ends the exchange here.
        let responder_stated = responder_lifetime(&ps, peer_spi, self.cky_i, self.cky_r)?;

        let h3 = hash3(self.prf, &self.skeyid_a, self.msgid, &self.ni, &nr);
        let (msg3, _) = phase2::encrypt_payloads(qm_header(self.cky_i, self.cky_r, self.msgid), &self.enc_key, self.enc_block, &iv2, &[(payload::HASH, h3)])?;
        let child = match &self.pfs {
            Some((group, dh_private)) => {
                let gxr = find(&ps, payload::KE).ok_or(IkeError::MissingPayload("KE"))?.data.clone();
                let shared = group.shared(dh_private, &gxr)?;
                derive_child_pfs(self.prf, &self.skeyid_d, self.cipher, &shared, &self.ni, &nr, self.local_spi, peer_spi)?
            }
            None => derive_child(self.prf, &self.skeyid_d, self.cipher, &self.ni, &nr, self.local_spi, peer_spi)?,
        };
        let negotiated_lifetime = shortened(negotiated_p2_lifetime(&ps, self.life_duration), responder_stated);
        Ok((msg3, child, negotiated_lifetime))
    }

    /// Verify `HASH(2) = prf(SKEYID_a, M-ID | Ni_b | <payloads after HASH>)` over the decrypted
    /// payloads `ps` of message 2 (RFC 2409 §5.5).
    fn check_hash2(&self, ps: &[Payload]) -> Result<(), IkeError> {
        let got = find(ps, payload::HASH).ok_or(IkeError::MissingPayload("HASH"))?.data.clone();
        let after: Vec<(u8, Vec<u8>)> = ps
            .iter()
            .filter(|p| p.payload_type != payload::HASH)
            .map(|p| (p.payload_type, p.data.clone()))
            .collect();
        let (_first, body) = isakmp::encode_payloads(&after);
        let mut hi = self.msgid.to_be_bytes().to_vec();
        hi.extend_from_slice(&self.ni);
        hi.extend_from_slice(&body);
        if got != self.prf.mac(&self.skeyid_a, &hi) {
            return Err(IkeError::AuthFailed);
        }
        Ok(())
    }

    /// Whether `msg2`, a Quick Mode message under this exchange's Message ID, is the peer's: it
    /// decrypts under the IV that follows message 1 and its HASH(2) verifies -- the authentication
    /// [`Self::complete_with_lifetime`] starts with, and nothing more. What an authentic message says is
    /// not looked at here: one the offer does not accept is the peer's answer all the same.
    fn authenticates(&self, msg2: &[u8]) -> bool {
        phase2::decrypt_payloads(msg2, &self.enc_key, self.enc_block, &self.iv1).is_ok_and(|(_hdr, ps, _iv2)| self.check_hash2(&ps).is_ok())
    }
}

#[cfg(test)]
impl QuickInitiator {
    /// The initiator's state after a message 1 a test built by hand, `msg1`, under `st` (the state of the side
    /// that sent it): what [`Self::complete_with_lifetime`] checks message 2 against is read back from the message
    /// -- its first SA payload as the offer (the SPI of its first proposal as the SPI offered), its nonce, its
    /// identities, its lifetime in seconds (the DOI's 28800 when it states none) -- so that an answer to an offer
    /// the public initiator never makes is still verified by the initiator's own code. `cipher` is the suite the
    /// offer names, and `pfs` the group and private key its KE was made from.
    pub(super) fn of_message_1(st: &Phase1State, msg1: &[u8], cipher: SkCipher, pfs: Option<(DhGroup, [u8; 32])>) -> QuickInitiator {
        let msgid = IsakmpHeader::parse(msg1).expect("a test's message 1 has a header").message_id;
        let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, msgid, st.enc_block);
        let (_hdr, ps, iv1) = phase2::parse_encrypted(msg1, st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0).expect("a test's message 1 authenticates");
        let offer = SaPayload::parse(&find(&ps, payload::SA).expect("an SA").data).expect("an SA that parses");
        let local_spi = offer.proposals.first().and_then(|p| <[u8; 4]>::try_from(p.spi.as_slice()).ok()).map_or(0, u32::from_be_bytes);
        let life_duration = offer
            .proposals
            .first()
            .and_then(|p| p.transforms.first())
            .and_then(|t| stated_lifetime(t).ok())
            .and_then(|stated| stated.seconds)
            .unwrap_or(DEFAULT_LIFE_SECONDS);
        let ids: Vec<Vec<u8>> = ps.iter().filter(|p| p.payload_type == payload::ID).map(|p| p.data.clone()).collect();
        QuickInitiator {
            prf: st.prf,
            skeyid_a: st.skeyid_a.clone(),
            skeyid_d: st.skeyid_d.clone(),
            enc_key: st.enc_key.clone(),
            enc_block: st.enc_block,
            cky_i: st.cky_i,
            cky_r: st.cky_r,
            msgid,
            local_spi,
            ni: find(&ps, payload::NONCE).map(|p| p.data.clone()).unwrap_or_default(),
            iv1,
            offer,
            cipher,
            pfs,
            life_duration,
            id_local: ids.first().cloned().unwrap_or_default(),
            id_remote: ids.get(1).cloned().unwrap_or_default(),
        }
    }
}

// ---- responder ----

/// Post-message-1 Quick-Mode responder state.
#[derive(Clone)]
pub struct QuickResponder {
    prf: Prf,
    skeyid_a: Vec<u8>,
    skeyid_d: Vec<u8>,
    enc_key: Vec<u8>,
    enc_block: usize,
    msgid: u32,
    local_spi: u32,
    peer_spi: u32,
    ni: Vec<u8>,
    nr: Vec<u8>,
    iv2: Vec<u8>,
    /// The cipher of the transform this side selected from the initiator's
    /// offer (see [`select_offer`]) -- answered in message 2 rather than
    /// assuming a fixed cipher, so this responder (used only as `ryke`'s own
    /// client-testing double, see `ikev1::server::Server`) can interoperate
    /// with an initiator offering any cipher this module supports.
    cipher: SkCipher,
    /// The PFS shared secret, if the transform selected from the initiator's
    /// offer asked for PFS (see [`select_offer`]) -- computed here so
    /// [`Self::complete`] only needs to fold it into the KEYMAT once
    /// `HASH(3)` is verified.
    pfs_shared: Option<Vec<u8>>,
    /// The lifetime message 2 grants the SA: what [`Self::negotiated_lifetime`]
    /// hands over.
    lifetime: SaLifetime,
}

/// The volume limit a responder grants: what the offer states, shortened to its
/// own `cap` when it has one -- never lengthened (RFC 2409 §5 is the only RFC
/// text against a responder changing an offer; RFC 2407 §4.5.4 carves out the
/// shorter lifetime; "never longer" is this side's reading of the two together),
/// and its own limit when the
/// offer states none.
fn granted_volume(offered: Option<u32>, cap: Option<u32>) -> Option<u32> {
    match (offered, cap) {
        (Some(offered), Some(cap)) => Some(offered.min(cap)),
        (offered, cap) => offered.or(cap),
    }
}

/// Process Quick-Mode message 1 (`HASH(1), SA, Ni, [KE]`) and build message 2
/// (`HASH(2), SA, Nr, [KE]`), choosing a fresh inbound ESP SPI. The SA of
/// message 2 is the one transform [`select_offer`] took from the offer -- its
/// Proposal #, Transform #, cipher and encapsulation mode as offered, with our
/// own lifetime (see below) and SPI; nothing acceptable in the offer is
/// [`IkeError::NoProposalChosen`]. PFS is automatic here (unlike the
/// initiator's explicit `_with_pfs` entry point): whenever the selected
/// transform names a GROUP DESCRIPTION, the responder generates its own
/// ephemeral share in that same group and answers in kind -- there's no
/// separate "did the responder want PFS" question, only "did the initiator ask
/// for it".
///
/// A volume limit in the offer is granted as stated, beside the seconds pair, and
/// [`QuickResponder::negotiated_lifetime`] hands both over: this crate does not
/// count what an SA protects, so the one that runs the data plane holds the SA to
/// it (see the module's "SA lifetimes" section). No limit of its own is applied
/// here; [`respond_quick_capped`] is this with one.
pub fn respond_quick(st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy) -> Result<(Vec<u8>, QuickResponder), IkeError> {
    respond_quick_capped(st, msg1, entropy, None)
}

/// [`respond_quick`] for a responder that limits the volume of an SA to
/// `volume_cap_kilobytes` of its own: the limit stated is the offer's, shortened
/// to that (see [`granted_volume`]), and stated even when the offer had none. It
/// is what lets a gateway that has such a limit be played -- by
/// [`crate::ikev1::server::Server`] (`set_child_volume_limit`), or by a consumer
/// whose tests answer Quick Modes themselves -- which is what a client's
/// handling of one is tested against.
pub fn respond_quick_capped(
    st: &Phase1State,
    msg1: &[u8],
    entropy: &mut impl Entropy,
    volume_cap_kilobytes: Option<u32>,
) -> Result<(Vec<u8>, QuickResponder), IkeError> {
    let hdr = IsakmpHeader::parse(msg1)?;
    if hdr.exchange_type != exchange::QUICK {
        return Err(IkeError::Crypto("not a Quick Mode message"));
    }
    let msgid = hdr.message_id;
    if msgid == 0 {
        return Err(IkeError::Crypto("quick mode message_id must not be zero"));
    }
    let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, msgid, st.enc_block);
    let (_h, ps, iv1) = phase2::parse_encrypted(msg1, st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0)?; // verifies HASH(1)
    let ni = find(&ps, payload::NONCE).ok_or(IkeError::MissingPayload("NONCE"))?.data.clone();
    isakmp::check_nonce_len(&ni)?;
    let Selection { proposal_num, transform_num, peer_spi, cipher, pfs_group, encap_mode, life_seconds, life_kilobytes } = select_offer(&ps)?;
    let life_kilobytes = granted_volume(life_kilobytes, volume_cap_kilobytes);

    let mut spi_b = [0u8; 4];
    entropy.fill(&mut spi_b);
    let local_spi = u32::from_be_bytes(spi_b);
    let mut nr = vec![0u8; 16];
    entropy.fill(&mut nr);

    let answer = esp_sa_numbered(local_spi, proposal_num, transform_num, cipher, pfs_group, encap_mode, SaLifetime { seconds: life_seconds, kilobytes: life_kilobytes });
    let mut after: Vec<(u8, Vec<u8>)> = vec![(payload::SA, answer.to_bytes()), (payload::NONCE, nr.clone())];
    let pfs_shared = match pfs_group {
        Some(group) => {
            let gxi = find(&ps, payload::KE).ok_or(IkeError::MissingPayload("KE"))?.data.clone();
            let dh_private = entropy.next_array32();
            after.push((payload::KE, group.public(&dh_private)));
            Some(group.shared(&dh_private, &gxi)?)
        }
        None => None,
    };
    // Echo the initiator's traffic selectors (IDci, IDcr) back in message 2.
    for p in ps.iter().filter(|p| p.payload_type == payload::ID) {
        after.push((payload::ID, p.data.clone()));
    }
    let (msg2, iv2) = phase2::build_encrypted_prefixed(qm_header(st.cky_i, st.cky_r, msgid), st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv1, &ni, &after)?;
    Ok((msg2, QuickResponder {
        prf: st.prf,
        skeyid_a: st.skeyid_a.clone(),
        skeyid_d: st.skeyid_d.clone(),
        enc_key: st.enc_key.clone(),
        enc_block: st.enc_block,
        msgid,
        local_spi,
        peer_spi,
        ni,
        nr,
        iv2,
        cipher,
        pfs_shared,
        lifetime: SaLifetime { seconds: life_seconds, kilobytes: life_kilobytes },
    }))
}

impl QuickResponder {
    /// The lifetime message 2 granted the SA -- its seconds, and the volume limit
    /// it states if it does -- for the caller that runs the data plane and holds
    /// the SA to it (see [`SaLifetime`]).
    pub fn negotiated_lifetime(&self) -> SaLifetime {
        self.lifetime
    }

    /// Process message 3 (`HASH(3)`), verify it, and return the established ESP
    /// CHILD SA.
    pub fn complete(self, msg3: &[u8]) -> Result<ChildSa, IkeError> {
        let (_hdr, ps, _iv) = phase2::decrypt_payloads(msg3, &self.enc_key, self.enc_block, &self.iv2)?;
        let got = find(&ps, payload::HASH).ok_or(IkeError::MissingPayload("HASH"))?.data.clone();
        if got != hash3(self.prf, &self.skeyid_a, self.msgid, &self.ni, &self.nr) {
            return Err(IkeError::AuthFailed);
        }
        match &self.pfs_shared {
            Some(shared) => derive_child_pfs(self.prf, &self.skeyid_d, self.cipher, shared, &self.ni, &self.nr, self.local_spi, self.peer_spi),
            None => derive_child(self.prf, &self.skeyid_d, self.cipher, &self.ni, &self.nr, self.local_spi, self.peer_spi),
        }
    }
}

// ---- rekey ----

/// Rekey the CHILD SA identified by `old_local_spi` via a fresh Quick Mode
/// exchange (RFC 2409 §5.5) run at any point while the Phase-1 SA (`st`)
/// stays live -- IKEv1's equivalent of IKEv2's CREATE_CHILD_SA rekey (RFC
/// 7296 §1.3.3, §2.8). Drives the full three-message exchange over `sock` itself
/// (NAT-T floated per `st.floated`, mirroring
/// `ikev1::client::Client::send_step`/`recv_matching`'s own floating logic),
/// then best-effort sends an explicit Delete (RFC 7296 §3.11 / RFC 2408) for
/// `old_local_spi` -- the SA just superseded -- naming our own inbound SPI,
/// same as `Established::close_message` does at full teardown. A failure to
/// send (or to get any reply to) that closing Delete never fails the rekey
/// itself: the new CHILD SA is already live by that point, and the old one
/// will eventually be reaped by its own lifetime expiry either way.
///
/// Message 1 goes out up to three times, the same bytes each time, before the
/// rekey fails as timed out -- with the old CHILD SA left alone, no Delete sent.
/// `timeout` is the wait for each send on average: the waits grow (1 : 2 : 4,
/// RFC 2408 §5.1) and add up to three times `timeout`.
///
/// The lifetime returned is the seconds alone; [`rekey_child_with_lifetime`] is
/// this with the whole of what the exchange negotiated, a volume limit included.
#[allow(clippy::too_many_arguments)]
pub fn rekey_child(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: ([u8; 4], [u8; 4]),
    ts_remote: ([u8; 4], [u8; 4]),
    life_duration: u32,
    timeout: Duration,
    old_local_spi: u32,
) -> Result<(RekeyedChild, u32), DriverError> {
    rekey_child_with_lifetime(sock, st, entropy, peer, cipher, pfs_group, ts_local, ts_remote, life_duration, timeout, old_local_spi)
        .map(|(child, lifetime)| (child, lifetime.seconds))
}

/// [`rekey_child`], returning the whole [`SaLifetime`] the exchange negotiated
/// for the new SA -- its seconds and the volume limit the answer stated, if any
/// -- for a caller that counts what the SA protects.
#[allow(clippy::too_many_arguments)]
pub fn rekey_child_with_lifetime(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: ([u8; 4], [u8; 4]),
    ts_remote: ([u8; 4], [u8; 4]),
    life_duration: u32,
    timeout: Duration,
    old_local_spi: u32,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    let (msg1, qi) = initiate_quick_with_pfs(st, entropy, cipher, ts_local, ts_remote, pfs_group, life_duration)?;
    let out = quick_exchange(sock, st, entropy, peer, timeout, msg1, qi, "IPv4 rekey")?;
    delete_superseded(sock, st, entropy, peer, old_local_spi);
    Ok(out)
}

/// Create an IPv4 CHILD SA under the live Phase-1 SA (`st`) to take the place
/// of one the peer itself deleted: [`rekey_child_with_lifetime`] minus the
/// trailing Delete, since the SA it would name is already gone on the peer's
/// side -- sending one anyway only asks the peer about an SA it no longer has.
/// Same transport, retransmission and lifetime handling as
/// [`rekey_child_with_lifetime`]; whether the peer really deleted the SA
/// (an authenticated Delete naming the SA in use) is for the caller to know.
#[allow(clippy::too_many_arguments)]
pub fn create_child_with_lifetime(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: ([u8; 4], [u8; 4]),
    ts_remote: ([u8; 4], [u8; 4]),
    life_duration: u32,
    timeout: Duration,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    let (msg1, qi) = initiate_quick_with_pfs(st, entropy, cipher, ts_local, ts_remote, pfs_group, life_duration)?;
    quick_exchange(sock, st, entropy, peer, timeout, msg1, qi, "IPv4 CHILD SA")
}

/// Create the tunnel's additional **IPv6** CHILD SA: one more Quick Mode
/// exchange under the live Phase-1 SA (`st`), offering IPv6 selectors
/// (`ts_local`/`ts_remote` as `(network, prefix length)`, see
/// [`initiate_quick_ipv6`]). Same transport handling as [`rekey_child`]
/// (`sock` must be the socket the peer is reachable on, NAT-T floated per
/// `st.floated`, `timeout` as for [`rekey_child`]), minus the trailing Delete: nothing is
/// being replaced. An error Notify from the peer (typically NO-PROPOSAL-CHOSEN /
/// INVALID-ID-INFORMATION when its Phase 2 has no IPv6 selector) comes back as
/// [`IkeError::PeerRejected`] straight away rather than after the
/// retransmissions; the IPv4 CHILD SA and the Phase-1 SA are unaffected
/// either way.
#[allow(clippy::too_many_arguments)]
pub fn create_child_ipv6(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: (Ipv6Addr, u8),
    ts_remote: (Ipv6Addr, u8),
    life_duration: u32,
    timeout: Duration,
) -> Result<(RekeyedChild, u32), DriverError> {
    create_child_ipv6_with_lifetime(sock, st, entropy, peer, cipher, pfs_group, ts_local, ts_remote, life_duration, timeout)
        .map(|(child, lifetime)| (child, lifetime.seconds))
}

/// [`create_child_ipv6`], returning the whole [`SaLifetime`] the exchange
/// negotiated (see [`rekey_child_with_lifetime`]).
#[allow(clippy::too_many_arguments)]
pub fn create_child_ipv6_with_lifetime(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: (Ipv6Addr, u8),
    ts_remote: (Ipv6Addr, u8),
    life_duration: u32,
    timeout: Duration,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    quick_ipv6(sock, st, entropy, peer, cipher, pfs_group, ts_local, ts_remote, life_duration, timeout, "IPv6 CHILD SA")
}

/// The shared body of [`create_child_ipv6`] and [`rekey_child_ipv6`]; `what`
/// only labels the trace lines.
#[allow(clippy::too_many_arguments)]
fn quick_ipv6(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: (Ipv6Addr, u8),
    ts_remote: (Ipv6Addr, u8),
    life_duration: u32,
    timeout: Duration,
    what: &str,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    let (msg1, qi) = initiate_quick_ipv6(st, entropy, cipher, ts_local, ts_remote, pfs_group, life_duration)?;
    quick_exchange(sock, st, entropy, peer, timeout, msg1, qi, what)
}

/// [`rekey_child`] for the IPv6 CHILD SA created by [`create_child_ipv6`]:
/// renegotiates it with the same selectors and then deletes the superseded SA
/// (`old_local_spi`, our own inbound SPI for it).
#[allow(clippy::too_many_arguments)]
pub fn rekey_child_ipv6(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: (Ipv6Addr, u8),
    ts_remote: (Ipv6Addr, u8),
    life_duration: u32,
    timeout: Duration,
    old_local_spi: u32,
) -> Result<(RekeyedChild, u32), DriverError> {
    rekey_child_ipv6_with_lifetime(sock, st, entropy, peer, cipher, pfs_group, ts_local, ts_remote, life_duration, timeout, old_local_spi)
        .map(|(child, lifetime)| (child, lifetime.seconds))
}

/// [`rekey_child_ipv6`], returning the whole [`SaLifetime`] the exchange
/// negotiated (see [`rekey_child_with_lifetime`]).
#[allow(clippy::too_many_arguments)]
pub fn rekey_child_ipv6_with_lifetime(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    cipher: SkCipher,
    pfs_group: Option<DhGroup>,
    ts_local: (Ipv6Addr, u8),
    ts_remote: (Ipv6Addr, u8),
    life_duration: u32,
    timeout: Duration,
    old_local_spi: u32,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    let out = quick_ipv6(sock, st, entropy, peer, cipher, pfs_group, ts_local, ts_remote, life_duration, timeout, "IPv6 rekey")?;
    delete_superseded(sock, st, entropy, peer, old_local_spi);
    Ok(out)
}

/// Send `msg` to `peer`, wrapped with the non-ESP marker on port 4500 when
/// `st` floated (RFC 3947/3948) -- the same rule `Client::send_step` applies.
fn send_ike(sock: &dyn IkeSocket, st: &Phase1State, peer: SocketAddr, msg: &[u8]) -> std::io::Result<()> {
    send_framed(sock, st.floated, peer, msg)
}

/// [`send_ike`] for an ISAKMP SA that `floated` or not: what a sender that keeps the flag rather than the
/// state sends a Quick Mode message with (the responder's resends of its message 2).
pub(super) fn send_framed(sock: &dyn IkeSocket, floated: bool, peer: SocketAddr, msg: &[u8]) -> std::io::Result<()> {
    if floated {
        let dest = SocketAddr::new(peer.ip(), crate::natt_port());
        let wire = wrap_ike_4500(msg);
        crate::debug::dump(">>>", dest, &wire);
        sock.send_to(&wire, dest)?;
    } else {
        crate::debug::dump(">>>", peer, msg);
        sock.send_to(msg, peer)?;
    }
    Ok(())
}

/// When `datagram` (already stripped of the non-ESP marker, if any) is, bit for
/// bit, a peer message that one of our final messages answered -- the peer
/// repeating its message 2 because our message 3 never reached it (RFC 2408
/// §3.1, Commit Bit NOTE, which proposes this and calls the handling "not
/// standardized") -- sends that final message again, untouched. Nothing
/// else moves: the retained bytes are sent as they were, so no IV or exchange
/// state advances for a retransmission (RFC 2409 §10 says it of the running IV,
/// as a SHOULD NOT). Any other datagram is left
/// to the caller, and so is a repeat, which it drops like any message that is
/// not the one it waits for (the repeat is another exchange's, by Message ID or
/// by exchange type).
pub(crate) fn resend_final_if_repeat(sock: &dyn IkeSocket, st: &Phase1State, peer: SocketAddr, datagram: &[u8]) {
    let Some(final_message) = st.finals.answer_to(datagram) else { return };
    send_final_again(sock, st, peer, &final_message);
}

/// Sends `final_message` -- a final message of ours that [`Phase1State::finals`] gave for a peer
/// message it answered, which the peer repeated -- again, untouched, the way
/// [`resend_final_if_repeat`] does once it found it.
pub(crate) fn send_final_again(sock: &dyn IkeSocket, st: &Phase1State, peer: SocketAddr, final_message: &[u8]) {
    ike_debug!("the peer repeated a message our final message answered -- sending that final message again ({} bytes) to {peer}", final_message.len());
    if let Err(e) = send_ike(sock, st, peer, final_message) {
        ike_debug!("failed to send the final message again: {e}");
    }
}

/// Best-effort Delete for the CHILD SA a rekey just superseded -- a failure to
/// build or send it never fails the rekey (the new SA is already live and the
/// old one will expire on its own lifetime either way).
fn delete_superseded(sock: &dyn IkeSocket, st: &Phase1State, entropy: &mut impl Entropy, peer: SocketAddr, old_local_spi: u32) {
    if st.exchanges.isakmp_over() {
        ike_debug!("INFORMATIONAL: no ESP Delete for superseded CHILD SA spi_in={old_local_spi:08x}: the gateway deleted the ISAKMP SA, nothing goes under it");
        return;
    }
    ike_debug!("INFORMATIONAL: sending ESP Delete for superseded CHILD SA spi_in={old_local_spi:08x} to {peer}");
    match informational::build_esp_delete(st, entropy, old_local_spi) {
        Ok(delete_msg) => {
            if let Err(e) = send_ike(sock, st, peer, &delete_msg) {
                ike_debug!("INFORMATIONAL: failed to send the ESP Delete for spi_in={old_local_spi:08x} (new CHILD SA unaffected): {e}");
            }
        }
        Err(e) => ike_debug!("INFORMATIONAL: failed to build the ESP Delete for spi_in={old_local_spi:08x} (new CHILD SA unaffected): {e}"),
    }
}

/// How many times [`quick_exchange`] sends message 1 at least: once, then again,
/// the identical bytes, each time the wait for message 2 runs out (RFC 2408
/// §5.1) -- the same count `LivenessSession` uses for its IKEv2 requests. The
/// waits grow, and are three `timeout`s in all: `retransmit_waits(3 * timeout,
/// ..)` until a round trip has been measured, and from then on a first wait that
/// follows it, doubling, with up to seven resends in the same time
/// ([`rtt::retransmit_plan`]).
const QUICK_MODE_ATTEMPTS: u32 = 3;

/// Drive one initiator Quick Mode exchange to completion over `sock`: send
/// `msg1`, wait for the matching message 2 -- resending `msg1` unchanged when
/// none comes, at least [`QUICK_MODE_ATTEMPTS`] sends in all, after waits that
/// grow and add up to that many `timeout`s, the first following the round trip
/// this ISAKMP SA has measured ([`Phase1State::rtt`]) once it has -- answer with
/// message 3, and hand back the derived CHILD SA's
/// SPIs/keys plus the negotiated lifetime. Datagrams that aren't this
/// exchange's message 2 are skipped -- except an error Notify from the peer
/// for this ISAKMP SA, which ends the wait at once as
/// [`IkeError::PeerRejected`], and a Delete of the ISAKMP SA
/// ([`IkeError::PeerTornDown`]).
///
/// Message 3 is sent once, since nothing answers it, and kept with the
/// message 2 it answers in [`Phase1State::finals`]: if it is lost, the
/// gateway's retransmitted message 2 arrives after this has returned, and the
/// next look at the socket that sees it ([`await_quick_reply`],
/// [`informational::peek`] / [`informational::probe`]) sends the same message 3
/// again ([`resend_final_if_repeat`]). Until then the gateway has no
/// established Quick Mode SA, and nothing here notices.
///
/// All of the above is what a **passive** exchange table gets, which every
/// state starts with; once the table is on
/// ([`Phase1State::enable_gateway_quick_mode`]) the exchange is
/// [`quick_exchange_enabled`]'s, and `entropy` answers the R-U-THEREs read
/// while it waits.
#[allow(clippy::too_many_arguments)]
fn quick_exchange(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    timeout: Duration,
    msg1: Vec<u8>,
    qi: QuickInitiator,
    what: &str,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    if st.exchanges.is_enabled() {
        return quick_exchange_enabled(sock, st, entropy, peer, timeout, msg1, qi, what);
    }
    let msgid = IsakmpHeader::parse(&msg1)?.message_id;
    let msg2 = rtt::exchange(
        Some(&st.rtt),
        Some((timeout, QUICK_MODE_ATTEMPTS)),
        &Instant::now,
        |sent| {
            if sent == 0 {
                ike_debug!("Quick Mode ({what}): sending msg1 to {peer} (msgid={msgid:08x})");
            } else {
                ike_debug!("Quick Mode ({what}): no reply, retransmitting msg1 (send {} of it)", sent + 1);
            }
            send_ike(sock, st, peer, &msg1).map_err(DriverError::from)
        },
        |wait| await_quick_reply(sock, st, peer, msgid, wait.unwrap_or(timeout), what),
    )?;
    let Some(msg2) = msg2 else {
        ike_debug!("Quick Mode ({what}): no reply to msgid={msgid:08x}, retransmissions included");
        return Err(IkeError::Crypto("Quick Mode: timed out waiting for the Quick Mode reply").into());
    };

    let (msg3, child, negotiated_lifetime) = qi.complete_with_lifetime(&msg2)?;
    st.finals.retain(&msg2, &msg3);
    send_ike(sock, st, peer, &msg3)?;

    let key_out = ChildKeyMaterial {
        cipher: child.outbound.cipher(),
        enc: child.outbound.enc_material(),
        integ: child.outbound.integ_key().to_vec(),
    };
    let key_in = ChildKeyMaterial {
        cipher: child.inbound.cipher(),
        enc: child.inbound.enc_material(),
        integ: child.inbound.integ_key().to_vec(),
    };
    let rekeyed = RekeyedChild { local_spi: child.inbound.spi(), peer_spi: child.outbound.spi(), key_out, key_in };
    ike_debug!(
        "Quick Mode ({what}): complete -- spi_in={:08x} spi_out={:08x}, lifetime {}s{}",
        rekeyed.local_spi,
        rekeyed.peer_spi,
        negotiated_lifetime.seconds,
        negotiated_lifetime.kilobytes.map(|kb| format!(" / {kb} KB")).unwrap_or_default()
    );
    Ok((rekeyed, negotiated_lifetime))
}

/// Wait up to `timeout` for message 2 of the Quick Mode `msgid`, for
/// [`quick_exchange`]: `None` when none came in time. A peer message that an
/// earlier exchange's final message answered (a repeated message 2 of the last
/// rekey) gets that final message sent again on the way. The wait of a passive
/// exchange table; an enabled one waits in [`await_quick_reply_enabled`].
fn await_quick_reply(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    peer: SocketAddr,
    msgid: u32,
    timeout: Duration,
    what: &str,
) -> Result<Option<Vec<u8>>, DriverError> {
    // A `timeout` too long for the clock to count is not one the clock can end.
    let deadline = Instant::now().checked_add(timeout);
    let mut buf = [0u8; 8192];
    loop {
        let remaining = deadline.map_or(timeout, |deadline| deadline.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            return Ok(None);
        }
        sock.set_read_timeout(Some(remaining))?;
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        crate::debug::dump("<<<", from, &buf[..n]);
        let raw = &buf[..n];
        let msg = if st.floated {
            match unwrap_ike_4500(raw) {
                Some(m) => m.to_vec(),
                None => continue,
            }
        } else {
            raw.to_vec()
        };
        let Ok(hdr) = IsakmpHeader::parse(&msg) else { continue };
        resend_final_if_repeat(sock, st, peer, &msg);
        if let Some((notify_type, name)) = informational::peer_error_notify(st, &msg) {
            ike_debug!("Quick Mode ({what}): gateway rejected the proposal with {name} (notify type {notify_type})");
            return Err(IkeError::PeerRejected { notify_type, name }.into());
        }
        // A full-teardown Delete for the ISAKMP SA itself can legitimately
        // arrive while this exchange is in flight -- e.g. the peer tearing
        // down the whole tunnel sends the CHILD SA's Delete first (which is
        // what started this from-scratch recreate) and the ISAKMP SA's
        // Delete a moment later. Without this check it would just fail the
        // cookie/exchange-type/message-id match below and be silently
        // discarded like any other unrelated datagram, leaving the caller to
        // time out and retry against a peer that no longer has any Phase 1
        // SA to answer under -- confirmed live against a real FortiGate (see
        // `IkeError::PeerTornDown`'s doc).
        if informational::is_isakmp_sa_delete(st, &msg) {
            ike_debug!("Quick Mode ({what}): the peer deleted the ISAKMP SA while this exchange was in flight -- tunnel torn down");
            return Err(IkeError::PeerTornDown.into());
        }
        if hdr.init_cookie != st.cky_i || hdr.resp_cookie != st.cky_r || hdr.exchange_type != exchange::QUICK || hdr.message_id != msgid {
            continue;
        }
        return Ok(Some(msg));
    }
}

/// How long past its own patience a Quick Mode of ours stays in progress in the Message-ID ledger of
/// an enabled exchange table (POLICY): the margin `LOCAL_QUICK_DEADLINE` has over three of the
/// worker's 5 s timeouts.
const LEDGER_MARGIN: Duration = Duration::from_secs(5);

/// [`quick_exchange`] once the exchange table is on: the same sends after the same waits, the same
/// message 3 kept in [`Phase1State::finals`], the same results and errors -- but each wait is
/// [`await_quick_reply_enabled`]'s, which keeps what the peer says meanwhile and takes for the answer
/// only a message 2 that authenticates. The Message ID, which the ledger holds as ours in progress from
/// the moment it was drawn, stays so for as long as the exchange may wait ([`keep_in_progress`]) and
/// is ended (`Done`) when the exchange ends, however it ends: answered, refused, torn down, timed out,
/// or unable to send.
#[allow(clippy::too_many_arguments)]
fn quick_exchange_enabled(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    timeout: Duration,
    msg1: Vec<u8>,
    qi: QuickInitiator,
    what: &str,
) -> Result<(RekeyedChild, SaLifetime), DriverError> {
    let msgid = IsakmpHeader::parse(&msg1)?.message_id;
    keep_in_progress(st, msgid, timeout);
    let outcome = (|| -> Result<(RekeyedChild, SaLifetime), DriverError> {
        if st.exchanges.isakmp_over() {
            // The gateway's authenticated Delete of the ISAKMP SA was processed (`Phase1State::isakmp_over`): no Quick Mode
            // of ours goes under it (RFC 2408 §5.15), message 1 included.
            ike_debug!("Quick Mode ({what}): msgid={msgid:08x} not sent -- the gateway deleted the ISAKMP SA, tunnel torn down");
            return Err(IkeError::PeerTornDown.into());
        }
        let msg2 = rtt::exchange(
            Some(&st.rtt),
            Some((timeout, QUICK_MODE_ATTEMPTS)),
            &Instant::now,
            |sent| {
                if sent == 0 {
                    ike_debug!("Quick Mode ({what}): sending msg1 to {peer} (msgid={msgid:08x})");
                } else {
                    ike_debug!("Quick Mode ({what}): no reply, retransmitting msg1 (send {} of it)", sent + 1);
                }
                send_ike(sock, st, peer, &msg1).map_err(DriverError::from)
            },
            |wait| await_quick_reply_enabled(sock, st, entropy, peer, &qi, wait.unwrap_or(timeout), what),
        )?;
        let Some(msg2) = msg2 else {
            ike_debug!("Quick Mode ({what}): no reply to msgid={msgid:08x}, retransmissions included");
            return Err(IkeError::Crypto("Quick Mode: timed out waiting for the Quick Mode reply").into());
        };

        let (msg3, child, negotiated_lifetime) = qi.complete_with_lifetime(&msg2)?;
        st.finals.retain(&msg2, &msg3);
        send_ike(sock, st, peer, &msg3)?;

        let key_out = ChildKeyMaterial {
            cipher: child.outbound.cipher(),
            enc: child.outbound.enc_material(),
            integ: child.outbound.integ_key().to_vec(),
        };
        let key_in = ChildKeyMaterial {
            cipher: child.inbound.cipher(),
            enc: child.inbound.enc_material(),
            integ: child.inbound.integ_key().to_vec(),
        };
        let rekeyed = RekeyedChild { local_spi: child.inbound.spi(), peer_spi: child.outbound.spi(), key_out, key_in };
        ike_debug!(
            "Quick Mode ({what}): complete -- spi_in={:08x} spi_out={:08x}, lifetime {}s{}",
            rekeyed.local_spi,
            rekeyed.peer_spi,
            negotiated_lifetime.seconds,
            negotiated_lifetime.kilobytes.map(|kb| format!(" / {kb} KB")).unwrap_or_default()
        );
        Ok((rekeyed, negotiated_lifetime))
    })();
    if !st.exchanges.finish(msgid, st.exchanges.now(), MidEnd::Done) {
        ike_debug!("Quick Mode ({what}): msgid={msgid:08x} was no longer in progress in the Message-ID ledger when the exchange ended");
    }
    outcome
}

/// Keeps the Message ID `msgid` of a Quick Mode of ours in progress in the ledger for as long as the
/// exchange may wait for its answer -- [`QUICK_MODE_ATTEMPTS`] times `timeout`, the waits' total -- and
/// [`LEDGER_MARGIN`] more, when that is longer than the deadline the ledger gave it: a message 2 read after
/// the record ended would be taken for a message of an exchange of ours that is over, and dropped. It never
/// shortens the deadline, and a patience the clock cannot count leaves it as it is.
fn keep_in_progress(st: &Phase1State, msgid: u32, timeout: Duration) {
    let now = st.exchanges.now();
    let Some(until) = now.checked_add(timeout.saturating_mul(QUICK_MODE_ATTEMPTS)).and_then(|end| end.checked_add(LEDGER_MARGIN)) else { return };
    if let Some(MidRecord { state: MidState::Active { deadline }, .. }) = st.exchanges.id_record(msgid) {
        if deadline < until {
            st.exchanges.set_deadline(msgid, now, until);
        }
    }
}

/// [`await_quick_reply`] once the exchange table is on: the same bounded wait for message 2 of `qi`'s
/// exchange -- `None` when none came in time -- with every datagram read through [`table::classify`] and
/// answered as any other reader of the socket answers it ([`informational::serve_classified`]), so that
/// nothing the peer says meanwhile is lost: an R-U-THERE is answered, a repeat of a message an earlier
/// final message of ours answered gets that final message again, a message 1 of a Quick Mode the gateway
/// starts goes to the inbox (it is never answered from inside this exchange), and every Delete -- of any
/// SA, every SPI of every payload -- and every error Notify goes to the mailbox. What ends the wait
/// before its time:
/// - a Quick Mode message under the exchange's Message ID whose HASH(2) verifies
///   ([`QuickInitiator::authenticates`]): the answer, returned. One whose HASH(2) does not verify is
///   dropped, counted ([`table::ExchangeTable::count_unauthenticated_reply`]) and traced, and the wait goes
///   on: a datagram that anyone who knows the cookies and the Message ID can send ends nothing;
/// - an error Notify about this exchange ([`table::ExchangeTable::attribute_error_notify`]):
///   [`IkeError::PeerRejected`]. One about a responder exchange of this side is recorded on it
///   ([`table::ExchangeTable::note_responder_rejected`]) and one about no exchange that can be told is
///   ignored; the wait goes on after either;
/// - a Delete payload of Protocol-Id ISAKMP, whatever SPI it names (as the passive wait reads one),
///   wherever it is among the Delete payloads of its message: [`IkeError::PeerTornDown`].
///
/// A message that carries both an error Notify about this exchange and a Delete payload of Protocol-Id
/// ISAKMP ends it as refused, as the passive wait does (the Delete is in the mailbox for the caller all
/// the same).
#[allow(clippy::too_many_arguments)]
fn await_quick_reply_enabled(
    sock: &dyn IkeSocket,
    st: &Phase1State,
    entropy: &mut impl Entropy,
    peer: SocketAddr,
    qi: &QuickInitiator,
    timeout: Duration,
    what: &str,
) -> Result<Option<Vec<u8>>, DriverError> {
    let awaited = AwaitedQuick { msgid: qi.msgid, offered_spi: qi.local_spi };
    // A `timeout` too long for the clock to count is not one the clock can end.
    let deadline = Instant::now().checked_add(timeout);
    let mut buf = [0u8; 8192];
    loop {
        let remaining = deadline.map_or(timeout, |deadline| deadline.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            return Ok(None);
        }
        sock.set_read_timeout(Some(remaining))?;
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        crate::debug::dump("<<<", from, &buf[..n]);
        let classified = match table::classify(st, &buf[..n], None) {
            Classified::RouteToOwn { msgid, message } if msgid == awaited.msgid => {
                if qi.authenticates(&message) {
                    return Ok(Some(message));
                }
                let dropped = st.exchanges.count_unauthenticated_reply();
                ike_debug!(
                    "Quick Mode ({what}): a message under msgid={msgid:08x} does not authenticate as its message 2 (HASH(2)) -- dropped ({dropped} so far), still waiting"
                );
                continue;
            }
            other => other,
        };
        informational::serve_classified(sock, st, entropy, peer, &classified);
        let Classified::Informational(seen) = classified else { continue };
        for notice in &seen.error_notifies {
            let (notify_type, name) = (notice.msg_type, informational::error_notify_name(notice.msg_type));
            match st.exchanges.attribute_error_notify(notice, seen.read_before, Some(awaited)) {
                Attribution::OwnExchange => {
                    ike_debug!("Quick Mode ({what}): gateway rejected the proposal with {name} (notify type {notify_type})");
                    return Err(IkeError::PeerRejected { notify_type, name }.into());
                }
                Attribution::Responder(id) => {
                    let recorded = st.exchanges.note_responder_rejected(id, notify_type);
                    ike_debug!(
                        "Quick Mode ({what}): error Notify {name} ({notify_type}) is about the gateway's Quick Mode msgid={id:08x}, not this exchange -- {}, still waiting",
                        if recorded { "recorded on it" } else { "no responder exchange of that id yet, kept in the mailbox" }
                    );
                }
                Attribution::None => {}
            }
        }
        if seen.isakmp_deleted {
            ike_debug!("Quick Mode ({what}): the peer deleted the ISAKMP SA while this exchange was in flight -- tunnel torn down");
            return Err(IkeError::PeerTornDown.into());
        }
    }
}

#[cfg(test)]
mod wait_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use crate::crypto::{DhGroup, IntegAlgorithm};
    use crate::entropy::SeedEntropy;
    use crate::ikev1::payloads::Id;
    use crate::ikev1::phase1::{
        initiate_aggressive, respond_aggressive, Ikev1ExchangeMode, Ikev1LocalAuth, InitiatorConfig, Phase1Config,
    };
    use crate::ikev2::sk::SkCipher;

    #[test]
    fn ikev1_initiator_and_responder_agree_and_esp_roundtrips() {
        let psk = b"correct horse battery staple".to_vec();
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(0x1111);
        let mut re = SeedEntropy::new(0x2222);

        // Phase 1: Aggressive Mode.
        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, "192.168.0.1:500".parse().unwrap(), "10.1.1.1:500".parse().unwrap()).unwrap();
        let (msg3, istate) = ai.complete(&msg2, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap()).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();

        // Phase 2: Quick Mode.
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, ts, ts, 3600).unwrap();
        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, mut ichild, _lifetime) = qi.complete(&qm2).unwrap();
        let mut rchild = qr.complete(&qm3).unwrap();

        // The two CHILD SAs must interoperate: what one seals, the other opens.
        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = ichild.outbound.seal(&pkt, 4).unwrap();
        let (got, nh) = rchild.inbound.open(&sealed).unwrap();
        assert_eq!(got, pkt);
        assert_eq!(nh, 4);
        let sealed_r = rchild.outbound.seal(&pkt, 4).unwrap();
        let (got_r, _) = ichild.inbound.open(&sealed_r).unwrap();
        assert_eq!(got_r, pkt);
    }

    #[test]
    fn respond_quick_rejects_a_zero_message_id() {
        let psk = b"correct horse battery staple".to_vec();
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(0x1111);
        let mut re = SeedEntropy::new(0x2222);

        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, "192.168.0.1:500".parse().unwrap(), "10.1.1.1:500".parse().unwrap()).unwrap();
        let (msg3, istate) = ai.complete(&msg2, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap()).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();

        let (qm1, _qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, ts, ts, 3600).unwrap();

        // RFC 2408 §3.1 has a Phase 1 Message ID be 0 and a Phase 2 one a unique,
        // randomly generated value; this responder refuses a Phase 2 (Quick Mode)
        // message with Message-ID 0 -- tamper it down to 0 (the Phase-1 value)
        // and confirm the responder rejects it outright, before touching any
        // crypto.
        let mut hdr = IsakmpHeader::parse(&qm1).unwrap();
        hdr.message_id = 0;
        let mut tampered = hdr.to_bytes();
        tampered.extend_from_slice(&qm1[IsakmpHeader::LEN..]);

        match respond_quick(&rstate, &tampered, &mut re) {
            Err(IkeError::Crypto(_)) => {}
            other => panic!("expected a Crypto error, got {:?}", other.map(|_| ())),
        }
    }

    /// Build a Quick-Mode message 2 the way [`respond_quick`] does, but let
    /// the caller substitute the SA and ID payloads actually sent instead of
    /// deriving them from the initiator's own message 1 -- simulating a
    /// responder that answers with an ESP transform or traffic selectors it
    /// was never offered. HASH(2) is still computed correctly over whatever
    /// is substituted, exactly as a genuinely different (or malicious) peer's
    /// authentic-but-unoffered answer would look.
    fn respond_quick_forging_answer(st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy, sa: &SaPayload, id_payloads: &[Vec<u8>]) -> Vec<u8> {
        forge_answer(st, msg1, entropy, &[sa], id_payloads)
    }

    /// [`respond_quick_forging_answer`] with any number of SA payloads (each
    /// sent as its own payload, in order) -- for the answers that carry more
    /// than the one SA payload a Quick Mode message 2 has.
    fn forge_answer(st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy, sas: &[&SaPayload], id_payloads: &[Vec<u8>]) -> Vec<u8> {
        forge_answer_with(st, msg1, entropy, sas, id_payloads, &[])
    }

    /// [`forge_answer`] with `extra` payloads after the identities, where a
    /// FortiGate puts its RESPONDER-LIFETIME Notify -- all of them under HASH(2).
    fn forge_answer_with(st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy, sas: &[&SaPayload], id_payloads: &[Vec<u8>], extra: &[(u8, Vec<u8>)]) -> Vec<u8> {
        forge_answer_hashed_by(st, st, msg1, entropy, sas, id_payloads, extra)
    }

    /// [`forge_answer_with`], message 1 being read with `st` and message 2's
    /// HASH(2) computed with `hash_st`'s SKEYID_a.
    fn forge_answer_hashed_by(st: &Phase1State, hash_st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy, sas: &[&SaPayload], id_payloads: &[Vec<u8>], extra: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let hdr = IsakmpHeader::parse(msg1).unwrap();
        let msgid = hdr.message_id;
        let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, msgid, st.enc_block);
        let (_h, ps, iv1) = phase2::parse_encrypted(msg1, st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0).unwrap();
        let ni = find(&ps, payload::NONCE).unwrap().data.clone();
        let mut nr = vec![0u8; 16];
        entropy.fill(&mut nr);
        let mut after: Vec<(u8, Vec<u8>)> = sas.iter().map(|sa| (payload::SA, sa.to_bytes())).collect();
        after.push((payload::NONCE, nr));
        for id in id_payloads {
            after.push((payload::ID, id.clone()));
        }
        after.extend(extra.iter().cloned());
        let (msg2, _iv2) = phase2::build_encrypted_prefixed(qm_header(st.cky_i, st.cky_r, msgid), st.prf, &hash_st.skeyid_a, &st.enc_key, st.enc_block, &iv1, &ni, &after).unwrap();
        msg2
    }

    #[test]
    fn quick_mode_complete_rejects_a_cipher_the_initiator_never_offered() {
        // Finding #9 of the ChatGPT6 Astra ryke audit: `QuickInitiator::complete`
        // never checked message 2's actual ESP transform against what was
        // offered -- it just trusted `self.cipher` (its own proposal)
        // regardless of what the responder's SA payload actually named.
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x1111, 0x2222, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, ts, ts, 3600).unwrap();

        let forged_sa = esp_sa(0xAAAA_BBBB, SkCipher::Aes256Cbc(IntegAlgorithm::HmacSha2_256_128), None, rstate.floated, 3600);
        let id = ts_id(ts.0, ts.1);
        let msg2 = respond_quick_forging_answer(&rstate, &qm1, &mut re, &forged_sa, &[id.clone(), id]);

        match qi.complete(&msg2) {
            Err(IkeError::NoProposalChosen) => {}
            other => panic!("expected NoProposalChosen, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn quick_mode_complete_rejects_traffic_selectors_the_initiator_never_offered() {
        // Same finding, the traffic-selector half: `QuickInitiator::complete`
        // never read the ID payloads (IDci/IDcr) back out of message 2 at
        // all, even though `respond_quick` (this crate's own responder) both
        // echoes them (RFC 2409 §5.5) and the peer offer they're checked
        // against here matches that same echo shape.
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x3333, 0x4444, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let ts_local = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let ts_remote = ([10, 0, 100, 0], [255, 255, 255, 0]);
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, ts_local, ts_remote, 3600).unwrap();

        let sa = esp_sa(0xAAAA_BBBB, SkCipher::Aes256Gcm, None, rstate.floated, 3600);
        let wrong_remote = ts_id([0, 0, 0, 0], [0, 0, 0, 0]);
        let msg2 = respond_quick_forging_answer(&rstate, &qm1, &mut re, &sa, &[ts_id(ts_local.0, ts_local.1), wrong_remote]);

        match qi.complete(&msg2) {
            Err(IkeError::NoProposalChosen) => {}
            other => panic!("expected NoProposalChosen, got {:?}", other.map(|_| ())),
        }
    }

    /// An IPv4 host selector, the way a gateway that writes a single address as `ID_IPV4_ADDR` answers it
    /// (strongSwan does; observed live against 6.0.4, 2026-09-29).
    fn host_id_v4(addr: [u8; 4]) -> Vec<u8> {
        Id::ipv4(addr).to_bytes()
    }

    #[test]
    fn quick_mode_complete_accepts_a_host_offered_as_a_slash_32_and_answered_as_a_single_address() {
        // One address is written either as ID_IPV4_ADDR or as a subnet covering only it (RFC 2407 defines them as
        // separate ID types, §4.6.2.2 and §4.6.2.5, and does not equate them: interop policy). This side
        // offers its assigned address as a /32 subnet; strongSwan answers it as ID_IPV4_ADDR. The exchange must
        // complete, and the child SA must be the one that was negotiated.
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x5151, 0x5252, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let vip = ([10, 99, 0, 1], [255, 255, 255, 255]);
        let any = ([0, 0, 0, 0], [0, 0, 0, 0]);
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, vip, any, 3600).unwrap();

        let sa = esp_sa(0xAAAA_BBBB, SkCipher::Aes256Gcm, None, rstate.floated, 3600);
        let msg2 = respond_quick_forging_answer(&rstate, &qm1, &mut re, &sa, &[host_id_v4(vip.0), ts_id(any.0, any.1)]);

        let (_msg3, child, seconds) = qi.complete(&msg2).unwrap_or_else(|e| panic!("a host answered as a single address must be accepted: {e:?}"));
        assert_eq!(seconds, 3600);
        assert_eq!(child.outbound.spi(), 0xAAAA_BBBB);
    }

    #[test]
    fn quick_mode_complete_still_refuses_an_answer_that_is_not_the_selector_offered() {
        // The single-address form is accepted for the one host that was offered, and for nothing else.
        let vip = ([10, 99, 0, 1], [255, 255, 255, 255]);
        let any = ([0, 0, 0, 0], [0, 0, 0, 0]);
        let other_host = host_id_v4([10, 99, 0, 2]);
        let with_port = Id { id_type: id_type::IPV4_ADDR, protocol: 17, port: 4500, data: vip.0.to_vec() }.to_bytes();
        let with_protocol = Id { id_type: id_type::IPV4_ADDR, protocol: 17, port: 0, data: vip.0.to_vec() }.to_bytes();
        let wider = ts_id([10, 99, 0, 0], [255, 255, 255, 0]);
        let cases = [
            ("another host", vip, other_host),
            ("the host with a port", vip, with_port),
            ("the host with a protocol", vip, with_protocol),
            ("a subnet where a host was offered", vip, wider),
            // A /24 offered is not a host: its network address written as a single address is another selector.
            ("a single address for an offered /24", ([10, 99, 0, 0], [255, 255, 255, 0]), host_id_v4([10, 99, 0, 0])),
        ];
        for (n, (label, offered, answered)) in cases.into_iter().enumerate() {
            let (istate, rstate, mut ie, mut re) = phase1_pair(0x6100 + n as u64, 0x6200 + n as u64, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
            let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, offered, any, 3600).unwrap();
            let sa = esp_sa(0xAAAA_BBBB, SkCipher::Aes256Gcm, None, rstate.floated, 3600);
            let msg2 = respond_quick_forging_answer(&rstate, &qm1, &mut re, &sa, &[answered, ts_id(any.0, any.1)]);
            match qi.complete(&msg2) {
                Err(IkeError::NoProposalChosen) => {}
                other => panic!("{label}: expected NoProposalChosen, got {:?}", other.map(|_| ())),
            }
        }
    }

    #[test]
    fn quick_mode_ipv6_complete_accepts_a_host_offered_as_a_slash_128_and_answered_as_a_single_address() {
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x7101, 0x7102, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let vip = v6("fd00::abcd");
        let (qm1, qi) = initiate_quick_ipv6(&istate, &mut ie, SkCipher::Aes256Gcm, (vip, 128), (v6("::"), 0), None, 3600).unwrap();

        let sa = esp_sa(0xAAAA_BBBB, SkCipher::Aes256Gcm, None, rstate.floated, 3600);
        let host = Id { id_type: id_type::IPV6_ADDR, protocol: 0, port: 0, data: vip.octets().to_vec() }.to_bytes();
        let msg2 = respond_quick_forging_answer(&rstate, &qm1, &mut re, &sa, &[host, ts_id_v6(v6("::"), 0)]);
        qi.complete(&msg2).unwrap_or_else(|e| panic!("an IPv6 host answered as a single address must be accepted: {e:?}"));

        // Another IPv6 address is not the one offered.
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x7201, 0x7202, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (qm1, qi) = initiate_quick_ipv6(&istate, &mut ie, SkCipher::Aes256Gcm, (vip, 128), (v6("::"), 0), None, 3600).unwrap();
        let sa = esp_sa(0xAAAA_BBBB, SkCipher::Aes256Gcm, None, rstate.floated, 3600);
        let other = Id { id_type: id_type::IPV6_ADDR, protocol: 0, port: 0, data: v6("fd00::abce").octets().to_vec() }.to_bytes();
        let msg2 = respond_quick_forging_answer(&rstate, &qm1, &mut re, &sa, &[other, ts_id_v6(v6("::"), 0)]);
        match qi.complete(&msg2) {
            Err(IkeError::NoProposalChosen) => {}
            other => panic!("expected NoProposalChosen, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn selector_id_matches_only_the_same_bytes_or_the_same_single_host() {
        let v4_host_subnet = ts_id([10, 99, 0, 1], [255, 255, 255, 255]);
        let v4_single = host_id_v4([10, 99, 0, 1]);
        let v4_slash24 = ts_id([10, 99, 0, 0], [255, 255, 255, 0]);
        let v6_host_subnet = ts_id_v6(v6("fd00::1"), 128);
        let v6_single = Id { id_type: id_type::IPV6_ADDR, protocol: 0, port: 0, data: v6("fd00::1").octets().to_vec() }.to_bytes();
        let v6_slash64 = ts_id_v6(v6("fd00::"), 64);
        // Equal bytes, as before.
        assert!(selector_id_matches(&v4_host_subnet, &v4_host_subnet));
        assert!(selector_id_matches(&v4_slash24, &v4_slash24));
        // The offered host, answered as a single address.
        assert!(selector_id_matches(&v4_host_subnet, &v4_single));
        assert!(selector_id_matches(&v6_host_subnet, &v6_single));
        // Not the other way round (this side never offers a single address), not across families, not for a wider subnet.
        assert!(!selector_id_matches(&v4_single, &v4_host_subnet));
        assert!(!selector_id_matches(&v6_single, &v6_host_subnet));
        assert!(!selector_id_matches(&v4_host_subnet, &v6_single));
        assert!(!selector_id_matches(&v6_host_subnet, &v4_single));
        assert!(!selector_id_matches(&v4_slash24, &host_id_v4([10, 99, 0, 0])));
        assert!(!selector_id_matches(&v6_slash64, &Id { id_type: id_type::IPV6_ADDR, protocol: 0, port: 0, data: v6("fd00::").octets().to_vec() }.to_bytes()));
        // A body that cannot be read, or has the wrong length for its type, is never a match.
        assert!(!selector_id_matches(&v4_host_subnet, &[]));
        assert!(!selector_id_matches(&v4_host_subnet, &[id_type::IPV4_ADDR, 0, 0, 0, 10, 99, 0]));
        assert!(!selector_id_matches(&[id_type::IPV4_ADDR_SUBNET, 0, 0, 0, 10, 99, 0, 1], &v4_single));
    }

    /// The specific cipher a real FortiGate demanded live (see this crate's
    /// project memory): ESP_AES_CBC/256 + a separate HMAC-SHA2-256 ICV, not
    /// this module's old hardcoded AES-GCM. Confirms the classic (non-AEAD)
    /// path end to end -- `esp_sa`'s AUTH_ALGORITHM attribute, KEYMAT split,
    /// and `EspSa::seal`/`open`'s CBC+HMAC framing all agree.
    #[test]
    fn ikev1_quick_mode_with_classic_cbc_hmac_cipher_agrees_and_esp_roundtrips() {
        let psk = b"correct horse battery staple".to_vec();
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let cipher = SkCipher::Aes256Cbc(IntegAlgorithm::HmacSha2_256_128);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: cipher,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(0x7777);
        let mut re = SeedEntropy::new(0x8888);

        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, "192.168.0.1:500".parse().unwrap(), "10.1.1.1:500".parse().unwrap()).unwrap();
        let (msg3, istate) = ai.complete(&msg2, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap()).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();

        let (qm1, qi) = initiate_quick(&istate, &mut ie, cipher, ts, ts, 3600).unwrap();
        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, mut ichild, _lifetime) = qi.complete(&qm2).unwrap();
        let mut rchild = qr.complete(&qm3).unwrap();

        assert_eq!(ichild.outbound.cipher(), cipher);
        assert_eq!(rchild.outbound.cipher(), cipher);

        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = ichild.outbound.seal(&pkt, 4).unwrap();
        let (got, nh) = rchild.inbound.open(&sealed).unwrap();
        assert_eq!(got, pkt);
        assert_eq!(nh, 4);
        let sealed_r = rchild.outbound.seal(&pkt, 4).unwrap();
        let (got_r, _) = ichild.inbound.open(&sealed_r).unwrap();
        assert_eq!(got_r, pkt);
    }

    #[test]
    fn ikev1_quick_mode_pfs_agrees_and_esp_roundtrips() {
        let psk = b"correct horse battery staple".to_vec();
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(0x3333);
        let mut re = SeedEntropy::new(0x4444);

        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, "192.168.0.1:500".parse().unwrap(), "10.1.1.1:500".parse().unwrap()).unwrap();
        let (msg3, istate) = ai.complete(&msg2, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap()).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();

        // Quick Mode, this time with PFS (a fresh DH group of its own).
        let (qm1, qi) = initiate_quick_with_pfs(&istate, &mut ie, SkCipher::Aes256Gcm, ts, ts, Some(DhGroup::Modp2048), 3600).unwrap();
        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, mut ichild, _lifetime) = qi.complete(&qm2).unwrap();
        let mut rchild = qr.complete(&qm3).unwrap();

        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = ichild.outbound.seal(&pkt, 4).unwrap();
        let (got, nh) = rchild.inbound.open(&sealed).unwrap();
        assert_eq!(got, pkt);
        assert_eq!(nh, 4);
        let sealed_r = rchild.outbound.seal(&pkt, 4).unwrap();
        let (got_r, _) = ichild.inbound.open(&sealed_r).unwrap();
        assert_eq!(got_r, pkt);
    }

    /// The actual PFS property: two independent PFS Quick-Mode runs off the
    /// same Phase-1 state derive different ESP keys, because each one runs
    /// its own fresh Quick-Mode DH exchange (on top of, not merely because
    /// of, their also-fresh nonces).
    #[test]
    fn pfs_quick_mode_derives_a_fresh_key_each_time() {
        let psk = b"correct horse battery staple".to_vec();
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(0x5555);
        let mut re = SeedEntropy::new(0x6666);
        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, "192.168.0.1:500".parse().unwrap(), "10.1.1.1:500".parse().unwrap()).unwrap();
        let (msg3, istate) = ai.complete(&msg2, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap()).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();

        let run = |ie: &mut SeedEntropy, re: &mut SeedEntropy| {
            let (qm1, qi) = initiate_quick_with_pfs(&istate, ie, SkCipher::Aes256Gcm, ts, ts, Some(DhGroup::Modp2048), 3600).unwrap();
            let (qm2, qr) = respond_quick(&rstate, &qm1, re).unwrap();
            let (qm3, ichild, _lifetime) = qi.complete(&qm2).unwrap();
            let _ = qr.complete(&qm3).unwrap();
            ichild.outbound.key_material()
        };
        let km1 = run(&mut ie, &mut re);
        let km2 = run(&mut ie, &mut re);
        assert_ne!(km1, km2, "a fresh Quick-Mode DH exchange must yield a fresh key");
    }

    #[test]
    fn wrong_psk_fails_phase1() {
        let ts = ([0, 0, 0, 0], [0, 0, 0, 0]);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(b"right".to_vec()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(b"wrong".to_vec()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(1);
        let mut re = SeedEntropy::new(2);
        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let (msg2, _rstate) = respond_aggressive(&rcfg, &msg1, &mut re, "192.168.0.1:500".parse().unwrap(), "10.1.1.1:500".parse().unwrap()).unwrap();
        assert!(matches!(ai.complete(&msg2, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap()), Err(IkeError::AuthFailed)));
    }

    /// Regression test for the same bug class as `phase1`'s own
    /// `initiator_sa_carries_the_configured_lifetime_not_a_hardcoded_one`,
    /// but for the ESP SA lifetime: `esp_sa` must carry whatever
    /// `life_duration` it's given, not this module's old hardcoded `3600`.
    #[test]
    fn esp_sa_carries_the_configured_lifetime_not_a_hardcoded_one() {
        let sa = esp_sa(0x1234, SkCipher::Aes256Gcm, None, false, 900);
        let life = sa.proposals[0].transforms[0].attr_u32(esp_attr::LIFE_DURATION);
        assert_eq!(life, Some(900), "must carry the configured lifetime, not the old hardcoded 3600");
    }

    /// [`negotiated_p2_lifetime`] must prefer the responder's own chosen
    /// value (RFC 2407 §4.5.4: the responder may shorten the
    /// initiator's offer) and fall back to `offered` only when the
    /// responder's ESP SA payload carries no `LIFE_DURATION` attribute at
    /// all -- the ESP-DOI counterpart to `phase1`'s
    /// `negotiated_p1_lifetime_prefers_the_responders_value_and_falls_back_when_absent`.
    #[test]
    fn negotiated_p2_lifetime_prefers_the_responders_value_and_falls_back_when_absent() {
        let sa_with_lifetime = esp_sa(0x1234, SkCipher::Aes256Gcm, None, false, 900);
        let ps_with = vec![isakmp::Payload { payload_type: payload::SA, data: sa_with_lifetime.to_bytes() }];
        assert_eq!(negotiated_p2_lifetime(&ps_with, 3600), SaLifetime { seconds: 900, kilobytes: None }, "must prefer the responder's own chosen value");

        let sa_without_lifetime = SaPayload {
            doi: IPSEC_DOI,
            situation: SIT_IDENTITY_ONLY,
            proposals: vec![Proposal {
                num: 1,
                protocol_id: protocol::ESP,
                spi: 0x1234u32.to_be_bytes().to_vec(),
                transforms: vec![Transform { num: 1, transform_id: esp_transform_id(SkCipher::Aes256Gcm), attributes: vec![] }],
            }],
        };
        let ps_without = vec![isakmp::Payload { payload_type: payload::SA, data: sa_without_lifetime.to_bytes() }];
        assert_eq!(negotiated_p2_lifetime(&ps_without, 3600), SaLifetime { seconds: 3600, kilobytes: None }, "must fall back to the offered value when absent");

        assert_eq!(
            negotiated_p2_lifetime(&[], 3600),
            SaLifetime { seconds: 3600, kilobytes: None },
            "must fall back to the offered value when there's no SA payload at all"
        );
    }

    /// End-to-end confirmation that `rekey_child` -- the IKEv1 counterpart to
    /// IKEv2's CREATE_CHILD_SA rekey (RFC 7296 §1.3.3, §2.8 / RFC 2409 §5.5's second
    /// Quick Mode exchange) -- interoperates over real loopback sockets with
    /// a live responder: it negotiates a fresh ESP CHILD SA under the
    /// already-established Phase-1 SA, the negotiated lifetime comes back
    /// correctly, the rekeyed key material actually interoperates, and its
    /// trailing best-effort step (an explicit ESP Delete naming the
    /// just-superseded CHILD SA's local SPI -- RFC 7296 §3.11 / RFC 2408)
    /// actually reaches the peer.
    #[test]
    fn rekey_child_over_loopback_interoperates_with_a_live_responder() {
        let psk = b"correct horse battery staple".to_vec();
        let ts = ([10, 0, 99, 0], [255, 255, 255, 0]);
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ts,
            ts_remote: ts,
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: false,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            our_id: Id::ipv4([192, 168, 0, 1]),
        };
        let mut ie = SeedEntropy::new(0xAAAA);
        let mut re = SeedEntropy::new(0xBBBB);

        let initiator_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let responder_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        initiator_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        responder_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let initiator_addr = initiator_sock.local_addr().unwrap();
        let responder_addr = responder_sock.local_addr().unwrap();

        // Phase 1, plus an initial Quick Mode exchange to get an existing
        // CHILD SA to rekey away from -- both in-process, same as this
        // module's other tests. `rekey_child`'s own job only starts below.
        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, initiator_addr, responder_addr);
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, responder_addr, initiator_addr).unwrap();
        let (msg3, istate) = ai.complete(&msg2, initiator_addr, responder_addr).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();

        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, ts, ts, 3600).unwrap();
        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, old_ichild, _lifetime) = qi.complete(&qm2).unwrap();
        let _old_rchild = qr.complete(&qm3).unwrap();
        let old_local_spi = old_ichild.inbound.spi();

        // A live responder loop for the rekey itself: answer the new Quick
        // Mode exchange, then read the trailing Delete for the
        // just-superseded SPI.
        let rstate2 = rstate.clone();
        let responder = std::thread::spawn(move || {
            let mut re = re;
            let mut buf = [0u8; 8192];
            let n = responder_sock.recv(&mut buf).unwrap();
            let (msg2, qr) = respond_quick(&rstate2, &buf[..n], &mut re).unwrap();
            responder_sock.send_to(&msg2, initiator_addr).unwrap();
            let n = responder_sock.recv(&mut buf).unwrap();
            let new_rchild = qr.complete(&buf[..n]).unwrap();
            let n = responder_sock.recv(&mut buf).unwrap();
            (new_rchild, buf[..n].to_vec(), rstate2)
        });

        let (rekeyed, negotiated_lifetime) = rekey_child(
            &initiator_sock,
            &istate,
            &mut ie,
            responder_addr,
            SkCipher::Aes256Gcm,
            None,
            ts,
            ts,
            1800,
            Duration::from_secs(5),
            old_local_spi,
        )
        .unwrap();
        assert_eq!(negotiated_lifetime, 1800, "both sides offer 1800, so nothing gets shortened");

        let (mut new_rchild, delete_bytes, rstate2) = responder.join().unwrap();

        // The rekeyed key material must actually interoperate: rebuild our
        // own inbound SA from exactly what `rekey_child` handed back (the
        // same shape a caller installing kernel XFRM state would use), and
        // confirm it opens what the responder's freshly rekeyed outbound SA
        // seals.
        let mut new_ichild_in =
            EspSa::new_with_cipher(rekeyed.local_spi, rekeyed.key_in.cipher, &rekeyed.key_in.enc, &rekeyed.key_in.integ).unwrap();
        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = new_rchild.outbound.seal(&pkt, 4).unwrap();
        let (got, nh) = new_ichild_in.open(&sealed).unwrap();
        assert_eq!(got, pkt);
        assert_eq!(nh, 4);

        // The trailing Delete must name the just-superseded local SPI.
        let hdr = IsakmpHeader::parse(&delete_bytes).unwrap();
        let iv0 = crypto1::phase2_iv(rstate2.prf, &rstate2.phase1_iv, hdr.message_id, rstate2.enc_block);
        let (_h, ps, _iv) = phase2::parse_encrypted(&delete_bytes, rstate2.prf, &rstate2.skeyid_a, &rstate2.enc_key, rstate2.enc_block, &iv0).unwrap();
        let del = ps.iter().find(|p| p.payload_type == payload::DELETE).unwrap();
        let (proto, spi) = informational::parse_delete(&del.data).unwrap();
        assert_eq!(proto, protocol::ESP);
        assert_eq!(spi, old_local_spi.to_be_bytes());
    }

    // ---- IPv6 CHILD SA ----

    fn v6(a: &str) -> Ipv6Addr {
        a.parse().unwrap()
    }

    /// A completed Phase 1 (Aggressive, PSK) between an initiator and a
    /// responder, as `(initiator state, responder state, initiator entropy,
    /// responder entropy)`.
    fn phase1_pair(seed_i: u64, seed_r: u64, i_addr: SocketAddr, r_addr: SocketAddr) -> (Phase1State, Phase1State, SeedEntropy, SeedEntropy) {
        let psk = b"correct horse battery staple".to_vec();
        let icfg = InitiatorConfig {
            local_auth: Ikev1LocalAuth::Psk(psk.clone()),
            trusted_cas: Vec::new(),
            now_unix: 0,
            key_len: 32,
            our_id: Id::ipv4([10, 1, 1, 1]),
            group: DhGroup::Modp1024,
            xauth: false,
            xauth_creds: None,
            ts_local: ([0; 4], [0; 4]),
            ts_remote: ([0; 4], [0; 4]),
            esp_cipher: SkCipher::Aes256Gcm,
            pfs_group: None,
            mode_cfg: false,
            ipv6: true,
            mode: Ikev1ExchangeMode::Aggressive,
            p1_lifetime_secs: 28800,
            p2_lifetime_secs: 3600,
            force_natt: false,
        };
        let rcfg = Phase1Config { local_auth: Ikev1LocalAuth::Psk(psk), trusted_cas: Vec::new(), now_unix: 0, our_id: Id::ipv4([192, 168, 0, 1]) };
        let mut ie = SeedEntropy::new(seed_i);
        let mut re = SeedEntropy::new(seed_r);
        let (msg1, ai) = initiate_aggressive(&icfg, &mut ie, i_addr, r_addr);
        let (msg2, rstate) = respond_aggressive(&rcfg, &msg1, &mut re, r_addr, i_addr).unwrap();
        let (msg3, istate) = ai.complete(&msg2, i_addr, r_addr).unwrap();
        rstate.verify_hash_i(&msg3).unwrap();
        (istate, rstate, ie, re)
    }

    #[test]
    fn ts_id_v6_encodes_network_and_mask_masking_host_bits() {
        let id = |b: Vec<u8>| Id::parse(&b).unwrap();

        let any = id(ts_id_v6(v6("::"), 0));
        assert_eq!(any.id_type, id_type::IPV6_ADDR_SUBNET);
        assert_eq!(any.data, vec![0u8; 32]);

        let host = id(ts_id_v6(v6("fd00::1234"), 128));
        assert_eq!(&host.data[..16], &v6("fd00::1234").octets());
        assert_eq!(&host.data[16..], &[0xffu8; 16]);

        // Host bits below the prefix are cleared from the network address.
        let net = id(ts_id_v6(v6("2001:db8:1:2:3:4:5:6"), 64));
        assert_eq!(&net.data[..16], &v6("2001:db8:1:2::").octets());
        assert_eq!(&net.data[16..], &(u128::MAX << 64).to_be_bytes());

        // An out-of-range prefix length is clamped, never a shift overflow.
        assert_eq!(id(ts_id_v6(v6("fd00::1"), 250)).data[16..], [0xffu8; 16]);
    }

    /// The IPv6 Quick Mode carries IPv6 subnet identities on the wire, the
    /// responder echoes them, and the two CHILD SAs interoperate.
    #[test]
    fn ikev1_quick_mode_ipv6_carries_ipv6_identities_and_esp_roundtrips() {
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x9101, 0x9102, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let vip = v6("fd00::abcd");
        let (qm1, qi) = initiate_quick_ipv6(&istate, &mut ie, SkCipher::Aes256Gcm, (vip, 128), (v6("::"), 0), None, 3600).unwrap();

        // What the responder sees: IDci = our VIP/128, IDcr = ::/0, both IPv6 subnets.
        let msgid = IsakmpHeader::parse(&qm1).unwrap().message_id;
        let iv0 = crypto1::phase2_iv(rstate.prf, &rstate.phase1_iv, msgid, rstate.enc_block);
        let (_h, ps, _iv) = phase2::parse_encrypted(&qm1, rstate.prf, &rstate.skeyid_a, &rstate.enc_key, rstate.enc_block, &iv0).unwrap();
        let ids: Vec<Id> = ps.iter().filter(|p| p.payload_type == payload::ID).map(|p| Id::parse(&p.data).unwrap()).collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|i| i.id_type == id_type::IPV6_ADDR_SUBNET && i.data.len() == 32));
        assert_eq!(&ids[0].data[..16], &vip.octets());
        assert_eq!(&ids[0].data[16..], &[0xffu8; 16]);
        assert_eq!(ids[1].data, vec![0u8; 32]);

        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, mut ichild, _lifetime) = qi.complete(&qm2).unwrap();
        let mut rchild = qr.complete(&qm3).unwrap();

        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = ichild.outbound.seal(&pkt, 41).unwrap();
        let (got, nh) = rchild.inbound.open(&sealed).unwrap();
        assert_eq!((got, nh), (pkt.clone(), 41));
        let sealed_r = rchild.outbound.seal(&pkt, 41).unwrap();
        assert_eq!(ichild.inbound.open(&sealed_r).unwrap().0, pkt);
    }

    /// Two Quick Modes under one Phase 1 -- the IPv4 CHILD SA and the IPv6
    /// one -- are independent: distinct SPIs and distinct keys.
    #[test]
    fn a_second_quick_mode_for_ipv6_yields_an_independent_child_sa() {
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x9201, 0x9202, "10.1.1.1:500".parse().unwrap(), "192.168.0.1:500".parse().unwrap());
        let ts4 = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, ts4, ([0; 4], [0; 4]), 3600).unwrap();
        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, child4, _) = qi.complete(&qm2).unwrap();
        qr.complete(&qm3).unwrap();

        let (qm1, qi) = initiate_quick_ipv6(&istate, &mut ie, SkCipher::Aes256Gcm, (v6("fd00::1"), 128), (v6("::"), 0), None, 3600).unwrap();
        let (qm2, qr) = respond_quick(&rstate, &qm1, &mut re).unwrap();
        let (qm3, child6, _) = qi.complete(&qm2).unwrap();
        qr.complete(&qm3).unwrap();

        assert_ne!(child4.inbound.spi(), child6.inbound.spi());
        assert_ne!(child4.outbound.spi(), child6.outbound.spi());
        assert_ne!(child4.outbound.key_material(), child6.outbound.key_material());
    }

    /// A responder loop for the tests below: answers one Quick Mode (msg1 →
    /// msg2, msg3), then optionally reads the trailing Delete.
    fn spawn_quick_responder(
        sock: UdpSocket,
        rstate: Phase1State,
        mut re: SeedEntropy,
        reply_to: SocketAddr,
        expect_delete: bool,
    ) -> std::thread::JoinHandle<(ChildSa, Option<Vec<u8>>, Phase1State)> {
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let n = sock.recv(&mut buf).unwrap();
            let (msg2, qr) = respond_quick(&rstate, &buf[..n], &mut re).unwrap();
            sock.send_to(&msg2, reply_to).unwrap();
            let n = sock.recv(&mut buf).unwrap();
            let child = qr.complete(&buf[..n]).unwrap();
            let delete = expect_delete.then(|| {
                let n = sock.recv(&mut buf).unwrap();
                buf[..n].to_vec()
            });
            (child, delete, rstate)
        })
    }

    fn loopback_pair() -> (UdpSocket, UdpSocket, SocketAddr, SocketAddr) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        (a, b, aa, ba)
    }

    #[test]
    fn create_child_ipv6_over_loopback_interoperates_and_sends_no_delete() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, re) = phase1_pair(0x9301, 0x9302, iaddr, raddr);
        let responder = spawn_quick_responder(rsock, rstate, re, iaddr, false);

        let (rekeyed, lifetime) = create_child_ipv6(
            &isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 1800, Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(lifetime, 1800);

        let (mut rchild, delete, _rstate) = responder.join().unwrap();
        assert!(delete.is_none());
        let mut ours = EspSa::new_with_cipher(rekeyed.local_spi, rekeyed.key_in.cipher, &rekeyed.key_in.enc, &rekeyed.key_in.integ).unwrap();
        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = rchild.outbound.seal(&pkt, 41).unwrap();
        assert_eq!(ours.open(&sealed).unwrap(), (pkt, 41));
    }

    /// The IPv6 rekey renegotiates with IPv6 identities and then deletes the
    /// superseded IPv6 SA -- by its own SPI, leaving the IPv4 SA alone.
    #[test]
    fn rekey_child_ipv6_over_loopback_deletes_the_superseded_ipv6_sa() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, re) = phase1_pair(0x9401, 0x9402, iaddr, raddr);
        let old_local_spi = 0x0bad_cafe;
        let responder = spawn_quick_responder(rsock, rstate, re, iaddr, true);

        let (rekeyed, _) = rekey_child_ipv6(
            &isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 1800, Duration::from_secs(5), old_local_spi,
        )
        .unwrap();
        let (_rchild, delete, rstate) = responder.join().unwrap();
        assert_ne!(rekeyed.local_spi, old_local_spi);

        let delete = delete.unwrap();
        let hdr = IsakmpHeader::parse(&delete).unwrap();
        let iv0 = crypto1::phase2_iv(rstate.prf, &rstate.phase1_iv, hdr.message_id, rstate.enc_block);
        let (_h, ps, _iv) = phase2::parse_encrypted(&delete, rstate.prf, &rstate.skeyid_a, &rstate.enc_key, rstate.enc_block, &iv0).unwrap();
        let del = ps.iter().find(|p| p.payload_type == payload::DELETE).unwrap();
        let (proto, spi) = informational::parse_delete(&del.data).unwrap();
        assert_eq!((proto, spi), (protocol::ESP, &old_local_spi.to_be_bytes()[..]));
    }

    /// A gateway with no IPv6 Phase 2 rejects with an error Notify: the create
    /// fails at once with the real reason instead of running out the timeout.
    #[test]
    fn create_child_ipv6_fails_fast_when_the_peer_answers_with_an_error_notify() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x9501, 0x9502, iaddr, raddr);
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let n = rsock.recv(&mut buf).unwrap();
            let refused = IsakmpHeader::parse(&buf[..n]).unwrap().message_id;
            let subject = informational::RefusalSubject::Message;
            let (_, reject) = informational::build_error_notify(&rstate, &mut re, informational::RefusalNotify::InvalidIdInformation, subject, refused).unwrap();
            rsock.send_to(&reject, iaddr).unwrap();
        });

        let started = Instant::now();
        let err = match create_child_ipv6(
            &isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_secs(4),
        ) {
            Err(DriverError::Ike(e)) => e,
            other => panic!("expected an IKE error, got {:?}", other.map(|_| ())),
        };
        responder.join().unwrap();
        assert_eq!(err, IkeError::PeerRejected { notify_type: 18, name: "INVALID_ID_INFORMATION" });
        assert!(started.elapsed() < Duration::from_secs(3), "must not wait out the timeout");
    }

    /// A real full-tunnel teardown: the gateway deletes the Quick Mode SA
    /// first (which is what starts a from-scratch recreate through
    /// `rekey_child` in the worker's `check_liveness_ikev1`) and the ISAKMP
    /// SA a moment later, which can race in while that recreate's own
    /// exchange is still waiting for its Quick Mode reply. Confirmed live
    /// against a real FortiGate that this used to be silently discarded as
    /// "not the message we're waiting for", leaving the recreate to time out
    /// and retry forever against a peer with no Phase 1 SA left at all --
    /// this must surface as `IkeError::PeerTornDown` instead, immediately.
    #[test]
    fn rekey_child_reports_peer_torn_down_when_the_isakmp_sa_is_deleted_mid_exchange() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x9511, 0x9512, iaddr, raddr);
        let old_local_spi = 0x0bad_f00d;
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            rsock.recv(&mut buf).unwrap(); // the recreate's Quick Mode msg1
            let isakmp_delete = informational::build_isakmp_delete(&rstate, &mut re).unwrap();
            rsock.send_to(&isakmp_delete, iaddr).unwrap();
        });

        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, Duration::from_secs(4), old_local_spi);
        responder.join().unwrap();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::PeerTornDown))), "got {:?}", err.map(|_| ()));
    }

    /// Anything else the peer sends is skipped and the timeout still applies.
    #[test]
    fn create_child_ipv6_times_out_when_the_peer_stays_silent() {
        let (isock, _rsock, iaddr, raddr) = loopback_pair();
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x9601, 0x9602, iaddr, raddr);
        let err = create_child_ipv6(
            &isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_millis(300),
        );
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
    }

    /// RFC 2408 §5.1: an unanswered message 1 is sent again, byte for byte.
    /// Here the gateway never gets the first one, and its answer to the second
    /// is lost; the third gets that same answer again -- what a responder does
    /// with a request it has already answered -- and the rekey completes as
    /// usual, trailing Delete included.
    #[test]
    fn a_quick_mode_rekey_whose_request_then_reply_is_lost_is_retransmitted_until_answered() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, mut re) = phase1_pair(0x9a01, 0x9a02, iaddr, raddr);
        let old_local_spi = 0x0bad_beef;
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut recv = || {
                let n = rsock.recv(&mut buf).unwrap();
                buf[..n].to_vec()
            };
            let first = recv(); // lost on its way
            let second = recv();
            let (msg2, qr) = respond_quick(&rstate, &second, &mut re).unwrap(); // lost on its way back
            let third = recv();
            rsock.send_to(&msg2, iaddr).unwrap();
            let child = qr.complete(&recv()).unwrap();
            let delete = recv();
            ([first, second, third], child, delete, rstate)
        });

        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let (rekeyed, lifetime) =
            rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 1800, Duration::from_millis(300), old_local_spi)
                .unwrap();
        assert_eq!(lifetime, 1800);
        let (requests, mut rchild, delete, rstate) = responder.join().unwrap();
        assert!(requests.iter().all(|r| *r == requests[0]), "a retransmission must be the same bytes");

        let mut ours = EspSa::new_with_cipher(rekeyed.local_spi, rekeyed.key_in.cipher, &rekeyed.key_in.enc, &rekeyed.key_in.integ).unwrap();
        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = rchild.outbound.seal(&pkt, 4).unwrap();
        assert_eq!(ours.open(&sealed).unwrap(), (pkt, 4));

        let hdr = IsakmpHeader::parse(&delete).unwrap();
        let iv0 = crypto1::phase2_iv(rstate.prf, &rstate.phase1_iv, hdr.message_id, rstate.enc_block);
        let (_h, ps, _iv) = phase2::parse_encrypted(&delete, rstate.prf, &rstate.skeyid_a, &rstate.enc_key, rstate.enc_block, &iv0).unwrap();
        let del = ps.iter().find(|p| p.payload_type == payload::DELETE).unwrap();
        assert_eq!(informational::parse_delete(&del.data).unwrap(), (protocol::ESP, &old_local_spi.to_be_bytes()[..]));
    }

    /// A gateway that never answers gets message 1 three times, the same bytes
    /// each time, and then the rekey fails as timed out -- with no Delete for
    /// the old CHILD SA, which is still the one in use.
    #[test]
    fn a_quick_mode_rekey_never_answered_fails_after_three_attempts_and_deletes_nothing() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x9b01, 0x9b02, iaddr, raddr);
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let timeout = Duration::from_millis(200);
        let started = Instant::now();
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, timeout, 0x0bad_beef);
        let elapsed = started.elapsed();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
        assert!(elapsed >= timeout * 3, "each attempt gets the whole timeout, took {elapsed:?}");

        rsock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0u8; 8192];
        let mut sent = Vec::new();
        while let Ok(n) = rsock.recv(&mut buf) {
            sent.push(buf[..n].to_vec());
        }
        assert_eq!(sent.len(), 3, "message 1 and two retransmissions, and no Delete");
        assert!(sent.iter().all(|m| *m == sent[0]), "a retransmission must be the same bytes");
        assert_eq!(IsakmpHeader::parse(&sent[0]).unwrap().exchange_type, exchange::QUICK);
    }

    /// RFC 2408 §5.1: the retransmissions of message 1 are separated by longer and
    /// longer intervals, not by a fixed timer, and the exchange is given up on
    /// after the same time a fixed timer of `timeout` per send would have taken:
    /// the caller's timeout policy for a gateway that is gone is unchanged.
    #[test]
    fn a_quick_mode_rekey_separates_its_retransmissions_by_longer_and_longer_intervals() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x9b11, 0x9b12, iaddr, raddr);
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let timeout = Duration::from_millis(500);
        rsock.set_read_timeout(Some(timeout * 5)).unwrap();
        let recorder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut times = Vec::new();
            while rsock.recv(&mut buf).is_ok() {
                times.push(Instant::now());
            }
            times
        });
        let started = Instant::now();
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, timeout, 0x0bad_beef);
        let elapsed = started.elapsed();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
        let times = recorder.join().unwrap();
        assert_eq!(times.len() as u32, QUICK_MODE_ATTEMPTS);
        let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.windows(2).all(|g| g[1] >= g[0] + Duration::from_millis(100)), "the waits between the sends were {gaps:?}");
        let budget = timeout * QUICK_MODE_ATTEMPTS;
        assert!(elapsed + TIMER_SLACK >= budget && elapsed < budget + Duration::from_millis(600), "gave up after {elapsed:?}, budget {budget:?}");
    }

    /// RFC 2408 §5.1: the rekey's timer follows what the ISAKMP SA has measured of the
    /// path, and the caller's patience still ends it. 20 ms measured is a timer of 60 ms
    /// (the floor here is 50 ms), so the 900 ms of a 300 ms timeout hold four sends, at
    /// 0, 60, 180 and 420 ms with the last wait to 900, where the fixed schedule makes
    /// three -- and the rekey that nothing answers backs the timer off once per wait.
    #[test]
    fn a_quick_mode_rekey_follows_the_round_trip_the_isakmp_sa_measured() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (mut istate, _rstate, mut ie, _re) = phase1_pair(0x9b51, 0x9b52, iaddr, raddr);
        istate.rtt = rtt::RoundTrips::with_floor(Duration::from_millis(50));
        istate.rtt.sampled(Duration::from_millis(20));
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let timeout = Duration::from_millis(300);
        rsock.set_read_timeout(Some(timeout * 5)).unwrap();
        let recorder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut times = Vec::new();
            while rsock.recv(&mut buf).is_ok() {
                times.push(Instant::now());
            }
            times
        });
        let started = Instant::now();
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, timeout, 0x0bad_beef);
        let elapsed = started.elapsed();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
        let times = recorder.join().unwrap();
        assert_eq!(times.len(), 4, "the measured timer fits four sends in three timeouts");
        let at: Vec<u128> = times.iter().map(|t| (*t - times[0]).as_millis() / 20).collect();
        assert!(at[1] >= 2 && at[1] <= 6 && at[2] >= 8 && at[2] <= 12, "the sends were at {:?} ms", times.iter().map(|t| (*t - times[0]).as_millis()).collect::<Vec<_>>());
        let budget = timeout * QUICK_MODE_ATTEMPTS;
        assert!(elapsed + TIMER_SLACK >= budget && elapsed < budget + Duration::from_millis(600), "gave up after {elapsed:?}, budget {budget:?}");
        assert_eq!(istate.rtt.backoff(), 4, "four timers ran out");
    }

    /// The same with a stream of datagrams for some other exchange arriving all the while:
    /// what is read cannot lengthen the measured timer's waits or the patience.
    #[test]
    fn a_measured_quick_mode_rekey_keeps_its_schedule_however_many_stray_datagrams_arrive() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (mut istate, _rstate, mut ie, _re) = phase1_pair(0x9b61, 0x9b62, iaddr, raddr);
        istate.rtt = rtt::RoundTrips::with_floor(Duration::from_millis(50));
        istate.rtt.sampled(Duration::from_millis(20));
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let timeout = Duration::from_millis(300);
        rsock.set_read_timeout(Some(timeout * 5)).unwrap();
        let recorder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut count = 0;
            while rsock.recv(&mut buf).is_ok() {
                count += 1;
            }
            count
        });
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let flood = std::thread::spawn(move || {
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            let stray =
                IsakmpHeader { init_cookie: [0x11; 8], resp_cookie: [0x22; 8], next_payload: 0, version: 0x10, exchange_type: exchange::QUICK, flags: 0, message_id: 7, length: 28 }
                    .to_bytes();
            let end = Instant::now() + Duration::from_secs(3);
            while !flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < end {
                let _ = sender.send_to(&stray, iaddr);
            }
        });

        let started = Instant::now();
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, timeout, 0x0bad_beef);
        let elapsed = started.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        flood.join().unwrap();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
        assert_eq!(recorder.join().unwrap(), 4, "four sends, however much else was read");
        let budget = timeout * QUICK_MODE_ATTEMPTS;
        assert!(elapsed + TIMER_SLACK >= budget && elapsed < budget + Duration::from_millis(600), "gave up after {elapsed:?}, budget {budget:?}");
    }

    /// A rekey that is answered is a sample of the path, in the estimate of the SA it ran
    /// under (every copy of it): what the next rekey's timer follows.
    #[test]
    fn a_quick_mode_rekey_that_is_answered_is_measured_in_the_isakmp_sas_estimate() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, re) = phase1_pair(0x9b71, 0x9b72, iaddr, raddr);
        let copy = istate.clone();
        assert_eq!(istate.rtt.samples(), 0);
        let responder = spawn_quick_responder(rsock, rstate, re, iaddr, true);
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 1800, Duration::from_secs(5), 0x0bad_f00d).unwrap();
        responder.join().unwrap();
        assert_eq!(copy.rtt.samples(), 1, "one Quick Mode message 2, answered the first time");
        let measured = copy.rtt.smoothed().unwrap();
        assert!(measured > Duration::ZERO && measured < Duration::from_secs(2), "measured {measured:?} on loopback");
        assert_eq!(copy.rtt.backoff(), 0);
    }

    /// A `timeout` of nothing leaves no time to wait anywhere: message 1 still
    /// goes out three times, one after the other, and the rekey fails as timed out
    /// -- no panic, no Delete.
    #[test]
    fn a_quick_mode_rekey_with_a_zero_timeout_sends_three_times_at_once_and_fails_as_timed_out() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x9b21, 0x9b22, iaddr, raddr);
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let started = Instant::now();
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, Duration::ZERO, 0x0bad_beef);
        let elapsed = started.elapsed();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
        assert!(elapsed < Duration::from_millis(500), "a zero timeout took {elapsed:?}");

        rsock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0u8; 8192];
        let mut sent = Vec::new();
        while let Ok(n) = rsock.recv(&mut buf) {
            sent.push(buf[..n].to_vec());
        }
        assert_eq!(sent.len() as u32, QUICK_MODE_ATTEMPTS, "message 1 and two retransmissions, and no Delete");
        assert!(sent.iter().all(|m| *m == sent[0]));
    }

    /// The largest `Duration` there is as the timeout: the waits are sevenths of
    /// it (`Duration::MAX` saturates the three-fold total), none of them overflows
    /// the clock, and a gateway that answers at once is still answered. The
    /// longest of the three waits, 4/7 of the largest `Duration`, would overflow
    /// `Instant` -- but only after the first two, some 8e18 seconds, had run out.
    #[test]
    fn a_quick_mode_rekey_with_the_largest_timeout_there_is_completes_when_answered() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, re) = phase1_pair(0x9b31, 0x9b32, iaddr, raddr);
        let old_local_spi = 0x0bad_f00d;
        let responder = spawn_quick_responder(rsock, rstate, re, iaddr, true);
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let (_rekeyed, lifetime) =
            rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 1800, Duration::MAX, old_local_spi).unwrap();
        assert_eq!(lifetime, 1800);
        responder.join().unwrap();
    }

    /// The tolerance of the lower bounds of these tests that compare a measured
    /// time with the timeouts of a rekey. A timed receive can end up to about
    /// one system timer tick before the time asked for (~16 ms on Windows, where
    /// the timer's granularity is 15.6 ms; seen natively: 1.1998 s for 1.2 s).
    /// The schedule is right; a bound stricter than the timer is not. Upper
    /// bounds are not widened.
    const TIMER_SLACK: Duration = Duration::from_millis(20);

    /// However many datagrams for some other exchange reach the socket, the
    /// retransmissions leave when their waits say, and the rekey is given up on
    /// when the timeouts say: what arrives cannot lengthen a wait, and reading it
    /// cannot keep the next send from going out.
    #[test]
    fn a_quick_mode_rekey_keeps_its_schedule_however_many_stray_datagrams_arrive() {
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x9b41, 0x9b42, iaddr, raddr);
        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let timeout = Duration::from_millis(400);
        rsock.set_read_timeout(Some(timeout * 5)).unwrap();
        let recorder = std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut times = Vec::new();
            while rsock.recv(&mut buf).is_ok() {
                times.push(Instant::now());
            }
            times
        });
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let flood = std::thread::spawn(move || {
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            let stray =
                IsakmpHeader { init_cookie: [0x11; 8], resp_cookie: [0x22; 8], next_payload: 0, version: 0x10, exchange_type: exchange::QUICK, flags: 0, message_id: 7, length: 28 }
                    .to_bytes();
            let end = Instant::now() + Duration::from_secs(3);
            while !flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < end {
                let _ = sender.send_to(&stray, iaddr);
            }
        });

        let started = Instant::now();
        let err = rekey_child(&isock, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 3600, timeout, 0x0bad_beef);
        let elapsed = started.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        flood.join().unwrap();
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));
        let times = recorder.join().unwrap();
        assert_eq!(times.len() as u32, QUICK_MODE_ATTEMPTS);
        let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.windows(2).all(|g| g[1] >= g[0] + Duration::from_millis(100)), "the waits between the sends were {gaps:?}");
        let budget = timeout * QUICK_MODE_ATTEMPTS;
        assert!(elapsed + TIMER_SLACK >= budget && elapsed < budget + Duration::from_millis(600), "gave up after {elapsed:?}, budget {budget:?}");
    }

    /// The reason `IkeSocket` exists: a host whose ESP pump is the only reader
    /// of the IKE socket hands the exchange its IKE datagrams through a
    /// [`ChannelIo`]. A Quick Mode rekey then completes -- reply read from the
    /// channel, both the exchange messages and the trailing Delete sent out
    /// through the shared socket -- although ESP arrives on that socket too.
    #[test]
    fn rekey_child_completes_through_a_channel_while_a_pump_owns_the_socket() {
        use crate::transport::{spawn_pump_reader, ChannelIo};
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, re) = phase1_pair(0x9701, 0x9702, iaddr, raddr);
        let old_local_spi = 0x0bad_f00d;
        let responder = spawn_quick_responder(rsock, rstate, re, iaddr, true);
        // Everything is forwarded here (`marked_only: false`): this Phase 1 is
        // not floated, so its datagrams carry no non-ESP marker.
        let (rx, _pump) = spawn_pump_reader(&isock, false);
        let io = ChannelIo::new(isock, rx, raddr);

        let ts = ([10, 212, 134, 202], [255, 255, 255, 255]);
        let (rekeyed, lifetime) =
            rekey_child(&io, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, ts, ([0; 4], [0; 4]), 1800, Duration::from_secs(5), old_local_spi).unwrap();
        assert_eq!(lifetime, 1800);
        assert_ne!(rekeyed.local_spi, old_local_spi);

        let (mut rchild, delete, _rstate) = responder.join().unwrap();
        assert!(delete.is_some(), "the Delete for the superseded SA must go out through the channel's socket");
        let mut ours = EspSa::new_with_cipher(rekeyed.local_spi, rekeyed.key_in.cipher, &rekeyed.key_in.enc, &rekeyed.key_in.integ).unwrap();
        let pkt: Vec<u8> = (0..40u8).collect();
        let sealed = rchild.outbound.seal(&pkt, 4).unwrap();
        assert_eq!(ours.open(&sealed).unwrap(), (pkt, 4));
    }

    /// The IPv6 CHILD SA creation takes the same route.
    #[test]
    fn create_child_ipv6_completes_through_a_channel_while_a_pump_owns_the_socket() {
        use crate::transport::{spawn_pump_reader, ChannelIo};
        let (isock, rsock, iaddr, raddr) = loopback_pair();
        let (istate, rstate, mut ie, re) = phase1_pair(0x9801, 0x9802, iaddr, raddr);
        let responder = spawn_quick_responder(rsock, rstate, re, iaddr, false);
        let (rx, _pump) = spawn_pump_reader(&isock, false);
        let io = ChannelIo::new(isock, rx, raddr);

        let (_rekeyed, lifetime) = create_child_ipv6(
            &io, &istate, &mut ie, raddr, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 1800, Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(lifetime, 1800);
        responder.join().unwrap();
    }

    /// A silent peer still runs out the timeout through the channel, and a
    /// dead channel is an error rather than a hang.
    #[test]
    fn create_child_ipv6_through_a_channel_times_out_and_reports_a_dead_reader() {
        use crate::transport::{spawn_pump_reader, ChannelIo};
        let (isock, _rsock, iaddr, raddr) = loopback_pair();
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x9901, 0x9902, iaddr, raddr);
        let (rx, pump) = spawn_pump_reader(&isock, false);
        let io = ChannelIo::new(isock, rx, raddr);
        let ask = |ie: &mut SeedEntropy| {
            create_child_ipv6(&io, &istate, ie, raddr, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_millis(300))
        };
        let err = ask(&mut ie);
        assert!(matches!(err, Err(DriverError::Ike(IkeError::Crypto(m))) if m.contains("timed out")), "got {:?}", err.map(|_| ()));

        drop(pump); // the reader is gone, its sender with it
        assert!(matches!(ask(&mut ie), Err(DriverError::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe));
    }

    // ---- What a Quick Mode answer / offer must look like (RFC 2408 §4.2, RFC 2407 §4.5) ----

    const QM_TS: ([u8; 4], [u8; 4]) = ([10, 0, 99, 0], [255, 255, 255, 0]);
    const QM_ADDRS: (&str, &str) = ("10.1.1.1:500", "192.168.0.1:500");

    /// The first proposal's first transform -- the one `esp_sa` builds.
    fn xf(sa: &mut SaPayload) -> &mut Transform {
        &mut sa.proposals[0].transforms[0]
    }

    /// Replace the ENCAP_MODE attribute (`None` = leave it out).
    fn set_encap(sa: &mut SaPayload, mode: Option<u16>) {
        let t = xf(sa);
        t.attributes.retain(|a| a.attr_type != esp_attr::ENCAP_MODE);
        if let Some(m) = mode {
            t.attributes.push(Attribute::short(esp_attr::ENCAP_MODE, m));
        }
    }

    /// Replace every lifetime attribute with `attrs`, in that order.
    fn set_life(sa: &mut SaPayload, attrs: Vec<Attribute>) {
        let t = xf(sa);
        t.attributes.retain(|a| a.attr_type != esp_attr::LIFE_TYPE && a.attr_type != esp_attr::LIFE_DURATION);
        t.attributes.extend(attrs);
    }

    fn life_type(kind: u16) -> Attribute {
        Attribute::short(esp_attr::LIFE_TYPE, kind)
    }

    fn life_dur(v: u32) -> Attribute {
        Attribute::long_u32(esp_attr::LIFE_DURATION, v)
    }

    /// Fail, naming every case, unless each answer was refused with an error
    /// `want` accepts.
    fn assert_all_refused(cases: Vec<(&'static str, Result<u32, IkeError>)>, want: impl Fn(&IkeError) -> bool) {
        let bad: Vec<String> = cases
            .into_iter()
            .filter_map(|(name, r)| match r {
                Err(e) if want(&e) => None,
                other => Some(format!("  {name}: {other:?}")),
            })
            .collect();
        assert!(bad.is_empty(), "these were not refused as they must be:\n{}", bad.join("\n"));
    }

    fn no_proposal(e: &IkeError) -> bool {
        matches!(e, IkeError::NoProposalChosen)
    }

    fn malformed(e: &IkeError) -> bool {
        matches!(e, IkeError::MalformedPayload(_))
    }

    /// What an initiator is left with by [`initiator_holdings_sas`]: the payloads
    /// of its message 3, its CHILD SA, and the lifetime it negotiated.
    type InitiatorHoldings = (Vec<(u8, Vec<u8>)>, ChildSa, SaLifetime);

    /// The initiator's half of a Quick Mode against an authentic message 2
    /// carrying `sas` -- by default the one SA `esp_sa` builds for exactly
    /// what was offered (`offered_life` seconds, NAT-T `floated` or not), which
    /// `edit` may then alter. Yields the negotiated lifetime.
    fn initiator_answer_sas(floated: bool, offered_life: u32, edit: impl FnOnce(&mut Vec<SaPayload>)) -> Result<u32, IkeError> {
        initiator_holdings_sas(floated, offered_life, edit).map(|(_msg3, _child, life)| life.seconds)
    }

    /// [`initiator_answer_sas`], yielding everything the initiator is left with:
    /// the payloads of its message 3 (read back, for the wire bytes of a CBC
    /// message follow from the ciphertext of message 2 and so from its every
    /// byte), the CHILD SA and the lifetime. The entropy is fixed, so two runs
    /// differ only by the answer.
    fn initiator_holdings_sas(floated: bool, offered_life: u32, edit: impl FnOnce(&mut Vec<SaPayload>)) -> Result<InitiatorHoldings, IkeError> {
        let (mut istate, mut rstate, mut ie, mut re) = phase1_pair(0x5101, 0x5102, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        istate.floated = floated;
        rstate.floated = floated;
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, QM_TS, QM_TS, offered_life).unwrap();
        let mut sas = vec![esp_sa(0xAAAA_BBBB, SkCipher::Aes256Gcm, None, floated, offered_life)];
        edit(&mut sas);
        let refs: Vec<&SaPayload> = sas.iter().collect();
        let id = ts_id(QM_TS.0, QM_TS.1);
        let msg2 = forge_answer(&rstate, &qm1, &mut re, &refs, &[id.clone(), id]);
        let (msg3, child, life) = qi.complete_with_lifetime(&msg2)?;
        let iv0 = crypto1::phase2_iv(rstate.prf, &rstate.phase1_iv, IsakmpHeader::parse(&qm1).unwrap().message_id, rstate.enc_block);
        let (_h, _ps, iv1) = phase2::parse_encrypted(&qm1, rstate.prf, &rstate.skeyid_a, &rstate.enc_key, rstate.enc_block, &iv0).unwrap();
        let (_h, _ps, iv2) = phase2::decrypt_payloads(&msg2, &rstate.enc_key, rstate.enc_block, &iv1).unwrap();
        let (_h, ps3, _iv) = phase2::decrypt_payloads(&msg3, &rstate.enc_key, rstate.enc_block, &iv2).unwrap();
        Ok((ps3.into_iter().map(|p| (p.payload_type, p.data)).collect(), child, life))
    }

    fn initiator_holdings(offered_life: u32, edit: impl FnOnce(&mut SaPayload)) -> Result<InitiatorHoldings, IkeError> {
        initiator_holdings_sas(false, offered_life, |sas| edit(&mut sas[0]))
    }

    /// Both SAs of `child` as far as this crate lets anyone read them -- SPI,
    /// cipher, keys -- as text.
    fn child_fields(child: &ChildSa) -> Vec<String> {
        [&child.outbound, &child.inbound]
            .iter()
            .map(|sa| format!("spi {:08x}, {:?}, enc {:02x?}, integ {:02x?}", sa.spi(), sa.cipher(), sa.enc_material(), sa.integ_key()))
            .collect()
    }

    fn initiator_answer(floated: bool, offered_life: u32, edit: impl FnOnce(&mut SaPayload)) -> Result<u32, IkeError> {
        initiator_answer_sas(floated, offered_life, |sas| edit(&mut sas[0]))
    }

    /// RFC 2408 §4.2: "The initiator MUST verify that the Security Association
    /// payload received from the responder matches one of the proposals sent
    /// initially" -- and RFC 2407 §4.5 makes ENCAP_MODE one of the attributes
    /// that proposal is made of. An authentic answer selecting TRANSPORT (or
    /// the UDP-encapsulated flavour we didn't ask for, or no mode at all --
    /// "host-dependent", §4.5) for a TUNNEL offer used to be accepted.
    #[test]
    fn quick_mode_initiator_refuses_an_answer_with_another_encapsulation_mode() {
        let mut cases = Vec::new();
        for (name, mode) in [
            ("TRANSPORT answered to a TUNNEL offer", Some(2)),
            ("UDP-Encapsulated-Tunnel answered to a plain TUNNEL offer", Some(3)),
            ("UDP-Encapsulated-Transport answered to a TUNNEL offer", Some(4)),
            ("reserved mode 0", Some(0)),
            ("private-range mode 61443", Some(61443)),
            ("no ENCAP_MODE at all", None),
        ] {
            cases.push((name, initiator_answer(false, 3600, |sa| set_encap(sa, mode))));
        }
        // NAT-T (RFC 3947 §5.1): we offered UDP-Encapsulated-Tunnel.
        for (name, mode) in [
            ("plain TUNNEL answered to a UDP-Encapsulated-Tunnel offer", Some(1)),
            ("TRANSPORT answered to a UDP-Encapsulated-Tunnel offer", Some(2)),
            ("UDP-Encapsulated-Transport answered to a UDP-Encapsulated-Tunnel offer", Some(4)),
            ("no ENCAP_MODE at all, NAT-T", None),
        ] {
            cases.push((name, initiator_answer(true, 3600, |sa| set_encap(sa, mode))));
        }
        assert_all_refused(cases, no_proposal);
    }

    /// The positive controls of the test above: the answer that echoes the
    /// mode offered is accepted, plain and NAT-T.
    #[test]
    fn quick_mode_initiator_accepts_the_encapsulation_mode_it_offered() {
        assert_eq!(initiator_answer(false, 3600, |_| {}).unwrap(), 3600);
        assert_eq!(initiator_answer(true, 3600, |_| {}).unwrap(), 3600);
        // ...whatever order the responder lists the attributes in (a Life
        // Duration still right after its Life Type).
        assert_eq!(initiator_answer(false, 3600, |sa| xf(sa).attributes.rotate_left(1)).unwrap(), 3600);
        assert_eq!(initiator_answer(false, 3600, |sa| xf(sa).attributes.rotate_left(3)).unwrap(), 3600);
    }

    /// The rest of the transform: RFC 2407 §4.5 says KEY_LENGTH "must be
    /// specified" for a variable-length cipher and AUTH_ALGORITHM "MUST NOT"
    /// be for ESP without authentication; §4.5.3 aborts on an attribute or
    /// value that isn't understood. An answer that drops KEY_LENGTH (which
    /// `peer_esp_cipher` silently defaults to the very 256 we offered), adds an
    /// attribute we never offered, or repeats one with another value is not the
    /// transform we sent.
    #[test]
    fn quick_mode_initiator_refuses_an_answer_whose_attributes_differ_from_the_offer() {
        let cases = vec![
            ("KEY_LENGTH left out", initiator_answer(false, 3600, |sa| xf(sa).attributes.retain(|a| a.attr_type != esp_attr::KEY_LENGTH))),
            ("KEY_LENGTH changed", initiator_answer(false, 3600, |sa| {
                let t = xf(sa);
                t.attributes.retain(|a| a.attr_type != esp_attr::KEY_LENGTH);
                t.attributes.push(Attribute::short(esp_attr::KEY_LENGTH, 128));
            })),
            ("an AUTH_ALGORITHM on an AEAD transform", initiator_answer(false, 3600, |sa| xf(sa).attributes.push(Attribute::short(esp_attr::AUTH_ALGORITHM, 5)))),
            ("Key Rounds (7), defined but never offered", initiator_answer(false, 3600, |sa| xf(sa).attributes.push(Attribute::short(7, 1)))),
            ("a private-use attribute", initiator_answer(false, 3600, |sa| xf(sa).attributes.push(Attribute::short(0x7ffe, 1)))),
            ("a GROUP_DESC we never offered", initiator_answer(false, 3600, |sa| xf(sa).attributes.push(Attribute::short(esp_attr::GROUP_DESC, 2)))),
            ("a second, conflicting ENCAP_MODE", initiator_answer(false, 3600, |sa| xf(sa).attributes.push(Attribute::short(esp_attr::ENCAP_MODE, 2)))),
            ("ENCAP_MODE sent as a variable-length attribute (basic attributes MUST NOT)", initiator_answer(false, 3600, |sa| {
                set_encap(sa, None);
                xf(sa).attributes.push(Attribute::long_bytes(esp_attr::ENCAP_MODE, vec![0, 1]));
            })),
        ];
        assert_all_refused(cases, no_proposal);
    }

    /// RFC 2408 §4.2: the answer is one Proposal with one Transform (the
    /// receiver "MUST select a single transform for each protocol"), the ones
    /// we offered (Proposal # and Transform # are retained), in the IPsec DOI
    /// and for ESP -- the protocol we asked about. One SA payload (RFC 2409 §5.5
    /// shows a Quick Mode may carry several; one is this side's own rule).
    #[test]
    fn quick_mode_initiator_refuses_an_answer_with_the_wrong_shape() {
        // The control for the whole list: the very same builder, unedited.
        assert!(initiator_answer(false, 3600, |_| {}).is_ok());
        let cases: Vec<(&'static str, Result<u32, IkeError>)> = vec![
            ("DOI 0", initiator_answer(false, 3600, |sa| sa.doi = 0)),
            ("DOI 2", initiator_answer(false, 3600, |sa| sa.doi = 2)),
            ("situation SIT_SECRECY", initiator_answer(false, 3600, |sa| sa.situation = 2)),
            ("proposal for AH", initiator_answer(false, 3600, |sa| sa.proposals[0].protocol_id = 2)),
            ("proposal for ISAKMP", initiator_answer(false, 3600, |sa| sa.proposals[0].protocol_id = protocol::ISAKMP)),
            ("proposal for IPCOMP", initiator_answer(false, 3600, |sa| sa.proposals[0].protocol_id = 4)),
            ("another Proposal #", initiator_answer(false, 3600, |sa| sa.proposals[0].num = 2)),
            ("another Transform #", initiator_answer(false, 3600, |sa| xf(sa).num = 2)),
            ("a second proposal", initiator_answer(false, 3600, |sa| {
                let mut second = sa.proposals[0].clone();
                second.num = 2;
                sa.proposals.push(second);
            })),
            ("a second transform", initiator_answer(false, 3600, |sa| {
                let mut second = xf(sa).clone();
                second.num = 2;
                sa.proposals[0].transforms.push(second);
            })),
            ("an 8-byte SPI", initiator_answer(false, 3600, |sa| sa.proposals[0].spi = vec![1; 8])),
            ("an empty SPI", initiator_answer(false, 3600, |sa| sa.proposals[0].spi = Vec::new())),
            ("two SA payloads", initiator_answer_sas(false, 3600, |sas| {
                let second = sas[0].clone();
                sas.push(second);
            })),
        ];
        assert_all_refused(cases, no_proposal);
    }

    /// RFC 2407 §4.5: "SA Life Duration MUST always follow an SA Life Type
    /// which describes the units"; §4.5.2: a list may carry several
    /// Type/Duration pairs (100 MB *or* 24 h), which MUST be parsed; default
    /// 28800 seconds; §4.5.4: a responder may shorten the lifetime (it gives
    /// nothing longer -- this side's reading, since RFC 2409 §5 is the only RFC
    /// text against a responder changing an offer). What we use for the rekey
    /// schedule is the *seconds* pair --
    /// a kilobytes duration read as seconds (as `negotiated_p2_lifetime` did:
    /// first LIFE_DURATION, whatever its Type) is an SA that "lives" 4.6
    /// million seconds.
    #[test]
    fn quick_mode_initiator_reads_the_lifetime_in_its_own_units() {
        let ok = |offered: u32, attrs: Vec<Attribute>| initiator_answer(false, offered, |sa| set_life(sa, attrs)).unwrap();
        // A shorter lifetime is the responder's to impose.
        assert_eq!(ok(3600, vec![life_type(1), life_dur(900)]), 900);
        // Kilobytes only: no time limit was stated, the offered one applies.
        assert_eq!(ok(3600, vec![life_type(2), life_dur(4_608_000)]), 3600);
        // Both pairs, in either order (the §4.5.2 example has seconds first).
        assert_eq!(ok(3600, vec![life_type(1), life_dur(900), life_type(2), life_dur(100_000)]), 900);
        assert_eq!(ok(3600, vec![life_type(2), life_dur(100_000), life_type(1), life_dur(900)]), 900);
        // Never longer than what we offered.
        assert_eq!(ok(3600, vec![life_type(1), life_dur(86_400)]), 3600);
        // No lifetime at all: the DOI default, 28800 s, capped by our offer.
        assert_eq!(ok(3600, vec![]), 3600);
        assert_eq!(ok(86_400, vec![]), 28_800);
        // The Duration is variable-length: two octets in the basic form, two
        // in the long one, four as we send it.
        assert_eq!(ok(3600, vec![life_type(1), Attribute::short(esp_attr::LIFE_DURATION, 900)]), 900);
        assert_eq!(ok(3600, vec![life_type(1), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0x03, 0x84])]), 900);
        assert_eq!(ok(3600, vec![life_type(1), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0, 0, 0x03, 0x84])]), 900);
        // The same pair twice does not conflict.
        assert_eq!(ok(3600, vec![life_type(1), life_dur(900), life_type(1), life_dur(900)]), 900);
    }

    /// RFC 2407 §4.5 / §4.5.2 / §4.5.3: a Duration with no Type before it, a
    /// Type with no Duration after it, two different values for the same
    /// unit, a Type we don't define, and an unusable (zero or absurdly wide)
    /// duration all abort the negotiation rather than being read by luck.
    #[test]
    fn quick_mode_initiator_refuses_a_malformed_lifetime() {
        let with = |attrs: Vec<Attribute>| initiator_answer(false, 3600, |sa| set_life(sa, attrs));
        let cases = vec![
            ("a Duration with no Type before it", with(vec![life_dur(900)])),
            ("a Type with no Duration after it", with(vec![life_type(1)])),
            ("two Types in a row", with(vec![life_type(1), life_type(2), life_dur(900)])),
            ("a Duration after some other attribute", initiator_answer(false, 3600, |sa| {
                set_life(sa, vec![life_type(1)]);
                let key_length = xf(sa).attributes.iter().find(|a| a.attr_type == esp_attr::KEY_LENGTH).unwrap().clone();
                xf(sa).attributes.push(key_length);
                xf(sa).attributes.push(life_dur(900));
            })),
            ("two different seconds durations", with(vec![life_type(1), life_dur(900), life_type(1), life_dur(1800)])),
            ("two different kilobytes durations", with(vec![life_type(2), life_dur(100), life_type(2), life_dur(200)])),
            ("a zero-second lifetime", with(vec![life_type(1), life_dur(0)])),
            ("Life Type 3, reserved", with(vec![life_type(3), life_dur(900)])),
            ("Life Type 0, reserved", with(vec![life_type(0), life_dur(900)])),
            ("Life Type as a variable-length attribute", with(vec![Attribute::long_bytes(esp_attr::LIFE_TYPE, vec![0, 1]), life_dur(900)])),
            ("an empty Duration", with(vec![life_type(1), Attribute::long_bytes(esp_attr::LIFE_DURATION, Vec::new())])),
            ("a nine-octet Duration", with(vec![life_type(1), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0; 9])])),
        ];
        assert_all_refused(cases, malformed);
    }

    /// A Quick Mode message 1 as `st`'s initiator would send it -- HASH(1),
    /// then one SA payload per entry of `sas` exactly as given, Ni, IDci,
    /// IDcr -- for the offers `initiate_quick` never makes itself.
    fn craft_msg1(st: &Phase1State, sas: &[&SaPayload]) -> Vec<u8> {
        let msgid = 0x0BAD_F00D;
        let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, msgid, st.enc_block);
        let id = ts_id(QM_TS.0, QM_TS.1);
        let mut after: Vec<(u8, Vec<u8>)> = sas.iter().map(|sa| (payload::SA, sa.to_bytes())).collect();
        after.push((payload::NONCE, vec![7u8; 16]));
        after.push((payload::ID, id.clone()));
        after.push((payload::ID, id));
        phase2::build_encrypted(qm_header(st.cky_i, st.cky_r, msgid), st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0, &after).unwrap().0
    }

    /// Hand `sas` to a responder (NAT-T `floated` or not) as message 1 and
    /// read the SA payload out of its message 2.
    fn responder_answer(floated: bool, sas: &[SaPayload]) -> Result<SaPayload, IkeError> {
        let (mut istate, mut rstate, _ie, mut re) = phase1_pair(0x5201, 0x5202, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        istate.floated = floated;
        rstate.floated = floated;
        let refs: Vec<&SaPayload> = sas.iter().collect();
        let msg1 = craft_msg1(&istate, &refs);
        let (msg2, _qr) = respond_quick(&rstate, &msg1, &mut re)?;
        let hdr = IsakmpHeader::parse(&msg1).unwrap();
        let iv0 = crypto1::phase2_iv(rstate.prf, &rstate.phase1_iv, hdr.message_id, rstate.enc_block);
        let (_h, _ps, iv1) = phase2::parse_encrypted(&msg1, rstate.prf, &rstate.skeyid_a, &rstate.enc_key, rstate.enc_block, &iv0).unwrap();
        let (_h, ps, _iv2) = phase2::decrypt_payloads(&msg2, &rstate.enc_key, rstate.enc_block, &iv1).unwrap();
        Ok(SaPayload::parse(&find(&ps, payload::SA).unwrap().data).unwrap())
    }

    /// An honest ESP offer with the given ENCAP_MODE and lifetime pairs.
    fn offer(edit: impl FnOnce(&mut SaPayload)) -> SaPayload {
        let mut sa = esp_sa(0x1111_2222, SkCipher::Aes256Gcm, None, false, 3600);
        edit(&mut sa);
        sa
    }

    fn responder_refuses(cases: Vec<(&'static str, Result<SaPayload, IkeError>)>) {
        let bad: Vec<String> = cases
            .into_iter()
            .filter_map(|(name, r)| match r {
                Err(IkeError::NoProposalChosen) => None,
                other => Some(format!("  {name}: {:?}", other.map(|sa| sa.proposals))),
            })
            .collect();
        assert!(bad.is_empty(), "these offers were not refused as they must be:\n{}", bad.join("\n"));
    }

    /// The responder counterpart: it only ever builds tunnel-mode SAs, so an
    /// offer whose every transform asks for TRANSPORT, an unknown mode or no
    /// mode (RFC 2407 §4.5: "host-dependent"), in a DOI, situation or
    /// protocol it isn't speaking, or with an attribute or value it doesn't
    /// know (§4.5.3), is answered NO-PROPOSAL-CHOSEN -- not with a tunnel it
    /// was never asked for.
    #[test]
    fn quick_mode_responder_refuses_an_offer_it_cannot_honour() {
        let mut cases: Vec<(&'static str, Result<SaPayload, IkeError>)> = Vec::new();
        for (name, mode) in [
            ("TRANSPORT only", Some(2)),
            ("UDP-Encapsulated-Transport only", Some(4)),
            ("an unknown mode", Some(9)),
            ("no ENCAP_MODE", None),
        ] {
            cases.push((name, responder_answer(false, &[offer(|sa| set_encap(sa, mode))])));
        }
        cases.push(("DOI 0", responder_answer(false, &[offer(|sa| sa.doi = 0)])));
        cases.push(("situation SIT_SECRECY", responder_answer(false, &[offer(|sa| sa.situation = 2)])));
        cases.push(("AH only", responder_answer(false, &[offer(|sa| sa.proposals[0].protocol_id = 2)])));
        cases.push(("IPCOMP only", responder_answer(false, &[offer(|sa| sa.proposals[0].protocol_id = 4)])));
        cases.push(("an attribute it doesn't know", responder_answer(false, &[offer(|sa| xf(sa).attributes.push(Attribute::short(7, 1)))])));
        cases.push(("a PFS group it doesn't know", responder_answer(false, &[offer(|sa| xf(sa).attributes.push(Attribute::short(esp_attr::GROUP_DESC, 99)))])));
        cases.push(("a cipher it doesn't know", responder_answer(false, &[offer(|sa| xf(sa).transform_id = 200)])));
        cases.push(("an 8-byte SPI", responder_answer(false, &[offer(|sa| sa.proposals[0].spi = vec![1u8; 8])])));
        cases.push(("an empty SPI", responder_answer(false, &[offer(|sa| sa.proposals[0].spi = Vec::new())])));
        cases.push(("a malformed lifetime", responder_answer(false, &[offer(|sa| set_life(sa, vec![life_dur(900)]))])));
        cases.push(("conflicting lifetimes", responder_answer(false, &[offer(|sa| set_life(sa, vec![life_type(1), life_dur(900), life_type(1), life_dur(60)]))])));
        cases.push(("two SA payloads", responder_answer(false, &[offer(|_| {}), offer(|_| {})])));
        // RFC 2408 §4.2: proposals sharing a Proposal # are one suite, ANDed
        // -- ESP *and* AH -- and a suite this side can't build is no
        // proposal it can take.
        cases.push(("an AH+ESP suite (one Proposal #)", responder_answer(false, &[offer(|sa| {
            let mut ah = sa.proposals[0].clone();
            ah.protocol_id = 2;
            ah.transforms[0].transform_id = 3;
            ah.transforms[0].attributes = vec![Attribute::short(esp_attr::ENCAP_MODE, 1), Attribute::short(esp_attr::AUTH_ALGORITHM, 2)];
            sa.proposals.insert(0, ah);
        })])));
        // KEY_LENGTH is what says which AES it is (RFC 2407 §4.5).
        cases.push(("no KEY_LENGTH on AES", responder_answer(false, &[offer(|sa| xf(sa).attributes.retain(|a| a.attr_type != esp_attr::KEY_LENGTH))])));
        cases.push(("KEY_LENGTH sent twice with different values", responder_answer(false, &[offer(|sa| xf(sa).attributes.push(Attribute::short(esp_attr::KEY_LENGTH, 128)))])));
        cases.push(("ENCAP_MODE sent as a variable-length attribute", responder_answer(false, &[offer(|sa| {
            set_encap(sa, None);
            xf(sa).attributes.push(Attribute::long_bytes(esp_attr::ENCAP_MODE, vec![0u8, 1]));
        })])));
        responder_refuses(cases);
    }

    /// RFC 2408 §4.2: the responder answers with the mode that was offered
    /// (RFC 3947 §5.1: UDP-Encapsulated-Tunnel to a UDP-Encapsulated-Tunnel
    /// offer, Tunnel to a Tunnel offer) -- not whatever its own transport
    /// happens to be.
    #[test]
    fn quick_mode_responder_answers_the_encapsulation_mode_it_was_offered() {
        let encap = |sa: &SaPayload| sa.proposals[0].transforms[0].attr(esp_attr::ENCAP_MODE);
        assert_eq!(encap(&responder_answer(false, &[offer(|sa| set_encap(sa, Some(1)))]).unwrap()), Some(1));
        assert_eq!(encap(&responder_answer(true, &[offer(|sa| set_encap(sa, Some(3)))]).unwrap()), Some(3));
        assert_eq!(encap(&responder_answer(false, &[offer(|sa| set_encap(sa, Some(3)))]).unwrap()), Some(3), "a UDP-encapsulated offer on a non-floated responder");
        assert_eq!(encap(&responder_answer(true, &[offer(|sa| set_encap(sa, Some(1)))]).unwrap()), Some(1), "a plain tunnel offer on a floated responder");
    }

    /// RFC 2408 §4.2: the receiver picks one transform of one proposal -- not
    /// necessarily the first -- and "SHOULD retain the Proposal # and
    /// Transform # fields" of the offer; here the first transform is
    /// TRANSPORT and the second the tunnel it can honour.
    #[test]
    fn quick_mode_responder_picks_an_acceptable_transform_and_keeps_its_numbers() {
        let transport_first = offer(|sa| {
            let mut transport = xf(sa).clone();
            transport.num = 1;
            transport.attributes.retain(|a| a.attr_type != esp_attr::ENCAP_MODE);
            transport.attributes.push(Attribute::short(esp_attr::ENCAP_MODE, 2));
            let mut tunnel = xf(sa).clone();
            tunnel.num = 2;
            sa.proposals[0].transforms = vec![transport, tunnel];
        });
        let ans = responder_answer(false, &[transport_first]).unwrap();
        assert_eq!(ans.proposals.len(), 1);
        assert_eq!(ans.proposals[0].transforms.len(), 1, "a single transform");
        let t = &ans.proposals[0].transforms[0];
        assert_eq!(t.num, 2, "the acceptable transform's own number");
        assert_eq!(t.attr(esp_attr::ENCAP_MODE), Some(1));

        // Numbers other than 1/1 come back as offered.
        let renumbered = offer(|sa| {
            sa.proposals[0].num = 5;
            xf(sa).num = 3;
        });
        let ans = responder_answer(false, &[renumbered]).unwrap();
        assert_eq!((ans.proposals[0].num, ans.proposals[0].transforms[0].num), (5, 3));
    }

    /// The same across proposals: an AH proposal first and an ESP one second;
    /// an ESP proposal with a PFS group the responder doesn't know (it used to
    /// be silently answered as "no PFS") ahead of one it can take.
    #[test]
    fn quick_mode_responder_picks_an_acceptable_proposal_and_keeps_its_number() {
        let ah = {
            let mut p = offer(|_| {}).proposals.remove(0);
            p.num = 1;
            p.protocol_id = 2;
            p.transforms[0].transform_id = 3;
            p.transforms[0].attributes = vec![Attribute::short(esp_attr::ENCAP_MODE, 1), Attribute::short(esp_attr::AUTH_ALGORITHM, 2)];
            p
        };
        let mut esp = offer(|_| {}).proposals.remove(0);
        esp.num = 2;
        let both = SaPayload { doi: IPSEC_DOI, situation: SIT_IDENTITY_ONLY, proposals: vec![ah, esp.clone()] };
        let ans = responder_answer(false, &[both]).unwrap();
        assert_eq!(ans.proposals.len(), 1);
        assert_eq!((ans.proposals[0].num, ans.proposals[0].protocol_id), (2, protocol::ESP));

        let mut odd_group = esp.clone();
        odd_group.num = 1;
        odd_group.transforms[0].attributes.push(Attribute::short(esp_attr::GROUP_DESC, 99));
        let both = SaPayload { doi: IPSEC_DOI, situation: SIT_IDENTITY_ONLY, proposals: vec![odd_group, esp] };
        let ans = responder_answer(false, &[both]).unwrap();
        assert_eq!(ans.proposals[0].num, 2);
        assert_eq!(ans.proposals[0].transforms[0].attr(esp_attr::GROUP_DESC), None);
    }

    /// The responder's own lifetime handling reads the seconds pair too: a
    /// kilobytes duration is not a number of seconds. (The seconds pair is the
    /// first one its answer states, so `attr` reads it whatever came first in the
    /// offer; the volume limit that may follow is checked by
    /// `quick_mode_offers_seconds_only_and_answers_the_volume_limit_it_grants`.)
    #[test]
    fn quick_mode_responder_reads_the_offered_lifetime_in_its_own_units() {
        let seconds = |attrs: Vec<Attribute>| {
            let ans = responder_answer(false, &[offer(|sa| set_life(sa, attrs))]).unwrap();
            let t = &ans.proposals[0].transforms[0];
            assert_eq!(t.attr(esp_attr::LIFE_TYPE), Some(1), "the answer states its lifetime in seconds");
            t.attr_u32(esp_attr::LIFE_DURATION).unwrap()
        };
        assert_eq!(seconds(vec![life_type(1), life_dur(900)]), 900);
        assert_eq!(seconds(vec![life_type(2), life_dur(4_608_000)]), 3600, "kilobytes only: its own default, not 4.6 million seconds");
        assert_eq!(seconds(vec![life_type(2), life_dur(100_000), life_type(1), life_dur(900)]), 900);
        assert_eq!(seconds(vec![life_type(1), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0x03, 0x84])]), 900);
        assert_eq!(seconds(vec![]), 3600);
    }

    /// The lifetime attributes of every transform of `sa`, in order.
    fn life_attributes(sa: &SaPayload) -> Vec<Attribute> {
        let is_life = |a: &&Attribute| matches!(a.attr_type, esp_attr::LIFE_TYPE | esp_attr::LIFE_DURATION);
        sa.proposals.iter().flat_map(|p| p.transforms.iter()).flat_map(|t| t.attributes.iter().filter(is_life)).cloned().collect()
    }

    /// What this side offers states its lifetime as one seconds pair and never a
    /// kilobytes one -- it does not ask the peer to hold it to a volume. What it
    /// answers is the seconds pair first (the offer's; its own 3600 when the offer
    /// states none) and, when the offer states a volume limit, that limit as
    /// stated after it: neither dropped nor read as seconds, whatever its
    /// position in the offer (RFC 2407 §4.5.2, §4.5.4).
    #[test]
    fn quick_mode_offers_seconds_only_and_answers_the_volume_limit_it_grants() {
        let mut wrong = Vec::new();
        let pair = |seconds: u32| vec![life_type(1), life_dur(seconds)];
        for (name, sa) in [
            ("AES-GCM", esp_sa(1, SkCipher::Aes256Gcm, None, false, 900)),
            ("AES-GCM with PFS, UDP-encapsulated", esp_sa(1, SkCipher::Aes128Gcm, Some(DhGroup::Modp2048), true, 900)),
            ("AES-CBC with HMAC", esp_sa(1, SkCipher::Aes256Cbc(IntegAlgorithm::HmacSha2_256_128), None, false, 900)),
        ] {
            if life_attributes(&sa) != pair(900) {
                wrong.push(format!("offer, {name}: {:?}", life_attributes(&sa)));
            }
        }
        let kilobytes = |n: u32| vec![life_type(2), life_dur(n)];
        let two_octets = vec![life_type(2), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0x27, 0x10])];
        // (what is offered, the pairs answered)
        let cases: Vec<(&str, Vec<Attribute>, Vec<Attribute>)> = vec![
            ("no lifetime", vec![], pair(3600)),
            ("seconds only", pair(900), pair(900)),
            ("kilobytes only", kilobytes(100_000), [pair(3600), kilobytes(100_000)].concat()),
            ("seconds, then kilobytes", [pair(900), kilobytes(100_000)].concat(), [pair(900), kilobytes(100_000)].concat()),
            ("kilobytes, then seconds", [kilobytes(100_000), pair(900)].concat(), [pair(900), kilobytes(100_000)].concat()),
            ("the same kilobytes pair twice", [kilobytes(100_000), kilobytes(100_000)].concat(), [pair(3600), kilobytes(100_000)].concat()),
            ("a Duration in the two-octet long form", two_octets, [pair(3600), kilobytes(10_000)].concat()),
        ];
        for (name, life, answered) in cases {
            let answer = responder_answer(false, &[offer(|sa| set_life(sa, life))]).unwrap();
            if life_attributes(&answer) != answered {
                wrong.push(format!("answer to {name}: {:?}, wanted {answered:?}", life_attributes(&answer)));
            }
        }
        assert!(wrong.is_empty(), "lifetimes not stated as they must be:\n{}", wrong.join("\n"));
    }

    /// [`responder_answer`], carried on to the end: the initiator's genuine
    /// message 3 completes the exchange, and what comes back is the SA payload of
    /// message 2 with the CHILD SA the responder is left with. The entropy is
    /// fixed, so two runs differ only by the offer.
    fn responder_holdings(sas: &[SaPayload]) -> (SaPayload, ChildSa) {
        let (answer, child, _lifetime) = responder_holdings_capped(sas, None);
        (answer, child)
    }

    /// [`responder_holdings`] for a responder that limits an SA's volume to
    /// `volume_cap_kilobytes` of its own, and the lifetime it hands over
    /// ([`QuickResponder::negotiated_lifetime`]) beside what it answers and holds.
    fn responder_holdings_capped(sas: &[SaPayload], volume_cap_kilobytes: Option<u32>) -> (SaPayload, ChildSa, SaLifetime) {
        let (istate, rstate, _ie, mut re) = phase1_pair(0x5201, 0x5202, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        let refs: Vec<&SaPayload> = sas.iter().collect();
        let msg1 = craft_msg1(&istate, &refs);
        let (msg2, qr) = respond_quick_capped(&rstate, &msg1, &mut re, volume_cap_kilobytes).unwrap();
        let lifetime = qr.negotiated_lifetime();
        let hdr = IsakmpHeader::parse(&msg1).unwrap();
        let iv0 = crypto1::phase2_iv(rstate.prf, &rstate.phase1_iv, hdr.message_id, rstate.enc_block);
        let (_h, ps1, iv1) = phase2::parse_encrypted(&msg1, rstate.prf, &rstate.skeyid_a, &rstate.enc_key, rstate.enc_block, &iv0).unwrap();
        let (_h, ps2, iv2) = phase2::decrypt_payloads(&msg2, &rstate.enc_key, rstate.enc_block, &iv1).unwrap();
        let (ni, nr) = (find(&ps1, payload::NONCE).unwrap().data.clone(), find(&ps2, payload::NONCE).unwrap().data.clone());
        let h3 = hash3(rstate.prf, &rstate.skeyid_a, hdr.message_id, &ni, &nr);
        let (msg3, _) = phase2::encrypt_payloads(qm_header(rstate.cky_i, rstate.cky_r, hdr.message_id), &rstate.enc_key, rstate.enc_block, &iv2, &[(payload::HASH, h3)]).unwrap();
        let child = qr.complete(&msg3).unwrap();
        (SaPayload::parse(&find(&ps2, payload::SA).unwrap().data).unwrap(), child, lifetime)
    }

    /// The lifetime an answer's SA states: its seconds pair and its volume
    /// limit, if it has one.
    fn stated_in(answer: &SaPayload) -> SaLifetime {
        let stated = stated_lifetime(&answer.proposals[0].transforms[0]).unwrap();
        SaLifetime { seconds: stated.seconds.unwrap(), kilobytes: stated.kilobytes }
    }

    /// A volume limit the answer states is held, not thrown away: RFC 2407 §4.5.2
    /// has a lifetime state seconds and kilobytes together, and the initiator
    /// hands both to whoever runs the traffic ([`SaLifetime`]), which is the one
    /// that can count it. The seconds are what they were (the responder's own,
    /// never beyond what was offered; the DOI default when none is stated), and
    /// the limit changes nothing else -- message 3 and the keys are those of the
    /// same answer without it -- so what is held differs from the no-volume case
    /// in the kilobytes alone.
    #[test]
    fn quick_mode_initiator_holds_the_volume_limit_the_answer_states() {
        let seconds = |n: u32| vec![life_type(1), life_dur(n)];
        let kilobytes = |n: u32| vec![life_type(2), life_dur(n)];
        let two_octets = vec![life_type(2), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0x27, 0x10])];
        // (what is answered, the same without its volume limit, the lifetime held)
        let cases: Vec<(&str, Vec<Attribute>, Vec<Attribute>, SaLifetime)> = vec![
            ("1 KB only", kilobytes(1), vec![], SaLifetime { seconds: 3600, kilobytes: Some(1) }),
            ("4608000 KB only (a Cisco gateway's default)", kilobytes(4_608_000), vec![], SaLifetime { seconds: 3600, kilobytes: Some(4_608_000) }),
            ("900 s, then 1 KB", [seconds(900), kilobytes(1)].concat(), seconds(900), SaLifetime { seconds: 900, kilobytes: Some(1) }),
            ("1 KB, then 900 s", [kilobytes(1), seconds(900)].concat(), seconds(900), SaLifetime { seconds: 900, kilobytes: Some(1) }),
            ("900 s, then 4608000 KB", [seconds(900), kilobytes(4_608_000)].concat(), seconds(900), SaLifetime { seconds: 900, kilobytes: Some(4_608_000) }),
            ("the same kilobytes pair twice", [kilobytes(100_000), kilobytes(100_000)].concat(), vec![], SaLifetime { seconds: 3600, kilobytes: Some(100_000) }),
            ("a Duration in the two-octet long form", two_octets, vec![], SaLifetime { seconds: 3600, kilobytes: Some(10_000) }),
        ];
        let hold = |life: Vec<Attribute>| {
            let (msg3, child, held) = initiator_holdings(3600, |sa| set_life(sa, life)).unwrap();
            (msg3, child_fields(&child), held)
        };
        let mut wrong = Vec::new();
        for (name, with_volume, without, wanted) in cases {
            let (a, b) = (hold(with_volume), hold(without));
            if a.2 != wanted {
                wrong.push(format!("{name}: held {:?}, wanted {wanted:?}", a.2));
            }
            if b.2.kilobytes.is_some() {
                wrong.push(format!("{name}: the same answer without a volume limit held {:?}", b.2));
            }
            let differ: Vec<&str> = [("message 3", a.0 != b.0), ("CHILD SA", a.1 != b.1), ("seconds", a.2.seconds != b.2.seconds)]
                .into_iter()
                .filter(|(_, d)| *d)
                .map(|(what, _)| what)
                .collect();
            if !differ.is_empty() {
                wrong.push(format!("{name}: differs from the same answer without the volume limit in {differ:?}"));
            }
        }
        assert!(wrong.is_empty(), "answers whose volume limit was not held as stated:\n{}", wrong.join("\n"));
        let (a, b) = (hold(seconds(900)), hold(seconds(600)));
        assert_eq!((a.0 == b.0, a.1 == b.1, a.2.seconds, b.2.seconds), (true, true, 900, 600), "the comparison must see a different number of seconds");
    }

    /// [`QuickInitiator::complete`], which predates the volume limit, keeps
    /// returning the seconds alone -- the responder's own, 900 here, and not the
    /// kilobytes its answer also states -- so a caller written before
    /// [`QuickInitiator::complete_with_lifetime`] reads what it always read.
    #[test]
    fn the_older_complete_returns_the_seconds_alone_whatever_volume_the_answer_states() {
        let (mut istate, rstate, mut ie, mut re) = phase1_pair(0x5111, 0x5112, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        istate.floated = false;
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, QM_TS, QM_TS, 3600).unwrap();
        let msg2 = answer_with_life(&rstate, &qm1, &mut re, vec![life_type(2), life_dur(4_608_000), life_type(1), life_dur(900)]);
        let (_msg3, _child, seconds) = qi.complete(&msg2).unwrap();
        assert_eq!(seconds, 900);
    }

    /// The volume limit reaches the caller of a rekey or of an IPv6 CHILD SA
    /// through the exchange itself (`quick_exchange`), not only through
    /// `QuickInitiator`: a gateway answers 900 s and 4608000 KB, and what comes
    /// back is that pair, from each of the three `_with_lifetime` entry points --
    /// the older ones, which return the seconds alone, agree on those seconds.
    #[test]
    fn a_rekey_or_a_new_ipv6_child_sa_hands_over_the_volume_limit_the_gateway_states() {
        let (kilobytes, seconds) = (4_608_000u32, 900u32);
        let wanted = SaLifetime { seconds, kilobytes: Some(kilobytes) };
        type Run = Box<dyn Fn(&UdpSocket, &Phase1State, &mut SeedEntropy, SocketAddr) -> Result<(RekeyedChild, SaLifetime), DriverError>>;
        let runs: Vec<(&str, usize, Run)> = vec![
            ("rekey_child_with_lifetime", 2, Box::new(|sock, st, ie, peer| {
                rekey_child_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, QM_TS, QM_TS, 3600, Duration::from_secs(5), 0x0102_0304)
            })),
            ("rekey_child_ipv6_with_lifetime", 2, Box::new(|sock, st, ie, peer| {
                rekey_child_ipv6_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_secs(5), 0x0102_0304)
            })),
            ("create_child_ipv6_with_lifetime", 1, Box::new(|sock, st, ie, peer| {
                create_child_ipv6_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_secs(5))
            })),
        ];
        for (name, datagrams_after_answer, run) in runs {
            let (initiator, responder, _iaddr, raddr) = loopback_pair();
            let (istate, rstate, mut ie, mut re) = phase1_pair(0x5301, 0x5302, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
            let iaddr = initiator.local_addr().unwrap();
            let gateway = std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = responder.recv(&mut buf).unwrap();
                let msg2 = answer_with_life(&rstate, &buf[..n], &mut re, vec![life_type(1), life_dur(seconds), life_type(2), life_dur(kilobytes)]);
                responder.send_to(&msg2, iaddr).unwrap();
                for _ in 0..datagrams_after_answer {
                    responder.recv(&mut buf).unwrap();
                }
            });
            let (_rekeyed, held) = run(&initiator, &istate, &mut ie, raddr).unwrap_or_else(|e| panic!("{name}: {e}"));
            gateway.join().unwrap();
            assert_eq!(held, wanted, "{name}");
        }

        // The older entry points keep returning the seconds alone, whatever the
        // gateway adds to them.
        type RunSeconds = Box<dyn Fn(&UdpSocket, &Phase1State, &mut SeedEntropy, SocketAddr) -> Result<(RekeyedChild, u32), DriverError>>;
        let older: Vec<(&str, usize, RunSeconds)> = vec![
            ("rekey_child", 2, Box::new(|sock, st, ie, peer| {
                rekey_child(sock, st, ie, peer, SkCipher::Aes256Gcm, None, QM_TS, QM_TS, 3600, Duration::from_secs(5), 0x0102_0304)
            })),
            ("rekey_child_ipv6", 2, Box::new(|sock, st, ie, peer| {
                rekey_child_ipv6(sock, st, ie, peer, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_secs(5), 0x0102_0304)
            })),
            ("create_child_ipv6", 1, Box::new(|sock, st, ie, peer| {
                create_child_ipv6(sock, st, ie, peer, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_secs(5))
            })),
        ];
        for (name, datagrams_after_answer, run) in older {
            let (initiator, responder, _iaddr, raddr) = loopback_pair();
            let (istate, rstate, mut ie, mut re) = phase1_pair(0x5303, 0x5304, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
            let iaddr = initiator.local_addr().unwrap();
            let gateway = std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = responder.recv(&mut buf).unwrap();
                let msg2 = answer_with_life(&rstate, &buf[..n], &mut re, vec![life_type(1), life_dur(seconds), life_type(2), life_dur(kilobytes)]);
                responder.send_to(&msg2, iaddr).unwrap();
                for _ in 0..datagrams_after_answer {
                    responder.recv(&mut buf).unwrap();
                }
            });
            let (_rekeyed, seconds_only) = run(&initiator, &istate, &mut ie, raddr).unwrap_or_else(|e| panic!("{name}: {e}"));
            gateway.join().unwrap();
            assert_eq!(seconds_only, seconds, "{name}");
        }
    }

    /// A gateway's message 2 to `msg1` that echoes the offered identities and
    /// states the lifetime attributes `life` (in that order) on an ESP SA of its
    /// own -- what a peer with a volume limit of its own answers.
    fn answer_with_life(st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy, life: Vec<Attribute>) -> Vec<u8> {
        let hdr = IsakmpHeader::parse(msg1).unwrap();
        let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, hdr.message_id, st.enc_block);
        let (_h, ps, _iv1) = phase2::parse_encrypted(msg1, st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0).unwrap();
        let ids: Vec<Vec<u8>> = ps.iter().filter(|p| p.payload_type == payload::ID).map(|p| p.data.clone()).collect();
        let mut sa = esp_sa(0xC0FF_EE00, SkCipher::Aes256Gcm, None, false, 3600);
        set_life(&mut sa, life);
        forge_answer(st, msg1, entropy, &[&sa], &ids)
    }

    // ---- RESPONDER-LIFETIME (RFC 2407 §4.6.3.1) in message 2 ----

    /// [`answer_with_life`], with `notifies` (Notify bodies) after the
    /// identities; the gateway's inbound SPI is [`ANSWER_SPI`].
    fn answer_with_notifies(st: &Phase1State, msg1: &[u8], entropy: &mut impl Entropy, life: Vec<Attribute>, notifies: Vec<Vec<u8>>) -> Vec<u8> {
        let hdr = IsakmpHeader::parse(msg1).unwrap();
        let iv0 = crypto1::phase2_iv(st.prf, &st.phase1_iv, hdr.message_id, st.enc_block);
        let (_h, ps, _iv1) = phase2::parse_encrypted(msg1, st.prf, &st.skeyid_a, &st.enc_key, st.enc_block, &iv0).unwrap();
        let ids: Vec<Vec<u8>> = ps.iter().filter(|p| p.payload_type == payload::ID).map(|p| p.data.clone()).collect();
        let mut sa = esp_sa(ANSWER_SPI, SkCipher::Aes256Gcm, None, false, 3600);
        set_life(&mut sa, life);
        let extra: Vec<(u8, Vec<u8>)> = notifies.into_iter().map(|n| (payload::NOTIFY, n)).collect();
        forge_answer_with(st, msg1, entropy, &[&sa], &ids, &extra)
    }

    /// The gateway's inbound SPI in [`answer_with_life`] and [`answer_with_notifies`].
    const ANSWER_SPI: u32 = 0xC0FF_EE00;

    /// A rekey, a new IPv6 CHILD SA and an IPv6 rekey all complete through
    /// `quick_exchange`, so each hands over the volume limit a gateway states
    /// in a RESPONDER-LIFETIME alone; and when that Notify is malformed, each
    /// fails without sending message 3 -- and a rekey without the Delete of the
    /// SA it would have replaced, which stays the one in use.
    #[test]
    fn a_rekey_or_a_new_ipv6_child_sa_takes_the_responder_lifetime_notify_and_fails_on_a_malformed_one() {
        type Run = Box<dyn Fn(&UdpSocket, &Phase1State, &mut SeedEntropy, SocketAddr) -> Result<(RekeyedChild, SaLifetime), DriverError>>;
        let runs = || -> Vec<(&'static str, usize, Run)> {
            vec![
                ("rekey_child_with_lifetime", 2, Box::new(|sock, st, ie, peer| {
                    rekey_child_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, QM_TS, QM_TS, 3600, Duration::from_millis(300), 0x0102_0304)
                })),
                ("rekey_child_ipv6_with_lifetime", 2, Box::new(|sock, st, ie, peer| {
                    rekey_child_ipv6_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_millis(300), 0x0102_0304)
                })),
                ("create_child_ipv6_with_lifetime", 1, Box::new(|sock, st, ie, peer| {
                    create_child_ipv6_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, (v6("fd00::1"), 128), (v6("::"), 0), 3600, Duration::from_millis(300))
                })),
            ]
        };
        for (kb, want) in [(5120u32, true), (0u32, false)] {
            for (name, datagrams_after_answer, run) in runs() {
                let (initiator, responder, _iaddr, raddr) = loopback_pair();
                let (mut istate, mut rstate, mut ie, mut re) = phase1_pair(0x5501, 0x5502, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
                istate.floated = false;
                rstate.floated = false;
                let iaddr = initiator.local_addr().unwrap();
                let gateway = std::thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    let n = responder.recv(&mut buf).unwrap();
                    let notifies = vec![responder_lifetime(ANSWER_SPI, &[life_type(2), life_dur(kb)])];
                    let msg2 = answer_with_notifies(&rstate, &buf[..n], &mut re, vec![life_type(1), life_dur(3600)], notifies);
                    responder.send_to(&msg2, iaddr).unwrap();
                    responder.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
                    let mut after = 0;
                    while responder.recv(&mut buf).is_ok() {
                        after += 1;
                    }
                    after
                });
                let out = run(&initiator, &istate, &mut ie, raddr);
                let after = gateway.join().unwrap();
                if want {
                    let (_child, held) = out.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(held, SaLifetime { seconds: 3600, kilobytes: Some(kb) }, "{name}");
                    assert_eq!(after, datagrams_after_answer, "{name}: message 3 (and the Delete of a rekey) sent");
                } else {
                    assert!(matches!(out, Err(DriverError::Ike(IkeError::MalformedPayload(_)))), "{name}: {:?}", out.map(|(_, l)| l));
                    assert_eq!(after, 0, "{name}: nothing may follow a message 2 whose RESPONDER-LIFETIME is malformed");
                }
            }
        }
    }

    /// An IPv4 CHILD SA created in place of one the peer deleted is a full Quick
    /// Mode -- message 3 sent, the lifetime the answer stated handed back -- and
    /// nothing after it: no Delete, where a rekey sends one for the SA it
    /// replaces.
    #[test]
    fn an_ipv4_child_sa_created_in_place_of_a_deleted_one_sends_no_delete() {
        type Run = Box<dyn Fn(&UdpSocket, &Phase1State, &mut SeedEntropy, SocketAddr) -> Result<(RekeyedChild, SaLifetime), DriverError>>;
        let runs: Vec<(&str, usize, Run)> = vec![
            ("create_child_with_lifetime", 1, Box::new(|sock, st, ie, peer| {
                create_child_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, QM_TS, QM_TS, 3600, Duration::from_millis(300))
            })),
            ("rekey_child_with_lifetime", 2, Box::new(|sock, st, ie, peer| {
                rekey_child_with_lifetime(sock, st, ie, peer, SkCipher::Aes256Gcm, None, QM_TS, QM_TS, 3600, Duration::from_millis(300), 0x0102_0304)
            })),
        ];
        for (name, datagrams_after_answer, run) in runs {
            let (initiator, responder, _iaddr, raddr) = loopback_pair();
            let (mut istate, mut rstate, mut ie, mut re) = phase1_pair(0x5511, 0x5512, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
            istate.floated = false;
            rstate.floated = false;
            let iaddr = initiator.local_addr().unwrap();
            let gateway = std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = responder.recv(&mut buf).unwrap();
                let msg2 = answer_with_notifies(&rstate, &buf[..n], &mut re, vec![life_type(1), life_dur(1800)], Vec::new());
                responder.send_to(&msg2, iaddr).unwrap();
                responder.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
                let mut after = 0;
                while responder.recv(&mut buf).is_ok() {
                    after += 1;
                }
                after
            });
            let out = run(&initiator, &istate, &mut ie, raddr);
            let after = gateway.join().unwrap();
            let (child, held) = out.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(child.peer_spi, ANSWER_SPI, "{name}");
            assert_eq!(held, SaLifetime { seconds: 1800, kilobytes: None }, "{name}");
            assert_eq!(after, datagrams_after_answer, "{name}: message 3, and a Delete only for a rekey");
        }
    }

    /// A Notify payload body (RFC 2408 §3.14): DOI, Protocol-ID, SPI Size,
    /// Notify Message Type, SPI, Notification Data.
    fn notify(doi: u32, protocol_id: u8, msg_type: u16, spi: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = doi.to_be_bytes().to_vec();
        out.push(protocol_id);
        out.push(spi.len() as u8);
        out.extend_from_slice(&msg_type.to_be_bytes());
        out.extend_from_slice(spi);
        out.extend_from_slice(data);
        out
    }

    /// A well-formed RESPONDER-LIFETIME for the ESP SA whose inbound SPI (the
    /// gateway's) is `spi`, stating the lifetime attributes `life`.
    fn responder_lifetime(spi: u32, life: &[Attribute]) -> Vec<u8> {
        notify(IPSEC_DOI, protocol::ESP, 24576, &spi.to_be_bytes(), &attr_bytes(life))
    }

    fn attr_bytes(list: &[Attribute]) -> Vec<u8> {
        list.iter().flat_map(Attribute::to_bytes).collect()
    }

    /// Builds the Notify bodies of a message 2 from the [`Names`] it may use.
    type Build = Box<dyn Fn(Names) -> Vec<Vec<u8>>>;

    /// Who a Notify built by a test may name: the gateway's inbound SPI for the
    /// SA being negotiated (`peer`), the ISAKMP SA's cookies, and our own inbound
    /// SPI for it (`local`).
    #[derive(Clone, Copy)]
    struct Names {
        peer: u32,
        cookies: [u8; 16],
        local: u32,
    }

    /// What the initiator is left with -- or the error -- from an authentic
    /// message 2 that answers exactly what was offered (3600 s), its transform
    /// stating the lifetime pairs `life`, followed by the Notify payloads
    /// `notifies` builds.
    fn held_with_notifies(life: Vec<Attribute>, notifies: impl FnOnce(Names) -> Vec<Vec<u8>>) -> Result<SaLifetime, IkeError> {
        held_with_notifies_hashed_by(life, notifies, |_| {})
    }

    /// [`held_with_notifies`], message 2 being authenticated with the
    /// responder's Phase-1 state as `edit` leaves it.
    fn held_with_notifies_hashed_by(life: Vec<Attribute>, notifies: impl FnOnce(Names) -> Vec<Vec<u8>>, edit: impl FnOnce(&mut Phase1State)) -> Result<SaLifetime, IkeError> {
        let (mut istate, mut rstate, mut ie, mut re) = phase1_pair(0x5401, 0x5402, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        istate.floated = false;
        rstate.floated = false;
        let (qm1, qi) = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, QM_TS, QM_TS, 3600).unwrap();
        let peer = 0xAAAA_BBBB;
        let mut sa = esp_sa(peer, SkCipher::Aes256Gcm, None, false, 3600);
        set_life(&mut sa, life);
        let mut cookies = [0u8; 16];
        cookies[..8].copy_from_slice(&istate.cky_i);
        cookies[8..].copy_from_slice(&istate.cky_r);
        let extra: Vec<(u8, Vec<u8>)> = notifies(Names { peer, cookies, local: qi.local_spi }).into_iter().map(|n| (payload::NOTIFY, n)).collect();
        let id = ts_id(QM_TS.0, QM_TS.1);
        let mut hash_st = rstate.clone();
        edit(&mut hash_st);
        let msg2 = forge_answer_hashed_by(&rstate, &hash_st, &qm1, &mut re, &[&sa], &[id.clone(), id], &extra);
        qi.complete_with_lifetime(&msg2).map(|(_msg3, _child, lifetime)| lifetime)
    }

    /// What a FortiGate answers when its Phase 2 has a volume limit and the
    /// offer has none: the SA's transform states seconds only, and the limit
    /// comes in a RESPONDER-LIFETIME Notify after the identities -- these are
    /// the Notify's bytes from a FortiGate's own debug log, but for its SPI,
    /// which is the gateway's inbound one (0x6003972F there). RFC 2407 §4.5.4:
    /// a responder that shortens the lifetime and wishes to notify "SHOULD" say
    /// so this way, and §4.6.3.1: the Notify's SPI is "the sender's inbound IPSEC
    /// SPI". The limit is held beside the seconds, as when the transform states it.
    #[test]
    fn a_responder_lifetime_notify_hands_over_the_volume_limit_a_fortigate_states_outside_the_transform() {
        let held = held_with_notifies(vec![life_type(1), life_dur(3600)], |n| {
            let mut body = vec![0x00, 0x00, 0x00, 0x01, 0x03, 0x04, 0x60, 0x00];
            body.extend_from_slice(&n.peer.to_be_bytes());
            body.extend_from_slice(&[0x80, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00, 0x14, 0x00]);
            vec![body]
        });
        assert_eq!(held, Ok(SaLifetime { seconds: 3600, kilobytes: Some(5120) }));
        assert_eq!(held_with_notifies(vec![life_type(1), life_dur(3600)], |_| vec![]), Ok(SaLifetime { seconds: 3600, kilobytes: None }), "without the Notify");
    }

    /// A RESPONDER-LIFETIME only ever shortens (RFC 2407 §4.5.4 has it sent when
    /// the offered lifetime is longer than the responder will accept; that a
    /// longer value is never taken is this side's own rule): each unit on
    /// its own, the lower of what the transform leaves us with and what the
    /// Notify states; a limit the transform has none of is added; seconds
    /// beyond what was offered stay what was offered; a received RX and TX
    /// count are never summed, for nothing is summed at all. Several Notifies
    /// that agree, or state different units, are all taken; a Notify of
    /// another type is not a lifetime.
    #[test]
    fn a_responder_lifetime_notify_shortens_each_limit_on_its_own_and_never_lengthens_one() {
        let seconds = |n: u32| vec![life_type(1), life_dur(n)];
        let kilobytes = |n: u32| vec![life_type(2), life_dur(n)];
        let life = |s: u32, kb: Option<u32>| SaLifetime { seconds: s, kilobytes: kb };
        let one = |attrs: Vec<Attribute>| -> Build { Box::new(move |n: Names| vec![responder_lifetime(n.peer, &attrs)]) };
        // (name, the transform's pairs, the Notifies, the lifetime held)
        let cases: Vec<(&str, Vec<Attribute>, Build, SaLifetime)> = vec![
            ("seconds, shorter than the transform's", seconds(3600), one(seconds(600)), life(600, None)),
            ("seconds, longer than what was offered", seconds(3600), one(seconds(99_999)), life(3600, None)),
            ("seconds, when the transform states none (DOI default, then the offer)", vec![], one(seconds(900)), life(900, None)),
            ("kilobytes, when the transform states none", vec![], one(kilobytes(1)), life(3600, Some(1))),
            ("kilobytes below the transform's", [seconds(3600), kilobytes(6000)].concat(), one(kilobytes(5120)), life(3600, Some(5120))),
            ("kilobytes above the transform's", [seconds(3600), kilobytes(4000)].concat(), one(kilobytes(5120)), life(3600, Some(4000))),
            ("both units, kilobytes first", seconds(3600), one([kilobytes(5120), seconds(900)].concat()), life(900, Some(5120))),
            ("the largest kilobytes a Duration of four octets holds", seconds(3600), one(kilobytes(u32::MAX)), life(3600, Some(u32::MAX))),
            (
                "a Duration of eight octets, beyond 32 bits (saturates, never wraps)",
                seconds(3600),
                one(vec![life_type(2), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![1, 0, 0, 0, 0, 0, 0, 5])]),
                life(3600, Some(u32::MAX)),
            ),
            ("a Duration in the basic form", seconds(3600), one(vec![life_type(2), Attribute::short(esp_attr::LIFE_DURATION, 5120)]), life(3600, Some(5120))),
            (
                "the same Notify twice",
                seconds(3600),
                Box::new(move |n: Names| vec![responder_lifetime(n.peer, &kilobytes(5120)), responder_lifetime(n.peer, &kilobytes(5120))]),
                life(3600, Some(5120)),
            ),
            (
                "one Notify per unit",
                seconds(3600),
                Box::new(move |n: Names| vec![responder_lifetime(n.peer, &kilobytes(5120)), responder_lifetime(n.peer, &seconds(1200))]),
                life(1200, Some(5120)),
            ),
            (
                "the ISAKMP cookies as the SPI (RFC 2407 §4.6.3.1 allows them)",
                seconds(3600),
                Box::new(move |n: Names| vec![notify(IPSEC_DOI, protocol::ESP, 24576, &n.cookies, &attr_bytes(&kilobytes(5120)))]),
                life(3600, Some(5120)),
            ),
            (
                "a Notify of another type stating a lifetime (REPLAY-STATUS)",
                seconds(3600),
                Box::new(move |n: Names| vec![notify(IPSEC_DOI, protocol::ESP, 24577, &n.peer.to_be_bytes(), &attr_bytes(&kilobytes(1)))]),
                life(3600, None),
            ),
        ];
        let mut wrong = Vec::new();
        for (name, transform, build, wanted) in cases {
            match held_with_notifies(transform, build) {
                Ok(held) if held == wanted => {}
                other => wrong.push(format!("{name}: {other:?}, wanted {wanted:?}")),
            }
        }
        assert!(wrong.is_empty(), "RESPONDER-LIFETIME Notifies not applied as they must be:\n{}", wrong.join("\n"));
    }

    /// A RESPONDER-LIFETIME that can't be read, or that is not about the SA
    /// this exchange negotiates, ends the exchange with `MalformedPayload`
    /// before message 3 is built -- no SA comes out of it -- rather than being
    /// passed over, which would leave the SA with no limit where the gateway
    /// holds one. Its DOI must be the IPsec DOI, its protocol the one of the SA
    /// (ESP), its SPI the gateway's inbound SPI for it (4 octets) or the ISAKMP
    /// cookies (16); its data a list of lifetime pairs (RFC 2407 §4.5 and
    /// §4.5.2: a Type followed by its Duration, no two values for one unit),
    /// and nothing else.
    #[test]
    fn a_responder_lifetime_notify_that_is_malformed_or_names_another_sa_ends_the_exchange() {
        let kb = |n: u32| vec![life_type(2), life_dur(n)];
        let with_data = |data: Vec<u8>| -> Build { Box::new(move |n: Names| vec![notify(IPSEC_DOI, protocol::ESP, 24576, &n.peer.to_be_bytes(), &data)]) };
        let with = |f: fn(Names) -> Vec<u8>| -> Build { Box::new(move |n: Names| vec![f(n)]) };
        let cases: Vec<(&str, Build)> = vec![
            ("an attribute cut short", with_data(vec![0x80, 0x01, 0x00])),
            ("a Duration whose length runs past the data", with_data(vec![0x80, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00])),
            ("an unknown unit", with_data(attr_bytes(&[life_type(3), life_dur(5120)]))),
            ("a Type sent as a variable-length attribute", with_data(attr_bytes(&[Attribute::long_u32(esp_attr::LIFE_TYPE, 2), life_dur(5120)]))),
            ("a Type with no Duration", with_data(attr_bytes(&[life_type(2)]))),
            ("a Duration with no Type", with_data(attr_bytes(&[life_dur(5120)]))),
            ("a Duration of zero", with_data(attr_bytes(&kb(0)))),
            ("a Duration of nine octets", with_data(attr_bytes(&[life_type(2), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![0; 9])]))),
            ("an empty Duration", with_data(attr_bytes(&[life_type(2), Attribute::long_bytes(esp_attr::LIFE_DURATION, vec![])]))),
            ("no attributes at all", with_data(vec![])),
            ("an attribute that is not a lifetime", with_data(attr_bytes(&[kb(5120), vec![Attribute::short(esp_attr::ENCAP_MODE, 1)]].concat()))),
            ("two kilobytes values in one Notify", with_data(attr_bytes(&[kb(5120), kb(4096)].concat()))),
            ("two Notifies that disagree", Box::new(move |n: Names| vec![responder_lifetime(n.peer, &kb(5120)), responder_lifetime(n.peer, &kb(4096))])),
            ("DOI 0 (ISAKMP)", with(|n| notify(0, protocol::ESP, 24576, &n.peer.to_be_bytes(), &attr_bytes(&[life_type(2), life_dur(5120)])))),
            ("DOI 2", with(|n| notify(2, protocol::ESP, 24576, &n.peer.to_be_bytes(), &attr_bytes(&[life_type(2), life_dur(5120)])))),
            ("protocol ISAKMP", with(|n| notify(IPSEC_DOI, protocol::ISAKMP, 24576, &n.peer.to_be_bytes(), &attr_bytes(&[life_type(2), life_dur(5120)])))),
            ("protocol AH", with(|n| notify(IPSEC_DOI, 2, 24576, &n.peer.to_be_bytes(), &attr_bytes(&[life_type(2), life_dur(5120)])))),
            ("our own inbound SPI (the other direction)", with(|n| responder_lifetime(n.local, &[life_type(2), life_dur(5120)]))),
            ("another SA's SPI", with(|n| responder_lifetime(n.peer ^ 1, &[life_type(2), life_dur(5120)]))),
            ("no SPI", with(|_| notify(IPSEC_DOI, protocol::ESP, 24576, &[], &attr_bytes(&[life_type(2), life_dur(5120)])))),
            ("an SPI of eight octets", with(|n| notify(IPSEC_DOI, protocol::ESP, 24576, &n.cookies[..8], &attr_bytes(&[life_type(2), life_dur(5120)])))),
            ("another ISAKMP SA's cookies", with(|n| {
                let mut other = n.cookies;
                other[15] ^= 1;
                notify(IPSEC_DOI, protocol::ESP, 24576, &other, &attr_bytes(&[life_type(2), life_dur(5120)]))
            })),
            ("a body shorter than the Notify's fixed fields", with(|_| vec![0, 0, 0, 1, 3, 4, 0x60])),
            ("an SPI Size running past the body", with(|n| notify(IPSEC_DOI, protocol::ESP, 24576, &n.peer.to_be_bytes(), &[])[..10].to_vec())),
        ];
        let mut wrong = Vec::new();
        for (name, build) in cases {
            match held_with_notifies(vec![life_type(1), life_dur(3600)], build) {
                Err(IkeError::MalformedPayload(_)) => {}
                other => wrong.push(format!("{name}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "RESPONDER-LIFETIME Notifies not refused as they must be:\n{}", wrong.join("\n"));
    }

    /// The Notify is read only once HASH(2) has proved message 2 authentic: one
    /// a third party put in a message it could not authenticate is refused for
    /// that (`AuthFailed`), as any such message is, and so decides nothing --
    /// neither a lifetime nor the fate of the exchange by its own contents.
    #[test]
    fn a_responder_lifetime_notify_is_read_only_under_an_authentic_hash() {
        let bad = |n: Names| vec![responder_lifetime(n.peer ^ 1, &[life_type(2), life_dur(0)])];
        assert!(matches!(held_with_notifies(vec![life_type(1), life_dur(3600)], bad), Err(IkeError::MalformedPayload(_))));
        let forged = held_with_notifies_hashed_by(vec![life_type(1), life_dur(3600)], bad, |st| st.skeyid_a[0] ^= 1);
        assert_eq!(forged.map(|_| ()), Err(IkeError::AuthFailed));
    }

    /// The responder counterpart of the initiator's: an offer that includes a
    /// volume limit gets it granted as stated, and handed over
    /// ([`QuickResponder::negotiated_lifetime`]) -- not taken as though it had
    /// none, which is what it used to be. What is handed over is what the answer
    /// states on the wire, never more than was offered, and the limit changes
    /// nothing else: the CHILD SA (SPIs, keys) is the one the same offer without
    /// it yields.
    #[test]
    fn quick_mode_responder_grants_the_volume_limit_it_is_offered_and_hands_it_over() {
        let seconds = |n: u32| vec![life_type(1), life_dur(n)];
        let kilobytes = |n: u32| vec![life_type(2), life_dur(n)];
        // (what is offered, the same without its volume limit, what is granted)
        let cases: Vec<(&str, Vec<Attribute>, Vec<Attribute>, SaLifetime)> = vec![
            ("1 KB only", kilobytes(1), vec![], SaLifetime { seconds: 3600, kilobytes: Some(1) }),
            ("4608000 KB only (a Cisco gateway's default)", kilobytes(4_608_000), vec![], SaLifetime { seconds: 3600, kilobytes: Some(4_608_000) }),
            ("900 s, then 1 KB", [seconds(900), kilobytes(1)].concat(), seconds(900), SaLifetime { seconds: 900, kilobytes: Some(1) }),
            ("1 KB, then 900 s", [kilobytes(1), seconds(900)].concat(), seconds(900), SaLifetime { seconds: 900, kilobytes: Some(1) }),
            ("900 s, then 4608000 KB", [seconds(900), kilobytes(4_608_000)].concat(), seconds(900), SaLifetime { seconds: 900, kilobytes: Some(4_608_000) }),
            ("900 s alone", seconds(900), seconds(900), SaLifetime { seconds: 900, kilobytes: None }),
            ("no lifetime", vec![], vec![], SaLifetime { seconds: 3600, kilobytes: None }),
        ];
        let hold = |life: Vec<Attribute>| {
            let (answer, child, held) = responder_holdings_capped(&[offer(|sa| set_life(sa, life))], None);
            (stated_in(&answer), child_fields(&child), held)
        };
        let mut wrong = Vec::new();
        for (name, with_volume, without, wanted) in cases {
            let (a, b) = (hold(with_volume), hold(without));
            if a.2 != wanted {
                wrong.push(format!("{name}: handed over {:?}, wanted {wanted:?}", a.2));
            }
            if a.0 != a.2 {
                wrong.push(format!("{name}: the answer states {:?} but {:?} is what is handed over", a.0, a.2));
            }
            if a.1 != b.1 {
                wrong.push(format!("{name}: the CHILD SA differs from the same offer without the volume limit"));
            }
        }
        assert!(wrong.is_empty(), "offers whose volume limit was not granted as stated:\n{}", wrong.join("\n"));
        let (a, b) = (hold(seconds(900)), hold(seconds(600)));
        assert_eq!((a.2.seconds, b.2.seconds, a.1 == b.1), (900, 600, true), "the comparison must see a different number of seconds");
    }

    /// A responder with a volume limit of its own ([`respond_quick_capped`])
    /// shortens what it grants and never lengthens it (RFC 2409 §5 is the only
    /// RFC text against a responder changing an offer; RFC 2407 §4.5.4 carves
    /// out the shorter lifetime; "never longer" is this side's reading of the
    /// two together): the offer's limit when that is the shorter, its own when
    /// it is, and its own
    /// even when the offer states none. The seconds are not touched by it, and
    /// what is handed over is what the answer states.
    #[test]
    fn a_responder_with_a_volume_limit_of_its_own_shortens_what_it_grants_and_never_lengthens_it() {
        let seconds = |n: u32| vec![life_type(1), life_dur(n)];
        let kilobytes = |n: u32| vec![life_type(2), life_dur(n)];
        // (what is offered, the responder's own limit, the volume granted)
        type Case = (&'static str, Vec<Attribute>, Option<u32>, Option<u32>);
        let cases: Vec<Case> = vec![
            ("an offer longer than the limit", [seconds(900), kilobytes(4_608_000)].concat(), Some(100_000), Some(100_000)),
            ("an offer shorter than the limit", [seconds(900), kilobytes(50)].concat(), Some(100_000), Some(50)),
            ("an offer equal to the limit", [seconds(900), kilobytes(100_000)].concat(), Some(100_000), Some(100_000)),
            ("no volume in the offer", seconds(900), Some(100_000), Some(100_000)),
            ("no lifetime in the offer", vec![], Some(100_000), Some(100_000)),
            ("no limit of its own", [seconds(900), kilobytes(4_608_000)].concat(), None, Some(4_608_000)),
            ("no volume anywhere", seconds(900), None, None),
        ];
        let mut wrong = Vec::new();
        for (name, life, cap, granted) in cases {
            let (answer, _child, held) = responder_holdings_capped(&[offer(|sa| set_life(sa, life))], cap);
            if held.kilobytes != granted {
                wrong.push(format!("{name}: handed over {:?}, wanted {granted:?}", held.kilobytes));
            }
            if stated_in(&answer) != held {
                wrong.push(format!("{name}: the answer states {:?} but {held:?} is what is handed over", stated_in(&answer)));
            }
            if held.seconds != if name == "no lifetime in the offer" { 3600 } else { 900 } {
                wrong.push(format!("{name}: the limit of its own changed the seconds to {}", held.seconds));
            }
        }
        assert!(wrong.is_empty(), "volume limits granted wrongly:\n{}", wrong.join("\n"));
    }

    /// What this crate does not do about a volume limit: a CHILD SA negotiated
    /// under a limit of one kilobyte seals far more than that, on either end -- 16
    /// packets of 1400 bytes. `EspSa` stops at the sequence number (2^32 packets,
    /// "rekey required") and at nothing counted in bytes; counting is the
    /// caller's, which runs the data plane, and the limit it counts against is
    /// what [`SaLifetime`] hands it.
    #[test]
    fn a_child_sa_negotiated_under_a_one_kilobyte_limit_carries_on_past_it() {
        let life = || vec![life_type(1), life_dur(900), life_type(2), life_dur(1)];
        let (_msg3, mut initiator, _held) = initiator_holdings(3600, |sa| set_life(sa, life())).unwrap();
        let (_answer, mut responder) = responder_holdings(&[offer(|sa| set_life(sa, life()))]);
        let packet = [0x45u8; 1400];
        for (end, sa) in [("initiator", &mut initiator.outbound), ("responder", &mut responder.outbound)] {
            for n in 1..=16 {
                assert!(sa.seal(&packet, 4).is_ok(), "the {end} could not seal packet {n} ({} bytes in all) under a 1 KB limit", n * packet.len());
            }
        }
    }

    fn message_of(cky_i: [u8; 8], cky_r: [u8; 8], message_id: u32) -> Vec<u8> {
        let mut m = vec![0u8; IsakmpHeader::LEN];
        m[..8].copy_from_slice(&cky_i);
        m[8..16].copy_from_slice(&cky_r);
        m[17] = IsakmpHeader::VERSION_1_0;
        m[18] = exchange::QUICK;
        m[20..24].copy_from_slice(&message_id.to_be_bytes());
        m[24..28].copy_from_slice(&(IsakmpHeader::LEN as u32).to_be_bytes());
        m
    }

    /// While a rekey waits for its message 2, the gateway repeats the message 2
    /// of the exchange before it (our message 3 for that one was lost): that
    /// message 3 is sent again, byte for byte, and the wait goes on for the
    /// message 2 it is really waiting for (RFC 2408 §3.1, Commit Bit NOTE, a
    /// proposal; RFC 2409 §10).
    #[test]
    fn a_rekey_waiting_for_message_2_answers_a_repeat_of_the_previous_message_2() {
        let (cky_i, cky_r) = ([0xAA; 8], [0xBB; 8]);
        let st = Phase1State::resume(crate::ikev1::crypto1::Prf::Sha256, DhGroup::Modp2048, cky_i, cky_r, vec![], vec![], vec![], vec![], 16, vec![]);
        let previous_msg2 = message_of(cky_i, cky_r, 0x1111);
        let previous_msg3 = [message_of(cky_i, cky_r, 0x1111), b"message 3".to_vec()].concat();
        st.finals.retain(&previous_msg2, &previous_msg3);
        let awaited = message_of(cky_i, cky_r, 0x2222);

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let gateway = UdpSocket::bind("127.0.0.1:0").unwrap();
        gateway.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        gateway.send_to(&previous_msg2, client.local_addr().unwrap()).unwrap();
        gateway.send_to(&awaited, client.local_addr().unwrap()).unwrap();

        let got = await_quick_reply(&client, &st, gateway.local_addr().unwrap(), 0x2222, Duration::from_secs(2), "test").unwrap();
        assert_eq!(got, Some(awaited));
        let mut buf = [0u8; 256];
        let (n, _) = gateway.recv_from(&mut buf).expect("the previous exchange's message 3 must have been sent again");
        assert_eq!(&buf[..n], &previous_msg3[..]);
    }

    /// A wait too long for the clock to count is not a panic on adding it to the time now:
    /// the message that is there is read, and the one that is not is waited for by the
    /// socket alone (a wait nobody will see the end of). The plans of a measured timer
    /// hand waits of such sizes to this when the caller's timeout is enormous.
    #[test]
    fn a_wait_beyond_what_the_clock_can_count_reads_what_is_there_without_panicking() {
        let (cky_i, cky_r) = ([0xAA; 8], [0xBB; 8]);
        let st = Phase1State::resume(crate::ikev1::crypto1::Prf::Sha256, DhGroup::Modp2048, cky_i, cky_r, vec![], vec![], vec![], vec![], 16, vec![]);
        let awaited = message_of(cky_i, cky_r, 0x2222);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let gateway = UdpSocket::bind("127.0.0.1:0").unwrap();
        gateway.send_to(&awaited, client.local_addr().unwrap()).unwrap();
        let got = await_quick_reply(&client, &st, gateway.local_addr().unwrap(), 0x2222, Duration::MAX, "test").unwrap();
        assert_eq!(got, Some(awaited));
    }

    /// While the exchange table is passive -- every mode but the one that answers the
    /// gateway's Quick Modes -- message 1 of our Quick Mode is what it was before the table
    /// existed: the SPI drawn first, then the Message ID (`| 1`), then the nonce, from the
    /// same entropy and no more of it, and the bytes on the wire unchanged (the digests were
    /// taken from the code before the Message-ID ledger).
    #[test]
    fn a_passive_table_leaves_message_1_of_our_quick_mode_as_it_was() {
        use sha2::{Digest, Sha256};
        let (istate, _rstate, _ie, _re) = phase1_pair(0x6101, 0x6102, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        let pinned: [(u64, &str); 3] = [
            (1, "00834f14a4b8fc15774ca1ab90da3389d4232ede6c70694be29d90bf4c4c286e"),
            (0x6103, "977e835ea55d7af60bbbddce0f49b9a6d17fc959a86bd8c77ac06d70a3f0ddc1"),
            (u64::MAX, "caba4dd089ed75c019d2e568f96f739ef5c0f1efdc7cc808d486f5229c006793"),
        ];
        for (seed, digest) in pinned {
            let mut entropy = SeedEntropy::new(seed);
            let (msg1, _qi) = initiate_quick(&istate, &mut entropy, SkCipher::Aes256Gcm, QM_TS, QM_TS, 3600).unwrap();
            let mut before = SeedEntropy::new(seed);
            let (mut spi, mut mid, mut ni) = ([0u8; 4], [0u8; 4], [0u8; 16]);
            before.fill(&mut spi);
            before.fill(&mut mid);
            before.fill(&mut ni);
            assert_eq!(IsakmpHeader::parse(&msg1).unwrap().message_id, u32::from_be_bytes(mid) | 1, "seed {seed:#x}");
            assert_eq!(entropy.next_u64(), before.next_u64(), "seed {seed:#x}: the entropy was drawn as before, and no more");
            let got: String = Sha256::digest(&msg1).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, digest, "seed {seed:#x}");
        }
    }

    /// With the table on, our Quick Mode never takes an id the table holds -- here the very one the
    /// passive draw would have given, held by a gateway exchange -- and records the one it takes as
    /// ours, in progress for `LOCAL_QUICK_DEADLINE` from the time by the table's clock (here one a
    /// test moved half a minute on). The message is a message 1 like any other.
    #[test]
    fn an_enabled_table_gives_our_quick_mode_an_id_it_does_not_hold_and_records_it() {
        use super::super::msgid::{Admission, MidState, Origin, LOCAL_QUICK_DEADLINE};
        use super::super::phase1::TestClock;
        let (mut istate, rstate, _ie, mut re) = phase1_pair(0x6201, 0x6202, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        let clock = TestClock::new();
        istate.exchanges = clock.exchanges();
        istate.enable_gateway_quick_mode();
        clock.advance(Duration::from_secs(30));
        let now = clock.now();
        let seed = 0x6203;
        let mut probe = SeedEntropy::new(seed);
        let (mut spi, mut mid) = ([0u8; 4], [0u8; 4]);
        probe.fill(&mut spi);
        probe.fill(&mut mid);
        let passive_id = u32::from_be_bytes(mid) | 1;
        assert_eq!(istate.exchanges.record_authenticated(passive_id, MidKind::Quick, [7; 32], now, now + Duration::from_secs(60)), Admission::New);
        let (qm1, _qi) = initiate_quick(&istate, &mut SeedEntropy::new(seed), SkCipher::Aes256Gcm, QM_TS, QM_TS, 3600).unwrap();
        let msgid = IsakmpHeader::parse(&qm1).unwrap().message_id;
        assert_ne!(msgid, passive_id, "the held id is not taken again");
        let record = istate.exchanges.id_record(msgid).expect("recorded");
        assert_eq!(
            (record.origin, record.kind, record.first_seen, record.state),
            (Origin::Local, MidKind::Quick, now, MidState::Active { deadline: now + LOCAL_QUICK_DEADLINE })
        );
        assert_eq!(istate.exchanges.id_record(passive_id).map(|r| r.origin), Some(Origin::Peer), "the gateway's record is left as it was");
        respond_quick(&rstate, &qm1, &mut re).expect("the gateway answers it as any message 1");
    }

    /// Only an enabled table whose every id is held by an exchange in progress refuses our Quick
    /// Mode an id, and the refusal is the exchange's failure.
    #[test]
    fn our_quick_mode_fails_when_every_id_is_held_by_an_exchange_in_progress() {
        use super::super::msgid::{Admission, MID_CAP};
        let (istate, _rstate, mut ie, _re) = phase1_pair(0x6301, 0x6302, QM_ADDRS.0.parse().unwrap(), QM_ADDRS.1.parse().unwrap());
        istate.enable_gateway_quick_mode();
        let at = Instant::now();
        for n in 1..=MID_CAP as u32 {
            assert_eq!(istate.exchanges.record_authenticated(n * 2, MidKind::Quick, [1; 32], at, at + Duration::from_secs(3600)), Admission::New);
        }
        let refused = initiate_quick(&istate, &mut ie, SkCipher::Aes256Gcm, QM_TS, QM_TS, 3600).err();
        assert_eq!(refused, Some(IkeError::MessageIdsExhausted));
        assert_eq!(istate.exchanges.ids_held(), MID_CAP);
    }
}
