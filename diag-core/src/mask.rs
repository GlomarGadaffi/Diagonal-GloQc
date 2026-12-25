//! Mask configuration — spec/diag-protocol.md §6.
//!
//! Request builders, plus just enough response parsing to complete the
//! config handshake (status + range sizes) — not the full Log/Response
//! message dispatch or LogBody decode, which stays out of scope (spec
//! §7, ongoing, a much larger and separately-phased surface). The
//! distinction: this module needs to know "did SetMask succeed" and
//! "what ranges exist," not "decode every possible response payload."
//!
//! Response envelope (spec §5's message layer, narrowed to what LogConfig
//! responses need): 4-byte LE command code, 4-byte LE sub-op code, 4-byte
//! LE status, then an op-specific payload. A leading byte of 16 instead
//! marks a Log message, not a Response — checked and rejected here rather
//! than misread as a malformed response.

use crate::dispatch::DECODED_LOG_TYPES;

const LOG_CONFIG_CMD: u32 = 115;
const RETRIEVE_ID_RANGES_OP: u32 = 1;
const SET_MASK_OP: u32 = 3;
const LOG_MESSAGE_DISCRIMINANT: u8 = 16;

/// A log code is 16 bits: equipment ID in the top 4, item number in the
/// low 12. No equipment ID can therefore have more codes than this, and a
/// modem reporting more is sending a value that can't be trusted.
pub const MAX_LOG_CODES_PER_ID: u32 = 1 << 12;

/// Which log codes to enable within the ranges the modem reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskProfile {
    /// Every code in every range.
    Full,
    /// Only codes diag-core has a decoder for
    /// ([`crate::dispatch::DECODED_LOG_TYPES`]).
    Curated,
}

impl std::str::FromStr for MaskProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "full" => Ok(MaskProfile::Full),
            "curated" => Ok(MaskProfile::Curated),
            other => Err(format!("unknown mask profile {other:?}, expected \"full\" or \"curated\"")),
        }
    }
}

/// The reported range size was above [`MAX_LOG_CODES_PER_ID`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeTooLarge(pub u32);

impl std::fmt::Display for RangeTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "modem reported {} log codes, the maximum is {MAX_LOG_CODES_PER_ID}", self.0)
    }
}

impl std::error::Error for RangeTooLarge {}

/// A response to the right command and sub-op that ends before its fixed
/// fields do. Distinct from "not the response we want": the modem has
/// answered, so waiting for another reply would wait forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TruncatedResponse {
    pub len: usize,
    pub expected: usize,
}

impl std::fmt::Display for TruncatedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "response is {} bytes, expected at least {}", self.len, self.expected)
    }
}

impl std::error::Error for TruncatedResponse {}

/// Request body asking the modem which log-code ranges exist per
/// equipment ID. Response carries 16 `u32` range sizes, one per
/// equipment ID slot — interpreting that response is out of scope here.
pub fn retrieve_id_ranges_request_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&LOG_CONFIG_CMD.to_le_bytes());
    out.extend_from_slice(&RETRIEVE_ID_RANGES_OP.to_le_bytes());
    out
}

/// SetMask request body for equipment ID `log_type`, sized to the
/// `log_mask_bitsize` the modem reported for it. Which bits are set is a
/// behavioral choice only (spec §6): same operation, different pattern.
pub fn set_mask_request_bytes(
    profile: MaskProfile,
    log_type: u32,
    log_mask_bitsize: u32,
) -> Result<Vec<u8>, RangeTooLarge> {
    match profile {
        MaskProfile::Full => set_all_bits_mask_request_bytes(log_type, log_mask_bitsize),
        MaskProfile::Curated => {
            set_codes_mask_request_bytes(log_type, log_mask_bitsize, &DECODED_LOG_TYPES)
        }
    }
}

/// Request body enabling *every* log code in `[0, log_mask_bitsize)` for
/// `log_type`. Padding bits in a partial last byte stay clear.
pub fn set_all_bits_mask_request_bytes(
    log_type: u32,
    log_mask_bitsize: u32,
) -> Result<Vec<u8>, RangeTooLarge> {
    let num_bytes = mask_len(log_mask_bitsize)?;
    let mut mask = vec![0xFFu8; num_bytes];
    if let Some(last) = mask.last_mut() {
        let used_bits_in_last_byte = log_mask_bitsize as usize - (num_bytes - 1) * 8;
        if used_bits_in_last_byte < 8 {
            *last &= (1u8 << used_bits_in_last_byte) - 1;
        }
    }
    Ok(set_mask_body(log_type, log_mask_bitsize, &mask))
}

/// Request body enabling only the listed `codes`. Codes belonging to
/// another equipment ID, or past the reported range, are ignored. The mask
/// may come out all zero, which is still worth sending: it clears whatever
/// an earlier, wider profile left enabled.
pub fn set_codes_mask_request_bytes(
    log_type: u32,
    log_mask_bitsize: u32,
    codes: &[u16],
) -> Result<Vec<u8>, RangeTooLarge> {
    let mut mask = vec![0u8; mask_len(log_mask_bitsize)?];
    for &code in codes {
        let item = u32::from(code & 0x0FFF);
        if u32::from(code >> 12) == log_type && item < log_mask_bitsize {
            mask[(item / 8) as usize] |= 1 << (item % 8);
        }
    }
    Ok(set_mask_body(log_type, log_mask_bitsize, &mask))
}

/// Mask length in bytes. Checked before anything is allocated, since the
/// bit count comes from the device.
fn mask_len(log_mask_bitsize: u32) -> Result<usize, RangeTooLarge> {
    if log_mask_bitsize > MAX_LOG_CODES_PER_ID {
        return Err(RangeTooLarge(log_mask_bitsize));
    }
    Ok(log_mask_bitsize.div_ceil(8) as usize)
}

fn set_mask_body(log_type: u32, log_mask_bitsize: u32, mask: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + mask.len());
    out.extend_from_slice(&LOG_CONFIG_CMD.to_le_bytes());
    out.extend_from_slice(&SET_MASK_OP.to_le_bytes());
    out.extend_from_slice(&log_type.to_le_bytes());
    out.extend_from_slice(&log_mask_bitsize.to_le_bytes());
    out.extend_from_slice(mask);
    out
}

/// True if a decapsulated message's leading byte marks it as a Log
/// message rather than a Response. Log message bodies aren't parsed
/// here — capture just archives them raw (spec §7).
pub fn is_log_message(payload: &[u8]) -> bool {
    payload.first() == Some(&LOG_MESSAGE_DISCRIMINANT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetrieveIdRangesResponse {
    pub status: u32,
    pub log_mask_sizes: [u32; 16],
}

/// Little-endian `u32` at `off`, if the payload reaches that far.
fn u32_at(payload: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(payload.get(off..off + 4)?.try_into().ok()?))
}

fn is_log_config_response(payload: &[u8], op: u32) -> bool {
    !is_log_message(payload)
        && u32_at(payload, 0) == Some(LOG_CONFIG_CMD)
        && u32_at(payload, 4) == Some(op)
}

/// Parses a decapsulated message as a RetrieveIdRanges response. `None`
/// if it isn't one (wrong command/sub-op, or a Log message) — callers
/// scanning a stream of responses treat that as "keep looking," not an
/// error, since interleaved Log messages during config are routine.
///
/// The range sizes are whatever the modem sent; the mask builders above
/// check them. A nonzero status can arrive without the sizes, so it is
/// reported with them all zero rather than as truncation.
pub fn parse_retrieve_id_ranges_response(
    payload: &[u8],
) -> Option<Result<RetrieveIdRangesResponse, TruncatedResponse>> {
    const EXPECTED: usize = 12 + 16 * 4;
    if !is_log_config_response(payload, RETRIEVE_ID_RANGES_OP) {
        return None;
    }
    let truncated = TruncatedResponse { len: payload.len(), expected: EXPECTED };
    let Some(status) = u32_at(payload, 8) else {
        return Some(Err(truncated));
    };

    let mut log_mask_sizes = [0u32; 16];
    if status != 0 {
        return Some(Ok(RetrieveIdRangesResponse { status, log_mask_sizes }));
    }
    for (i, slot) in log_mask_sizes.iter_mut().enumerate() {
        let Some(size) = u32_at(payload, 12 + i * 4) else {
            return Some(Err(truncated));
        };
        *slot = size;
    }
    Some(Ok(RetrieveIdRangesResponse { status, log_mask_sizes }))
}

/// Parses a decapsulated message as a SetMask response, returning its
/// status (0 = success). `None` under the same "keep looking" conditions
/// as [`parse_retrieve_id_ranges_response`].
pub fn parse_set_mask_response(payload: &[u8]) -> Option<Result<u32, TruncatedResponse>> {
    if !is_log_config_response(payload, SET_MASK_OP) {
        return None;
    }
    Some(u32_at(payload, 8).ok_or(TruncatedResponse { len: payload.len(), expected: 12 }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retrieve_id_ranges_is_cmd_115_op_1() {
        assert_eq!(
            retrieve_id_ranges_request_bytes(),
            vec![115, 0, 0, 0, 1, 0, 0, 0]
        );
    }

    #[test]
    fn set_mask_header_fields_are_correct() {
        let bytes = set_all_bits_mask_request_bytes(4, 8).unwrap();
        assert_eq!(&bytes[0..4], &115u32.to_le_bytes()); // LogConfig
        assert_eq!(&bytes[4..8], &3u32.to_le_bytes()); // SetMask op
        assert_eq!(&bytes[8..12], &4u32.to_le_bytes()); // log_type
        assert_eq!(&bytes[12..16], &8u32.to_le_bytes()); // bitsize
    }

    #[test]
    fn full_byte_bitsize_sets_every_bit() {
        let bytes = set_all_bits_mask_request_bytes(0, 16).unwrap();
        let mask = &bytes[16..];
        assert_eq!(mask, &[0xFF, 0xFF]);
    }

    #[test]
    fn partial_final_byte_only_sets_valid_bits_not_padding() {
        // 17 bits -> 3 bytes, last byte should only have bit 0 set (the
        // 17th bit, index 16), not the 7 padding bits above it.
        let bytes = set_all_bits_mask_request_bytes(0, 17).unwrap();
        let mask = &bytes[16..];
        assert_eq!(mask, &[0xFF, 0xFF, 0b0000_0001]);
    }

    #[test]
    fn zero_bitsize_produces_empty_mask_without_panicking() {
        let bytes = set_all_bits_mask_request_bytes(0, 0).unwrap();
        assert_eq!(&bytes[16..], &[] as &[u8]);
    }

    #[test]
    fn total_length_matches_header_plus_mask_bytes() {
        let bytes = set_all_bits_mask_request_bytes(2, 20).unwrap();
        // 16 header bytes (cmd, op, log_type, bitsize) + ceil(20/8)=3 mask bytes
        assert_eq!(bytes.len(), 16 + 3);
    }

    #[test]
    fn every_size_sets_exactly_the_reported_number_of_bits() {
        for bitsize in 0..=MAX_LOG_CODES_PER_ID {
            let bytes = set_all_bits_mask_request_bytes(1, bitsize).unwrap();
            assert_eq!(&bytes[12..16], &bitsize.to_le_bytes());
            let mask = &bytes[16..];
            assert_eq!(mask.len(), bitsize.div_ceil(8) as usize);
            for bit in 0..mask.len() * 8 {
                let set = mask[bit / 8] & (1 << (bit % 8)) != 0;
                assert_eq!(set, bit < bitsize as usize, "bitsize {bitsize}, bit {bit}");
            }
        }
    }

    #[test]
    fn sizes_no_log_code_can_reach_are_rejected() {
        for bitsize in [MAX_LOG_CODES_PER_ID + 1, 80_000_000, u32::MAX - 7, u32::MAX] {
            for profile in [MaskProfile::Full, MaskProfile::Curated] {
                assert_eq!(
                    set_mask_request_bytes(profile, 0, bitsize),
                    Err(RangeTooLarge(bitsize))
                );
            }
        }
    }

    #[test]
    fn curated_mask_sets_only_the_listed_codes_for_that_id() {
        // Same item number under a different equipment ID must not leak in.
        let bytes = set_codes_mask_request_bytes(0xB, 20, &[0xB000, 0xB011, 0xA005]).unwrap();
        assert_eq!(&bytes[8..12], &0xBu32.to_le_bytes());
        assert_eq!(&bytes[16..], &[0b0000_0001, 0, 0b0000_0010]);
    }

    #[test]
    fn curated_mask_ignores_codes_past_the_reported_range() {
        let bytes = set_codes_mask_request_bytes(0xB, 17, &[0xB010, 0xB011, 0xBFFF]).unwrap();
        assert_eq!(&bytes[16..], &[0, 0, 0b0000_0001]);
    }

    #[test]
    fn curated_profile_enables_decoded_codes_and_leaves_the_internal_plane_off() {
        let is_set = |profile, code: u16| {
            let bytes =
                set_mask_request_bytes(profile, u32::from(code >> 12), MAX_LOG_CODES_PER_ID)
                    .unwrap();
            let item = usize::from(code & 0x0FFF);
            bytes[16 + item / 8] & (1 << (item % 8)) != 0
        };
        for code in DECODED_LOG_TYPES {
            assert!(is_set(MaskProfile::Curated, code), "{code:#06x}");
        }
        // 0x18a7: the undecoded internal-plane code ROADMAP.md describes.
        for code in [0x18A7, 0xB193] {
            assert!(!is_set(MaskProfile::Curated, code));
            assert!(is_set(MaskProfile::Full, code));
        }
    }

    #[test]
    fn mask_profile_parses_known_names_only() {
        assert_eq!("full".parse(), Ok(MaskProfile::Full));
        assert_eq!("curated".parse(), Ok(MaskProfile::Curated));
        assert!("Full".parse::<MaskProfile>().is_err());
        assert!("".parse::<MaskProfile>().is_err());
    }

    fn build_response(cmd: u32, subopcode: u32, status: u32, rest: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&cmd.to_le_bytes());
        out.extend_from_slice(&subopcode.to_le_bytes());
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(rest);
        out
    }

    #[test]
    fn is_log_message_checks_only_the_leading_byte() {
        assert!(is_log_message(&[16, 0, 0, 0]));
        assert!(!is_log_message(&[115, 0, 0, 0]));
        assert!(!is_log_message(&[]));
    }

    #[test]
    fn parses_a_well_formed_retrieve_id_ranges_response() {
        let mut ranges = [0u8; 64];
        for (i, chunk) in ranges.chunks_mut(4).enumerate() {
            chunk.copy_from_slice(&(i as u32 * 10).to_le_bytes());
        }
        let payload = build_response(LOG_CONFIG_CMD, RETRIEVE_ID_RANGES_OP, 0, &ranges);

        let parsed = parse_retrieve_id_ranges_response(&payload).unwrap().unwrap();
        assert_eq!(parsed.status, 0);
        assert_eq!(parsed.log_mask_sizes[3], 30);
        assert_eq!(parsed.log_mask_sizes[15], 150);
    }

    #[test]
    fn retrieve_id_ranges_response_rejects_wrong_command_or_subopcode() {
        let ranges = [0u8; 64];
        let wrong_cmd = build_response(999, RETRIEVE_ID_RANGES_OP, 0, &ranges);
        assert!(parse_retrieve_id_ranges_response(&wrong_cmd).is_none());

        let wrong_op = build_response(LOG_CONFIG_CMD, SET_MASK_OP, 0, &ranges);
        assert!(parse_retrieve_id_ranges_response(&wrong_op).is_none());
    }

    #[test]
    fn retrieve_id_ranges_response_rejects_a_log_message_instead_of_misparsing_it() {
        let log_shaped = build_response(16, RETRIEVE_ID_RANGES_OP, 0, &[0u8; 64]);
        assert!(parse_retrieve_id_ranges_response(&log_shaped).is_none());
    }

    #[test]
    fn truncated_retrieve_id_ranges_response_is_an_error_not_keep_looking() {
        let full = build_response(LOG_CONFIG_CMD, RETRIEVE_ID_RANGES_OP, 0, &[0u8; 64]);
        for len in 0..full.len() {
            let parsed = parse_retrieve_id_ranges_response(&full[..len]);
            if len < 8 {
                // Too short to tell what it answers.
                assert_eq!(parsed, None, "len {len}");
            } else {
                assert_eq!(parsed, Some(Err(TruncatedResponse { len, expected: 76 })));
            }
        }
        assert!(matches!(parse_retrieve_id_ranges_response(&full), Some(Ok(_))));
    }

    #[test]
    fn failed_retrieve_id_ranges_keeps_its_status_without_the_sizes() {
        let failed = build_response(LOG_CONFIG_CMD, RETRIEVE_ID_RANGES_OP, 2, &[]);
        let parsed = parse_retrieve_id_ranges_response(&failed).unwrap().unwrap();
        assert_eq!(parsed.status, 2);
        assert_eq!(parsed.log_mask_sizes, [0; 16]);
    }

    #[test]
    fn truncated_set_mask_response_is_an_error_not_keep_looking() {
        let full = build_response(LOG_CONFIG_CMD, SET_MASK_OP, 0, &[]);
        for len in 8..full.len() {
            assert_eq!(
                parse_set_mask_response(&full[..len]),
                Some(Err(TruncatedResponse { len, expected: 12 }))
            );
        }
        assert_eq!(parse_set_mask_response(&full[..7]), None);
    }

    #[test]
    fn parses_a_well_formed_set_mask_response() {
        let success = build_response(LOG_CONFIG_CMD, SET_MASK_OP, 0, &[]);
        assert_eq!(parse_set_mask_response(&success), Some(Ok(0)));

        let failure = build_response(LOG_CONFIG_CMD, SET_MASK_OP, 7, &[]);
        assert_eq!(parse_set_mask_response(&failure), Some(Ok(7)));
    }

    #[test]
    fn set_mask_response_rejects_wrong_command_or_subopcode_or_log_messages() {
        assert!(parse_set_mask_response(&build_response(999, SET_MASK_OP, 0, &[])).is_none());
        assert!(
            parse_set_mask_response(&build_response(LOG_CONFIG_CMD, RETRIEVE_ID_RANGES_OP, 0, &[]))
                .is_none()
        );
        assert!(parse_set_mask_response(&build_response(16, SET_MASK_OP, 0, &[])).is_none());
    }
}
