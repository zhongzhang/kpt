//! YubiKey HMAC-SHA1 challenge-response, wire-compatible with KeePassXC.
//!
//! * USB: the YubiKey OTP HID interface, spoken directly with 8-byte feature
//!   reports (the ykcore frame protocol: 64-byte payload + slot + CRC-16,
//!   7 data bytes + 1 sequence/flag byte per report).
//! * NFC / PC/SC: SELECT the Yubico OTP applet and send
//!   `00 01 <slot> 00 40 <64 bytes>` — the same APDUs KeePassXC uses. External
//!   NFC readers are always probed; a YubiKey's own USB CCID reader is probed
//!   as a fallback when USB HID did not reach that key.
//! * Mock: software HMAC-SHA1 with the YubiKey's variable-length (HMAC_LT64)
//!   semantics, used by the test-suite and `--yubikey-mock` (debug only).
//!
//! The challenge is padded exactly as KeePassXC pads it (PKCS#7-style to 64
//! bytes, see `keys::pad_challenge`); we never use a library's own padding.

#[cfg(feature = "hardware")]
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::error::{Error, Result};
use crate::keys::{pad_challenge, ChallengeResponder};
use crate::secret::SecretBytes;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    Usb,
    Pcsc { reader: String },
    Mock,
}

/// One usable (key, slot) pair, as offered to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySlot {
    pub serial: u32,
    pub slot: u8,
    pub name: String,
    pub transport: Transport,
    /// `Some(true)` = touch required, `Some(false)` = passive, None = unknown.
    pub touch: Option<bool>,
    /// Internal locator (hidraw path on Linux / IOKit path on macOS).
    pub path: String,
}

impl KeySlot {
    pub fn label(&self) -> String {
        let t = match self.touch {
            Some(true) => "Press",
            Some(false) => "Passive",
            None => "?",
        };
        let via = match &self.transport {
            Transport::Usb => "USB".to_string(),
            Transport::Pcsc { reader } if !is_external_pcsc_reader(reader) => "CCID".to_string(),
            Transport::Pcsc { .. } => "NFC".to_string(),
            Transport::Mock => "MOCK".to_string(),
        };
        format!("{} [{}] - Slot {}, {} ({via})", self.name, self.serial, self.slot, t)
    }
}

/// Callback fired once when the key enters touch-wait (`RESP_TIMEOUT_WAIT_FLAG`)
/// so the UI can say "touch your YubiKey".
/// Called with `true` when the key starts waiting for a touch, and `false`
/// immediately when the touch is received (before the slow KDF starts).
pub type TouchPrompt = Box<dyn Fn(bool) + Send + Sync>;

// ---------------------------------------------------------------------------
// Mock
// ---------------------------------------------------------------------------

/// Software YubiKey slot. `variable` = HMAC_LT64 (the `ykman otp chalresp`
/// default and what KeePassXC's own test vectors assume).
pub struct MockYubiKey {
    secret: SecretBytes,
    pub variable: bool,
    pub serial: u32,
    pub slot: u8,
}

impl MockYubiKey {
    pub fn new(secret: &[u8], variable: bool) -> Self {
        MockYubiKey { secret: SecretBytes::from_slice(secret), variable, serial: 7370001, slot: 2 }
    }

    /// HMAC over the frame payload, exactly as the device firmware does.
    pub fn hmac_frame(&self, frame: &[u8; 64]) -> [u8; 20] {
        let msg: &[u8] = if self.variable {
            // Strip the trailing run of bytes equal to the last byte.
            let last = frame[63];
            let mut n = 64;
            while n > 0 && frame[n - 1] == last {
                n -= 1;
            }
            &frame[..n]
        } else {
            &frame[..]
        };
        let mut m = <Hmac<Sha1> as Mac>::new_from_slice(self.secret.expose()).expect("hmac key");
        m.update(msg);
        m.finalize().into_bytes().into()
    }
}

impl ChallengeResponder for MockYubiKey {
    fn respond(&self, challenge: &[u8]) -> Result<SecretBytes> {
        let frame = pad_challenge(challenge)?;
        let resp = zeroize::Zeroizing::new(self.hmac_frame(&frame));
        Ok(SecretBytes::from_slice(&*resp))
    }
    fn describe(&self) -> String {
        format!("Mock YubiKey [{}] slot {}", self.serial, self.slot)
    }
    fn reconfirm_cheap(&self) -> bool {
        true
    }
    fn pinned_serial(&self) -> Option<u32> {
        Some(self.serial)
    }
    fn slot(&self) -> Option<u8> {
        Some(self.slot)
    }
}

// ---------------------------------------------------------------------------
// ykcore frame protocol helpers (pure; unit-tested without hardware)
// ---------------------------------------------------------------------------

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpCommand {
    DeviceSerial = 0x10,
    ChalHmac1 = 0x30,
    ChalHmac2 = 0x38,
}

impl OtpCommand {
    pub fn hmac_slot(slot: u8) -> Result<Self> {
        match slot {
            1 => Ok(OtpCommand::ChalHmac1),
            2 => Ok(OtpCommand::ChalHmac2),
            _ => Err(Error::Hardware("slot must be 1 or 2".into())),
        }
    }

    pub const fn code(self) -> u8 {
        self as u8
    }
}

pub const SLOT_CHAL_HMAC1: u8 = OtpCommand::ChalHmac1.code();
pub const SLOT_CHAL_HMAC2: u8 = OtpCommand::ChalHmac2.code();
pub const SLOT_DEVICE_SERIAL: u8 = OtpCommand::DeviceSerial.code();
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const RESP_PENDING_FLAG: u8 = 0x40;
const SLOT_WRITE_FLAG: u8 = 0x80;
#[cfg(any(feature = "hardware", test))]
const PRE_WRITE_MASK: u8 = SLOT_WRITE_FLAG | RESP_PENDING_FLAG | RESP_TIMEOUT_WAIT_FLAG;
const DUMMY_REPORT_WRITE: u8 = 0x8f;
const CRC_OK_RESIDUAL: u16 = 0xf0b8;
#[cfg(feature = "hardware")]
const CONFIG1_VALID: u16 = 0x01;
#[cfg(feature = "hardware")]
const CONFIG2_VALID: u16 = 0x02;
#[cfg(feature = "hardware")]
const REJECT_MIN_MS: u64 = 120;
pub const NOT_HMAC_SLOT: &str = "slot is not configured for HMAC-SHA1 challenge-response (check with `ykman otp info`)";

pub const OTP_AIDS: [&[u8]; 3] = [
    &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01],
    &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01],
    &[0xA0, 0x00, 0x00, 0x06, 0x17, 0x00, 0x07, 0x53, 0x4E, 0xAF, 0x01],
];

pub const YUBICO_VID: u16 = 0x1050;
pub const ONLYKEY_VID: u16 = 0x1d50;
pub const YUBICO_PIDS: [u16; 10] = [0x0010, 0x0110, 0x0111, 0x0114, 0x0116, 0x0401, 0x0403, 0x0405, 0x0407, 0x0410];
pub const ONLYKEY_PID: u16 = 0x60fc;

#[cfg(any(feature = "hardware", test))]
fn has_usb_ccid_pid(pid: u16) -> bool {
    matches!(pid, 0x0111 | 0x0112 | 0x0115 | 0x0116 | 0x0404 | 0x0405 | 0x0406 | 0x0407)
}

pub fn validate_readonly_hid_report(r: &[u8; 8]) -> Result<()> {
    let flag = r[7];
    if flag == DUMMY_REPORT_WRITE {
        if r[..7].iter().all(|&b| b == 0) {
            return Ok(());
        }
        return Err(Error::Hardware("refused non-zero HID abort report".into()));
    }
    if flag & SLOT_WRITE_FLAG == 0 {
        return Err(Error::Hardware(format!("refused invalid HID report flag 0x{flag:02x}")));
    }
    let seq = flag & !SLOT_WRITE_FLAG;
    if seq > 9 {
        return Err(Error::Hardware(format!("refused out-of-range HID frame sequence {seq}")));
    }
    if seq == 9 {
        let cmd = r[1];
        if !matches!(cmd, SLOT_DEVICE_SERIAL | SLOT_CHAL_HMAC1 | SLOT_CHAL_HMAC2) {
            return Err(Error::Hardware(format!("refused non-readonly YubiKey HID command 0x{cmd:02x}")));
        }
        if r[4..7] != [0, 0, 0] {
            return Err(Error::Hardware("refused malformed YubiKey HID command trailer".into()));
        }
    }
    Ok(())
}

pub fn validate_readonly_apdu(apdu: &[u8]) -> Result<()> {
    if apdu.len() < 5 {
        return Err(Error::Hardware("refused truncated APDU".into()));
    }
    if apdu[0] != 0x00 {
        return Err(Error::Hardware(format!("refused APDU CLA 0x{:02x}", apdu[0])));
    }
    match apdu[1] {
        0xA4 if apdu[2] == 0x04
            && apdu[3] == 0x00
            && usize::from(apdu[4]) + 5 == apdu.len()
            && OTP_AIDS.contains(&&apdu[5..]) =>
        {
            Ok(())
        }
        0xC0 if apdu.len() == 5 && apdu[2] == 0x00 && apdu[3] == 0x00 => Ok(()),
        0x01 if apdu == [0x00, 0x01, SLOT_DEVICE_SERIAL, 0x00, 0x06] => Ok(()),
        0x01 if apdu.len() == 69
            && matches!(apdu[2], SLOT_CHAL_HMAC1 | SLOT_CHAL_HMAC2)
            && apdu[3] == 0x00
            && apdu[4] == 0x40 =>
        {
            Ok(())
        }
        _ => Err(Error::Hardware(format!(
            "refused non-readonly PC/SC APDU (INS=0x{:02x}, P1=0x{:02x}, len={})",
            apdu[1],
            apdu[2],
            apdu.len()
        ))),
    }
}

pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            let j = crc & 1;
            crc >>= 1;
            if j != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// Builds the sequence of 8-byte feature reports for a command (ykcore
/// `yk_write_to_key`): 70-byte frame, all-zero middle chunks skipped.
pub fn frame_reports(cmd: OtpCommand, payload: &[u8]) -> Result<Vec<[u8; 8]>> {
    if payload.len() > 64 {
        return Err(Error::Hardware("payload too long".into()));
    }
    let mut frame = [0u8; 70];
    frame[..payload.len()].copy_from_slice(payload);
    frame[64] = cmd.code();
    let crc = crc16(&frame[..64]);
    frame[65..67].copy_from_slice(&crc.to_le_bytes());
    let mut out = Vec::new();
    for (seq, chunk) in frame.chunks(7).enumerate() {
        let all_zero = chunk.iter().all(|&b| b == 0);
        let last = (seq + 1) * 7 >= frame.len();
        if all_zero && seq > 0 && !last {
            continue;
        }
        let mut r = [0u8; 8];
        r[..7].copy_from_slice(chunk);
        r[7] = seq as u8 | SLOT_WRITE_FLAG;
        out.push(r);
    }
    zeroize::Zeroize::zeroize(&mut frame);
    Ok(out)
}

/// Validates a response buffer (data + 2-byte CRC) and returns the data.
pub fn check_response(buf: &[u8], expect: usize) -> Result<Vec<u8>> {
    if buf.len() < expect + 2 {
        return Err(Error::Hardware("short response from YubiKey".into()));
    }
    if crc16(&buf[..expect + 2]) != CRC_OK_RESIDUAL {
        return Err(Error::Hardware("YubiKey response CRC mismatch".into()));
    }
    Ok(buf[..expect].to_vec())
}

/// What one status byte means while waiting for a command to finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStep {
    /// The awaited bit condition holds.
    Done,
    /// Keep polling.
    Continue,
    /// The key wants a touch but the caller may not block (probe).
    WouldBlock,
    /// The key wants a touch: first sighting (fire the prompt once).
    TouchStarted,
    /// The key stopped waiting for a touch without answering.
    TouchTimedOut,
    /// The key went idle without answering: the command was refused (slot
    /// not programmed for HMAC-SHA1). yubikit `_read_frame` raises
    /// CommandRejectedError("No data") on the first idle status; we require
    /// two consecutive idle reads to be a little more tolerant.
    Rejected,
}

/// Pure state for `classify_status` (unit-tested without hardware).
#[derive(Default, Debug)]
pub struct WaitState {
    pub blocking: bool,
    pub idle_reads: u8,
}

/// Classifies one status byte (the last byte of a feature report).
/// `reject_on_idle` is set only while waiting for a response (RESP_PENDING),
/// never while waiting for the write flag to clear.
pub fn classify_status(
    st: u8,
    and_: bool,
    mask: u8,
    may_block: bool,
    reject_on_idle: bool,
    s: &mut WaitState,
) -> WaitStep {
    if and_ && st & mask == mask || !and_ && st & mask == 0 {
        return WaitStep::Done;
    }
    if and_ && st & RESP_TIMEOUT_WAIT_FLAG == RESP_TIMEOUT_WAIT_FLAG {
        s.idle_reads = 0;
        if !may_block {
            return WaitStep::WouldBlock;
        }
        if !s.blocking {
            s.blocking = true;
            return WaitStep::TouchStarted;
        }
        return WaitStep::Continue;
    }
    if s.blocking {
        s.idle_reads = s.idle_reads.saturating_add(1);
        if s.idle_reads >= 2 {
            return WaitStep::TouchTimedOut;
        }
        return WaitStep::Continue;
    }
    if reject_on_idle && st == 0 {
        s.idle_reads = s.idle_reads.saturating_add(1);
        if s.idle_reads >= 2 {
            return WaitStep::Rejected;
        }
    } else {
        s.idle_reads = 0;
    }
    WaitStep::Continue
}

/// Reassembles a response from the first RESP_PENDING report and the
/// following ones (`next` reads one report). Mirrors ykcore
/// `yk_read_response_from_key` plus yubikit's sequence check: report N must
/// carry sequence N; sequence 0 with RESP_PENDING ends the response.
pub fn assemble_response(first: &[u8; 8], mut next: impl FnMut() -> Result<[u8; 8]>, expect: usize) -> Result<Vec<u8>> {
    if first[7] & RESP_PENDING_FLAG == 0 || first[7] & 31 != 0 {
        return Err(Error::Hardware("YubiKey response out of sequence".into()));
    }
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(72));
    buf.extend_from_slice(&first[..7]);
    let mut seq = 1u8;
    loop {
        if buf.len() + 7 > 70 {
            return Err(Error::Hardware("YubiKey response too long".into()));
        }
        let mut d = next()?;
        if d[7] & RESP_PENDING_FLAG == 0 {
            zeroize::Zeroize::zeroize(&mut d);
            return Err(Error::Hardware("YubiKey response interrupted (key removed or used by another app?)".into()));
        }
        let s = d[7] & 31;
        if s == 0 {
            zeroize::Zeroize::zeroize(&mut d);
            break;
        }
        if s != seq {
            zeroize::Zeroize::zeroize(&mut d);
            return Err(Error::Hardware("YubiKey response out of sequence (another app talking to the key?)".into()));
        }
        buf.extend_from_slice(&d[..7]);
        zeroize::Zeroize::zeroize(&mut d);
        seq += 1;
    }
    let mut want = expect + 2;
    if want % 7 != 0 {
        want += 7 - want % 7;
    }
    if buf.len() != want {
        return Err(Error::Hardware("YubiKey response has wrong size".into()));
    }
    check_response(&buf, expect)
}

/// Maps the status word of an NFC/PC-SC HMAC APDU (KeePassXC
/// YubiKeyInterfacePCSC.cpp semantics) to a result class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApduClass {
    Ok,
    /// 69 85: touch/re-present needed.
    WouldBlock,
    /// 6A 82 / 6D xx / 6E xx: applet or instruction not found.
    NotFound,
    /// Success but not a 20-byte HMAC answer, or any other status.
    NotHmac,
}

pub fn classify_apdu(r: &[u8]) -> ApduClass {
    let n = r.len();
    if n < 2 {
        return ApduClass::NotHmac;
    }
    let (sw1, sw2) = (r[n - 2], r[n - 1]);
    match (sw1, sw2) {
        (0x90, 0x00) if n == 22 => ApduClass::Ok,
        (0x69, 0x85) => ApduClass::WouldBlock,
        (0x6A, 0x82) | (0x6D, _) | (0x6E, _) => ApduClass::NotFound,
        _ => ApduClass::NotHmac,
    }
}

/// Parses an 8-byte HID feature-report read. hidapi returns the report ID
/// followed by the 8 data bytes (n == 9) on every backend; anything else is
/// an error (an 8-byte read would include the report-ID byte and shift the
/// status byte).
pub fn parse_feature_read(b: &[u8; 9], n: usize) -> Result<[u8; 8]> {
    if n < 9 {
        return Err(Error::Hardware(format!("short HID feature report ({n} bytes)")));
    }
    let mut r = [0u8; 8];
    r.copy_from_slice(&b[1..9]);
    Ok(r)
}

/// The HID fields interface selection looks at (pure, so it is unit-tested
/// on Linux for both platforms' rules).
#[derive(Clone, Copy, Debug)]
pub struct HidIface {
    pub vid: u16,
    pub pid: u16,
    pub usage_page: u16,
    pub usage: u16,
    pub interface: i32,
}

const FIDO_USAGE_PAGE: u16 = 0xF1D0;

fn is_key_model(d: &HidIface) -> bool {
    (d.vid == YUBICO_VID && YUBICO_PIDS.contains(&d.pid)) || (d.vid == ONLYKEY_VID && d.pid == ONLYKEY_PID)
}

fn is_keyboard_iface(d: &HidIface) -> bool {
    // OTP application = boot-keyboard interface (usage page 1, usage 6). On
    // Linux hidraw the usage may be reported as 0: fall back to interface 0.
    (d.usage_page == 0x01 && d.usage == 0x06) || (d.usage_page == 0 && d.interface == 0)
}

pub fn select_ifaces_tiered(list: &[HidIface], macos: bool) -> (Vec<usize>, Vec<usize>) {
    let keys: Vec<usize> = (0..list.len()).filter(|&i| is_key_model(&list[i])).collect();
    if !macos {
        return (keys.into_iter().filter(|&i| is_keyboard_iface(&list[i])).collect(), Vec::new());
    }
    let is_fido = |d: &HidIface| d.usage_page == FIDO_USAGE_PAGE && d.usage == 0x01;
    let mut primary: Vec<usize> = keys.iter().copied().filter(|&i| is_fido(&list[i])).collect();
    let mut fallback: Vec<usize> = Vec::new();
    for &i in &keys {
        let d = &list[i];
        let has_fido = d.vid == YUBICO_VID
            && keys.iter().any(|&j| is_fido(&list[j]) && list[j].vid == d.vid && list[j].pid == d.pid);
        if is_keyboard_iface(d) {
            if has_fido {
                fallback.push(i);
            } else {
                primary.push(i);
            }
        }
    }
    (primary, fallback)
}

pub fn select_ifaces(list: &[HidIface], macos: bool) -> Vec<usize> {
    select_ifaces_tiered(list, macos).0
}

pub fn parse_select_status(resp: &[u8]) -> Option<(u8, u8, u8, u16)> {
    if resp.len() < 8 || !resp.ends_with(&[0x90, 0x00]) {
        return None;
    }
    Some((resp[0], resp[1], resp[2], u16::from_le_bytes([resp[4], resp[5]])))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotProbe {
    Empty,
    NonHmac,
    Hmac,
    Error,
}

impl SlotProbe {
    fn label(self) -> &'static str {
        match self {
            SlotProbe::Empty => "empty",
            SlotProbe::NonHmac => "non-HMAC",
            SlotProbe::Hmac => "HMAC-SHA1",
            SlotProbe::Error => "probe error",
        }
    }
}

pub fn no_hmac_slot_note(name: &str, serial: u32, via: &str, s1: SlotProbe, s2: SlotProbe) -> String {
    format!(
        "{name} [{serial}] detected ({via}), but no slot is configured for HMAC-SHA1 challenge-response \
         (Slot 1: {}, Slot 2: {}; check with `ykman otp info`)",
        s1.label(),
        s2.label()
    )
}

/// True if a PC/SC reader name is an external / NFC reader rather than a
/// YubiKey's own USB CCID interface.
pub fn is_external_pcsc_reader(name: &str) -> bool {
    !name.to_ascii_lowercase().contains("yubikey")
}

/// Turns a HID open error into one the user can act on. hidapi's macOS
/// backend formats IOKit failures as `(0x%08X) <mach_error_string>`:
/// kIOReturnNotPermitted = 0xE00002E2 (TCC / Input Monitoring denied),
/// kIOReturnExclusiveAccess = 0xE00002C5 (another program seized the device).
pub fn open_error_hint(err: &str, macos: bool) -> String {
    let e = err.to_ascii_lowercase();
    if macos {
        if e.contains("e00002e2") || e.contains("not permitted") {
            return format!(
                "{err} — macOS blocked the YubiKey's keyboard interface (Input Monitoring). kpt uses the FIDO \
                 interface when the key offers it (no permission needed); this key offers only the keyboard \
                 interface (FIDO/U2F off over USB?). To allow it: System Settings > Privacy & Security > Input \
                 Monitoring > enable your terminal app, then quit and reopen the terminal. That lets every \
                 program run in that terminal read keystrokes"
            );
        }
        if e.contains("e00002c5") || e.contains("exclusive access") {
            return format!("{err} — another program has the YubiKey open exclusively; quit it and retry (KeePassXC opens it shared)");
        }
        return format!("{err} (macOS: close other programs using the key, then press F5 / retry)");
    }
    format!("{err} (Linux: no permission on the hidraw node? see docs/YUBIKEY.md for the udev rule)")
}

// ---------------------------------------------------------------------------
// USB HID backend
// ---------------------------------------------------------------------------

#[cfg(feature = "hardware")]
mod usb {
    use super::*;
    use hidapi::{HidApi, HidDevice};

    pub struct Dev {
        h: HidDevice,
    }

    impl Dev {
        pub fn open(api: &HidApi, path: &std::ffi::CStr) -> Result<Dev> {
            let h = api.open_path(path).map_err(|e| Error::Hardware(format!("open YubiKey: {e}")))?;
            Ok(Dev { h })
        }

        fn read_report(&self) -> Result<[u8; 8]> {
            let mut b = [0u8; 9];
            b[0] = 0;
            let n = self
                .h
                .get_feature_report(&mut b)
                .map_err(|e| Error::Hardware(format!("HID read failed — YubiKey removed? ({e})")))?;
            let res = parse_feature_read(&b, n);
            zeroize::Zeroize::zeroize(&mut b);
            res
        }

        fn write_report(&self, r: &[u8; 8]) -> Result<()> {
            validate_readonly_hid_report(r)?;
            let mut b = [0u8; 9];
            b[1..].copy_from_slice(r);
            let res = self
                .h
                .send_feature_report(&b)
                .map_err(|e| Error::Hardware(format!("HID write failed — YubiKey removed? ({e})")));
            zeroize::Zeroize::zeroize(&mut b);
            res
        }

        fn force_update(&self) {
            let mut r = [0u8; 8];
            r[7] = DUMMY_REPORT_WRITE;
            let _ = self.write_report(&r);
        }

        /// Wait until (status & mask) == mask (and_ = true) or == 0.
        /// `reject_on_idle`: treat an idle key (status 0, no touch wait) as a
        /// refused command instead of waiting out `max_ms` (yubikit).
        fn wait(
            &self,
            max_ms: u64,
            and_: bool,
            mask: u8,
            may_block: bool,
            reject_on_idle: bool,
            prompt: Option<&TouchPrompt>,
        ) -> Result<[u8; 8]> {
            let start = crate::clock::MonoTime::now();
            let mut deadline = Duration::from_millis(max_ms);
            let mut sleep = 1u64;
            let mut s = WaitState::default();
            while start.elapsed() < deadline {
                if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
                    self.force_update();
                    return Err(Error::Hardware("interrupted while waiting for YubiKey".into()));
                }
                std::thread::sleep(Duration::from_millis(sleep));
                let d = self.read_report()?;
                match classify_status(d[7], and_, mask, may_block, reject_on_idle, &mut s) {
                    WaitStep::Done => {
                        if s.blocking {
                            if let Some(p) = prompt {
                                p(false);
                            }
                        }
                        return Ok(d);
                    }
                    WaitStep::Continue => {}
                    WaitStep::WouldBlock => {
                        self.force_update();
                        return Err(Error::WouldBlock);
                    }
                    WaitStep::TouchStarted => {
                        deadline += Duration::from_secs(30);
                        if let Some(p) = prompt {
                            p(true);
                        }
                    }
                    WaitStep::TouchTimedOut => {
                        self.force_update();
                        return Err(Error::Hardware("YubiKey touch timed out (not touched within ~15 s)".into()));
                    }
                    // Untested on hardware: only trust "idle = refused" once
                    // the key has had REJECT_MIN_MS to start answering, so a
                    // firmware that idles briefly while computing is not
                    // misread as a non-HMAC slot. Still ~20x faster than the
                    // old 1 s stall.
                    WaitStep::Rejected if start.elapsed() < Duration::from_millis(REJECT_MIN_MS) => {}
                    WaitStep::Rejected => {
                        self.force_update();
                        return Err(Error::Hardware(NOT_HMAC_SLOT.into()));
                    }
                }
                sleep = (sleep * 2).min(20);
            }
            self.force_update();
            Err(Error::Hardware("YubiKey did not answer in time".into()))
        }

        fn clear_stale_resp(&self) -> Result<()> {
            let mut d = self.read_report()?;
            let st = d[7];
            zeroize::Zeroize::zeroize(&mut d);
            if st & SLOT_WRITE_FLAG == 0 && st & (RESP_PENDING_FLAG | RESP_TIMEOUT_WAIT_FLAG) != 0 {
                self.force_update();
            }
            Ok(())
        }

        pub fn command(
            &self,
            cmd: OtpCommand,
            payload: &[u8],
            expect: usize,
            may_block: bool,
            prompt: Option<&TouchPrompt>,
        ) -> Result<SecretBytes> {
            self.clear_stale_resp()?;
            for r in frame_reports(cmd, payload)? {
                self.wait(1150, false, PRE_WRITE_MASK, false, false, None)?;
                self.write_report(&r)?;
            }
            let mut first = self.wait(1000, true, RESP_PENDING_FLAG, may_block, true, prompt)?;
            let r = assemble_response(&first, || self.read_report(), expect);
            zeroize::Zeroize::zeroize(&mut first);
            self.force_update();
            Ok(SecretBytes::from_vec(r?))
        }

        pub fn status(&self) -> Result<(u8, u8, u8, u16)> {
            self.clear_stale_resp()?;
            let d = self.wait(1150, false, PRE_WRITE_MASK, false, false, None)?;
            Ok((d[1], d[2], d[3], u16::from_le_bytes([d[5], d[6]])))
        }

        pub fn serial(&self) -> Result<u32> {
            let r = self.command(OtpCommand::DeviceSerial, &[], 4, false, None).map_err(|e| match e {
                Error::Hardware(m) if m == NOT_HMAC_SLOT => {
                    Error::Hardware("key refused the serial-number request".into())
                }
                e => e,
            })?;
            let b = r.expose();
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
    }

    pub fn otp_devices_tiered(api: &HidApi) -> (Vec<&hidapi::DeviceInfo>, Vec<&hidapi::DeviceInfo>) {
        let all: Vec<&hidapi::DeviceInfo> = api.device_list().collect();
        let ifs: Vec<HidIface> = all
            .iter()
            .map(|d| HidIface {
                vid: d.vendor_id(),
                pid: d.product_id(),
                usage_page: d.usage_page(),
                usage: d.usage(),
                interface: d.interface_number(),
            })
            .collect();
        let (p, fb) = select_ifaces_tiered(&ifs, cfg!(target_os = "macos"));
        (p.into_iter().map(|i| all[i]).collect(), fb.into_iter().map(|i| all[i]).collect())
    }

    fn probe_device(
        api: &HidApi,
        info: &hidapi::DeviceInfo,
        seen: &mut std::collections::HashSet<std::ffi::CString>,
        serials: &mut std::collections::HashSet<u32>,
        out: &mut Vec<KeySlot>,
        open_errs: &mut Vec<String>,
        errs: &mut Vec<String>,
    ) -> bool {
        let path = info.path().to_owned();
        if !seen.insert(path.clone()) {
            return true;
        }
        if serials.len() >= 4 {
            errs.push(format!("{}: more than 4 keys connected; ignored (KeePassXC limit)", path.to_string_lossy()));
            return true;
        }
        let dev = match Dev::open(api, &path) {
            Ok(d) => d,
            Err(e) => {
                open_errs.push(format!(
                    "{}: {}",
                    path.to_string_lossy(),
                    open_error_hint(&e.to_string(), cfg!(target_os = "macos"))
                ));
                return false;
            }
        };
        let serial = match dev.serial() {
            Ok(s) if s != 0 => s,
            Ok(_) => {
                errs.push(format!(
                    "{}: serial number not readable (serial visibility off?) — skipped, as KeePassXC does",
                    path.to_string_lossy()
                ));
                return false;
            }
            Err(e) => {
                errs.push(format!(
                    "{}: could not read serial ({e}) — skipped; press F5 to retry",
                    path.to_string_lossy()
                ));
                return false;
            }
        };
        if !serials.insert(serial) {
            return true;
        }
        let (maj, min, _b, touch) = match dev.status() {
            Ok(st) => st,
            Err(e) => {
                serials.remove(&serial);
                errs.push(format!(
                    "{}: YubiKey {serial}: could not read slot status ({e}) — skipped; press F5 to retry",
                    path.to_string_lossy()
                ));
                return false;
            }
        };
        let name = info.product_string().unwrap_or("YubiKey").to_string();
        let pre_hmac_fw = maj < 2 || (maj == 2 && min < 2);
        let mut slot_states = [SlotProbe::Empty; 2];
        for (idx, (slot, bit, cmd)) in
            [(1u8, CONFIG1_VALID, OtpCommand::ChalHmac1), (2u8, CONFIG2_VALID, OtpCommand::ChalHmac2)]
                .into_iter()
                .enumerate()
        {
            if touch & bit == 0 {
                slot_states[idx] = SlotProbe::Empty;
                continue;
            }
            if pre_hmac_fw {
                slot_states[idx] = SlotProbe::NonHmac;
                continue;
            }
            let ch = crate::rng::bytes::<1>();
            let mut pad = pad_challenge(&ch).unwrap();
            let r = dev.command(cmd, &pad, 20, false, None);
            zeroize::Zeroize::zeroize(&mut pad);
            let t = match r {
                Ok(_) => Some(false),
                Err(Error::WouldBlock) => Some(true),
                Err(Error::Hardware(m)) if m == NOT_HMAC_SLOT => {
                    slot_states[idx] = SlotProbe::NonHmac;
                    continue;
                }
                Err(e) => {
                    slot_states[idx] = SlotProbe::Error;
                    errs.push(format!("YubiKey {serial} slot {slot}: probe failed ({e}) — skipped"));
                    continue;
                }
            };
            slot_states[idx] = SlotProbe::Hmac;
            out.push(KeySlot {
                serial,
                slot,
                name: name.clone(),
                transport: Transport::Usb,
                touch: t,
                path: path.to_string_lossy().into_owned(),
            });
        }
        if slot_states[0] != SlotProbe::Hmac && slot_states[1] != SlotProbe::Hmac {
            errs.push(no_hmac_slot_note(&name, serial, "USB", slot_states[0], slot_states[1]));
        }
        true
    }

    pub fn enumerate(
        out: &mut Vec<KeySlot>,
        open_errs: &mut Vec<String>,
        errs: &mut Vec<String>,
    ) -> std::collections::HashSet<u32> {
        let mut serials = std::collections::HashSet::new();
        let api = match HidApi::new() {
            Ok(a) => a,
            Err(e) => {
                errs.push(format!("HID unavailable: {e}"));
                return serials;
            }
        };
        let mut seen = std::collections::HashSet::new();
        let (primary, fallback) = otp_devices_tiered(&api);
        let mut primary_failed = 0usize;
        for info in primary {
            if !probe_device(&api, info, &mut seen, &mut serials, out, open_errs, errs) {
                primary_failed += 1;
            }
        }
        if primary_failed > 0 {
            for info in fallback {
                let mut fb_open_errs = Vec::new();
                let mut fb_errs = Vec::new();
                let before = serials.len();
                let ok = probe_device(&api, info, &mut seen, &mut serials, out, &mut fb_open_errs, &mut fb_errs);
                if ok && serials.len() > before {
                    errs.extend(fb_errs);
                } else if !ok && serials.is_empty() {
                    open_errs.extend(fb_open_errs);
                    errs.extend(fb_errs);
                }
            }
        }
        serials
    }

    pub fn respond(
        serial: u32,
        slot: u8,
        frame: &[u8; 64],
        prompt: Option<&TouchPrompt>,
        open_err: &mut Option<String>,
    ) -> Result<Option<(SecretBytes, u32)>> {
        let cmd = OtpCommand::hmac_slot(slot)?;
        let api = HidApi::new().map_err(|e| Error::Hardware(format!("HID unavailable: {e}")))?;
        let (primary, fallback) = otp_devices_tiered(&api);
        let mut found: Vec<(Dev, u32, u16)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut all_opened = std::collections::HashSet::new();
        let mut primary_counts: std::collections::HashMap<(u16, u16), usize> = std::collections::HashMap::new();
        let mut opened_counts: std::collections::HashMap<(u16, u16), usize> = std::collections::HashMap::new();
        let mut failed_opens: Vec<(bool, u16, u16, String)> = Vec::new();
        let mut primary_failed = false;

        for info in primary {
            let iface = HidIface {
                vid: info.vendor_id(),
                pid: info.product_id(),
                usage_page: info.usage_page(),
                usage: info.usage(),
                interface: info.interface_number(),
            };
            *primary_counts.entry((iface.vid, iface.pid)).or_insert(0) += 1;
            let is_onlykey_kbd =
                cfg!(target_os = "macos") && iface.vid == ONLYKEY_VID && is_keyboard_iface(&iface);
            let dev = match Dev::open(&api, info.path()) {
                Ok(d) => d,
                Err(e) => {
                    primary_failed = true;
                    let hint = open_error_hint(&e.to_string(), cfg!(target_os = "macos"));
                    open_err.get_or_insert_with(|| hint.clone());
                    failed_opens.push((is_onlykey_kbd, iface.vid, iface.pid, hint));
                    continue;
                }
            };
            let Ok(s) = dev.serial() else {
                primary_failed = true;
                continue;
            };
            if s == 0 {
                primary_failed = true;
                continue;
            }
            if all_opened.insert(s) {
                *opened_counts.entry((iface.vid, iface.pid)).or_insert(0) += 1;
            }
            if serial != 0 && s != serial {
                continue;
            }
            if !seen.insert(s) {
                continue;
            }
            found.push((dev, s, iface.pid));
            if serial != 0 {
                break;
            }
        }

        if primary_failed && (serial == 0 || found.is_empty()) {
            for info in fallback {
                let iface = HidIface {
                    vid: info.vendor_id(),
                    pid: info.product_id(),
                    usage_page: info.usage_page(),
                    usage: info.usage(),
                    interface: info.interface_number(),
                };
                let dev = match Dev::open(&api, info.path()) {
                    Ok(d) => d,
                    Err(e) => {
                        let hint = open_error_hint(&e.to_string(), cfg!(target_os = "macos"));
                        open_err.get_or_insert_with(|| hint.clone());
                        failed_opens.push((false, iface.vid, iface.pid, hint));
                        continue;
                    }
                };
                let Ok(s) = dev.serial() else {
                    continue;
                };
                if s == 0 {
                    continue;
                }
                if all_opened.insert(s) {
                    *opened_counts.entry((iface.vid, iface.pid)).or_insert(0) += 1;
                }
                if serial != 0 && s != serial {
                    continue;
                }
                if !seen.insert(s) {
                    continue;
                }
                found.push((dev, s, iface.pid));
                if serial != 0 {
                    break;
                }
            }
        }

        let other_open_err = failed_opens
            .into_iter()
            .find(|(is_ok_kbd, vid, pid, _)| {
                let opened = opened_counts.get(&(*vid, *pid)).copied().unwrap_or(0);
                let expected = primary_counts.get(&(*vid, *pid)).copied().unwrap_or(0);
                if *is_ok_kbd && opened > 0 {
                    return false;
                }
                opened < expected
            })
            .map(|(_, _, _, h)| h);
        if serial == 0 && (found.len() > 1 || (found.len() == 1 && other_open_err.is_some())) {
            let extra =
                other_open_err.as_deref().map(|e| format!(" (another key could not be opened: {e})")).unwrap_or_default();
            return Err(Error::Hardware(format!(
                "several YubiKeys are connected; choose one by serial (-y <slot>:<serial>, see `kpt yubikeys`){extra}"
            )));
        }
        let Some((dev, s, pid)) = found.into_iter().next() else { return Ok(None) };
        if serial == 0 && nfc::has_other_key(s, usize::from(has_usb_ccid_pid(pid))) {
            return Err(Error::Hardware(
                "several YubiKeys are connected (USB and NFC/CCID); choose one by serial (-y <slot>:<serial>, see `kpt yubikeys`)"
                    .into(),
            ));
        }
        dev.command(cmd, frame, 20, true, prompt).map(|r| Some((r, s)))
    }
}

// ---------------------------------------------------------------------------
// PC/SC backend (NFC / external readers)
// ---------------------------------------------------------------------------

#[cfg(feature = "hardware")]
mod nfc {
    use super::*;
    use pcsc::{Card, Context, Protocols, Scope, ShareMode, MAX_BUFFER_SIZE};

    fn transmit(card: &Card, apdu: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        validate_readonly_apdu(apdu)?;
        let mut buf = zeroize::Zeroizing::new([0u8; MAX_BUFFER_SIZE]);
        let r = card.transmit(apdu, &mut buf[..]).map_err(|e| Error::Hardware(format!("PC/SC: {e}")))?;
        let mut v = crate::secret::WipeVec::with_capacity(MAX_BUFFER_SIZE);
        v.extend_from_slice(r);
        let mut rounds = 0;
        while v.len() >= 2 && v[v.len() - 2] == 0x61 {
            rounds += 1;
            if rounds > 16 {
                return Err(Error::Hardware("PC/SC: endless GET RESPONSE chain".into()));
            }
            let le = v[v.len() - 1];
            let new_len = v.len() - 2;
            v.truncate(new_len);
            let get_resp = [0x00, 0xC0, 0x00, 0x00, le];
            validate_readonly_apdu(&get_resp)?;
            let r2 = card
                .transmit(&get_resp, &mut buf[..])
                .map_err(|e| Error::Hardware(format!("PC/SC: {e}")))?;
            v.extend_from_slice(r2);
        }
        Ok(v.into_zeroizing())
    }

    fn select(card: &Card) -> Result<Option<(u8, u8, u8, u16)>> {
        for aid in OTP_AIDS {
            let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, aid.len() as u8];
            apdu.extend_from_slice(aid);
            let r = transmit(card, &apdu)?;
            if r.ends_with(&[0x90, 0x00]) {
                return Ok(parse_select_status(&r));
            }
        }
        Err(Error::Hardware("no OTP applet".into()))
    }

    fn serial(card: &Card) -> Result<u32> {
        let r = transmit(card, &[0x00, 0x01, OtpCommand::DeviceSerial.code(), 0x00, 0x06])?;
        if r.len() < 6 || !r.ends_with(&[0x90, 0x00]) {
            return Err(Error::Hardware("serial read failed".into()));
        }
        Ok(u32::from_be_bytes([r[0], r[1], r[2], r[3]]))
    }

    fn hmac(card: &Card, slot: u8, frame: &[u8; 64]) -> Result<SecretBytes> {
        let cmd = OtpCommand::hmac_slot(slot)?;
        let mut apdu = zeroize::Zeroizing::new(Vec::with_capacity(5 + 64));
        apdu.extend_from_slice(&[0x00, 0x01, cmd.code(), 0x00, 0x40]);
        apdu.extend_from_slice(frame);
        let r = transmit(card, &apdu)?;
        match classify_apdu(&r) {
            ApduClass::Ok => Ok(SecretBytes::from_slice(&r[..20])),
            ApduClass::WouldBlock => Err(Error::WouldBlock),
            ApduClass::NotFound => Err(Error::Hardware("OTP applet / instruction not found on this card".into())),
            ApduClass::NotHmac => Err(Error::Hardware(NOT_HMAC_SLOT.into())),
        }
    }

    fn pcsc_readers(ctx: &Context, include_usb_ccid: bool) -> Vec<(String, std::ffi::CString)> {
        let mut len = match ctx.list_readers_len() {
            Ok(0) | Err(_) => return vec![],
            Ok(n) => n,
        };
        let mut rb = vec![0u8; len];
        let readers = match ctx.list_readers(&mut rb) {
            Ok(r) => r,
            Err(pcsc::Error::InsufficientBuffer) => {
                len = ctx.list_readers_len().unwrap_or(4096).max(4096);
                rb.resize(len, 0);
                match ctx.list_readers(&mut rb) {
                    Ok(r) => r,
                    Err(_) => return vec![],
                }
            }
            Err(_) => return vec![],
        };
        readers
            .filter_map(|c| {
                let name = c.to_string_lossy().into_owned();
                (include_usb_ccid || is_external_pcsc_reader(&name)).then(|| (name, c.to_owned()))
            })
            .collect()
    }

    fn cards_on(ctx: &Context, include_usb_ccid: bool) -> (usize, Vec<(String, Card)>) {
        let readers = pcsc_readers(ctx, include_usb_ccid);
        let n_readers = readers.len();
        let mut out = Vec::new();
        for (name, r) in readers {
            if let Ok(c) = ctx.connect(&r, ShareMode::Shared, Protocols::ANY) {
                out.push((name, c));
            }
        }
        (n_readers, out)
    }

    pub fn enumerate(
        out: &mut Vec<KeySlot>,
        errs: &mut Vec<String>,
        usb_serials: &std::collections::HashSet<u32>,
        probe_usb_ccid_fallback: bool,
    ) -> std::collections::HashSet<u32> {
        let mut ccid_serials = std::collections::HashSet::new();
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(e) => {
                errs.push(format!("pcscd: {e}"));
                return ccid_serials;
            }
        };
        let (_, cs) = cards_on(&ctx, probe_usb_ccid_fallback);
        for (reader, mut card) in cs {
            let is_usb_ccid = !is_external_pcsc_reader(&reader);
            let Ok(tx) = card.transaction() else { continue };
            let Ok(sel_status) = select(&tx) else { continue };
            let Ok(s) = serial(&tx) else { continue };
            if s == 0 || (is_usb_ccid && usb_serials.contains(&s)) {
                continue;
            }
            if is_usb_ccid {
                ccid_serials.insert(s);
                let touch_bits = sel_status.map(|st| st.3);
                let mut found_any = false;
                for (slot, bit) in [(1u8, CONFIG1_VALID), (2u8, CONFIG2_VALID)] {
                    if let Some(tb) = touch_bits {
                        if tb & bit == 0 {
                            continue;
                        }
                    }
                    found_any = true;
                    out.push(KeySlot {
                        serial: s,
                        slot,
                        name: reader.clone(),
                        transport: Transport::Pcsc { reader: reader.clone() },
                        touch: None,
                        path: reader.clone(),
                    });
                }
                if !found_any {
                    errs.push(no_hmac_slot_note(&reader, s, "CCID", SlotProbe::Empty, SlotProbe::Empty));
                }
                continue;
            }
            let mut slot_states = [SlotProbe::Empty; 2];
            for (idx, slot) in [1u8, 2].into_iter().enumerate() {
                if let Some((_, _, _, tb)) = sel_status {
                    let bit = if slot == 1 { CONFIG1_VALID } else { CONFIG2_VALID };
                    if tb & bit == 0 {
                        slot_states[idx] = SlotProbe::Empty;
                        continue;
                    }
                }
                let ch = crate::rng::bytes::<1>();
                let mut pad = pad_challenge(&ch).unwrap();
                let r = hmac(&tx, slot, &pad);
                zeroize::Zeroize::zeroize(&mut pad);
                let touch = match r {
                    Ok(_) => Some(false),
                    Err(Error::WouldBlock) => Some(true),
                    Err(_) => {
                        slot_states[idx] = SlotProbe::NonHmac;
                        continue;
                    }
                };
                slot_states[idx] = SlotProbe::Hmac;
                out.push(KeySlot {
                    serial: s,
                    slot,
                    name: "YubiKey (NFC)".into(),
                    transport: Transport::Pcsc { reader: reader.clone() },
                    touch,
                    path: reader.clone(),
                });
            }
            if slot_states[0] != SlotProbe::Hmac && slot_states[1] != SlotProbe::Hmac {
                errs.push(no_hmac_slot_note("YubiKey (NFC)", s, "NFC", slot_states[0], slot_states[1]));
            }
        }
        ccid_serials
    }

    pub fn has_other_key(exclude_serial: u32, expected_usb_ccid: usize) -> bool {
        let Ok(ctx) = Context::establish(Scope::User) else { return false };
        let all_readers = pcsc_readers(&ctx, true);
        let usb_ccid_count = all_readers.iter().filter(|(n, _)| !is_external_pcsc_reader(n)).count();
        let include_usb_ccid = usb_ccid_count > expected_usb_ccid;
        let (n_readers, cs) = cards_on(&ctx, include_usb_ccid);
        if n_readers == 0 {
            return false;
        }
        for (_r, mut card) in cs {
            let Ok(tx) = card.transaction() else { continue };
            if select(&tx).is_err() {
                continue;
            }
            if let Ok(s) = serial(&tx) {
                if s != 0 && s != exclude_serial {
                    return true;
                }
            }
        }
        false
    }

    pub fn respond(
        serial_want: u32,
        slot: u8,
        frame: &[u8; 64],
        prompt: Option<&TouchPrompt>,
        include_usb_ccid: bool,
    ) -> Result<Option<(SecretBytes, u32)>> {
        let Ok(ctx) = Context::establish(Scope::User) else { return Ok(None) };
        let start = crate::clock::MonoTime::now();
        let deadline = Duration::from_secs(5);
        let mut saw_block = false;
        let mut prompted = false;
        for attempt in 0..20 {
            if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::Hardware("interrupted while waiting for NFC YubiKey".into()));
            }
            if attempt > 0 && start.elapsed() >= deadline {
                break;
            }
            let (n_readers, cs) = cards_on(&ctx, include_usb_ccid);
            if n_readers == 0 {
                break;
            }
            let has_external_reader = !pcsc_readers(&ctx, false).is_empty();
            let mut matched: Vec<(String, Card, u32)> = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for (rname, mut card) in cs {
                let s = {
                    let Ok(tx) = card.transaction() else { continue };
                    if select(&tx).is_err() {
                        continue;
                    }
                    let Ok(s) = serial(&tx) else { continue };
                    s
                };
                if s == 0 {
                    continue;
                }
                if serial_want != 0 && s != serial_want {
                    continue;
                }
                if seen.insert(s) {
                    matched.push((rname, card, s));
                }
            }
            if serial_want == 0 && matched.len() > 1 {
                return Err(Error::Hardware(
                    "several PC/SC YubiKeys are connected; choose one by serial (-y <slot>:<serial>, see `kpt yubikeys`)"
                        .into(),
                ));
            }
            if let Some((rname, mut card, s)) = matched.into_iter().next() {
                let is_usb_ccid = !is_external_pcsc_reader(&rname);
                if is_usb_ccid && !prompted {
                    prompted = true;
                    if let Some(p) = prompt {
                        p(true);
                    }
                }
                let res = match card.transaction() {
                    Ok(tx) => select(&tx).and_then(|_| hmac(&tx, slot, frame)),
                    Err(e) => Err(Error::Hardware(format!("PC/SC transaction: {e}"))),
                };
                match res {
                    Err(Error::WouldBlock) => {
                        saw_block = true;
                        if !prompted {
                            prompted = true;
                            if let Some(p) = prompt {
                                p(true);
                            }
                        }
                    }
                    r => {
                        if prompted && r.is_ok() {
                            if let Some(p) = prompt {
                                p(false);
                            }
                        }
                        return r.map(|resp| Some((resp, s)));
                    }
                }
            }
            if !has_external_reader && !saw_block {
                break;
            }
            if attempt + 1 < 20 && start.elapsed() < deadline {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        if saw_block {
            return Err(Error::Hardware(
                "PC/SC YubiKey kept asking for a touch; hold or touch the key and try again".into(),
            ));
        }
        Ok(None)
    }
}

/// Lists every connected (key, slot) configured for HMAC-SHA1, plus any
/// non-fatal problems (permissions, pcscd down) for display.
/// Deduplicates `(serial, slot)` across USB + NFC (preferring USB) and sorts
/// deterministically by `(serial, slot)`.
pub fn enumerate() -> (Vec<KeySlot>, Vec<String>) {
    #[cfg(feature = "hardware")]
    {
        let (mut out, mut open_errs, mut errs) = (Vec::new(), Vec::new(), Vec::new());
        let usb_serials = usb::enumerate(&mut out, &mut open_errs, &mut errs);
        let usb_seen: std::collections::HashSet<(u32, u8)> = out.iter().map(|k| (k.serial, k.slot)).collect();
        let mut pcsc_slots = Vec::new();
        let ccid_serials = nfc::enumerate(&mut pcsc_slots, &mut errs, &usb_serials, true);
        if !open_errs.is_empty() && ccid_serials.len() >= open_errs.len() {
            errs.insert(0, "USB HID unavailable; using YubiKey CCID interface instead".into());
        } else {
            open_errs.extend(errs);
            errs = open_errs;
        }
        for k in pcsc_slots {
            if !usb_seen.contains(&(k.serial, k.slot)) {
                out.push(k);
            }
        }
        out.sort_by_key(|k| (k.serial, k.slot));
        (out, errs)
    }
    #[cfg(not(feature = "hardware"))]
    (Vec::new(), vec!["built without hardware support".into()])
}

/// A real hardware responder bound to a serial + slot (serial 0 = first key,
/// matching `keepassxc-cli -y <slot>`).
pub struct HardwareKey {
    pub serial: u32,
    pub slot: u8,
    pub prompt: Option<TouchPrompt>,
    /// Serial of the key that answered the first challenge in this session.
    /// Every later challenge (saves) must come from the same key.
    pub pinned: std::sync::Mutex<Option<u32>>,
    /// Touch requirement as enumerated (Some(false) = passive slot: saves are
    /// re-challenged to confirm the response before writing).
    pub touch: Option<bool>,
}

impl HardwareKey {
    pub fn new(serial: u32, slot: u8, touch: Option<bool>, prompt: Option<TouchPrompt>) -> Self {
        HardwareKey { serial, slot, prompt, pinned: std::sync::Mutex::new(None), touch }
    }
}

impl ChallengeResponder for HardwareKey {
    fn respond(&self, challenge: &[u8]) -> Result<SecretBytes> {
        if self.slot != 1 && self.slot != 2 {
            return Err(Error::Hardware("slot must be 1 or 2".into()));
        }
        #[allow(unused_mut)]
        let mut frame = pad_challenge(challenge)?;
        #[cfg(feature = "hardware")]
        {
            let pinned = *self.pinned.lock().unwrap_or_else(|e| e.into_inner());
            let want = pinned.unwrap_or(self.serial);
            let mut open_err = None;
            let r = usb::respond(want, self.slot, &frame, self.prompt.as_ref(), &mut open_err);
            let why = open_err.map(|e| format!("; a USB key could not be opened: {e}")).unwrap_or_default();
            // Fall back to NFC/PC-SC only when no USB key answered at all; a
            // real USB error (touch timeout, CRC) is reported as is.
            let r = match r {
                Ok(Some(x)) => Ok(x),
                Ok(None) => match nfc::respond(want, self.slot, &frame, self.prompt.as_ref(), true) {
                    Ok(Some(x)) => Ok(x),
                    Ok(None) if want != 0 => Err(Error::Hardware(format!(
                        "YubiKey {want} is not connected (USB or NFC); `kpt yubikeys` lists the keys it can see{why}"
                    ))),
                    Ok(None) => Err(Error::Hardware(format!(
                        "no YubiKey connected (or no permission — see `kpt yubikeys`){why}"
                    ))),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            zeroize::Zeroize::zeroize(&mut frame);
            let (resp, s) = r?;
            match pinned {
                Some(p) if p != s => {
                    return Err(Error::Hardware(format!("YubiKey {s} answered but this session was unlocked with {p}")))
                }
                None if s != 0 => *self.pinned.lock().unwrap_or_else(|e| e.into_inner()) = Some(s),
                _ => {}
            }
            Ok(resp)
        }
        #[cfg(not(feature = "hardware"))]
        {
            zeroize::Zeroize::zeroize(&mut frame);
            Err(Error::Hardware("built without hardware support".into()))
        }
    }
    fn describe(&self) -> String {
        format!("YubiKey [{}] slot {}", self.serial, self.slot)
    }
    fn reconfirm_cheap(&self) -> bool {
        self.touch == Some(false)
    }
    fn pinned_serial(&self) -> Option<u32> {
        let p = *self.pinned.lock().unwrap_or_else(|e| e.into_inner());
        p.or((self.serial != 0).then_some(self.serial))
    }
    fn slot(&self) -> Option<u8> {
        Some(self.slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "1ce30fd78d20dcfa40b50c18779afb0f02288db7";

    #[test]
    fn keepassxc_unit_vector() {
        let k = MockYubiKey::new(&hex::decode(SECRET).unwrap(), true);
        let r = k.respond(b"UnitTest").unwrap();
        assert_eq!(hex::encode(r.expose()), "5e92434f99d3254620392e45da46f77b4661e09b");
        assert_eq!(
            hex::encode(crate::crypto::sha256(&[r.expose()])),
            "2f7802c7112c301303526e7737b54d546c905076dca6e9538edf761a2264cd70"
        );
        let r = k.respond(b"CLITest").unwrap();
        assert_eq!(hex::encode(r.expose()), "a23b9400be479a30a9eb509b85565b6b3025b48e");
    }

    #[test]
    fn fixed_mode_differs() {
        let k = MockYubiKey::new(&hex::decode(SECRET).unwrap(), false);
        assert_ne!(hex::encode(k.respond(b"UnitTest").unwrap().expose()), "5e92434f99d3254620392e45da46f77b4661e09b");
    }

    #[test]
    fn crc_residual() {
        let data = b"0123456789abcdefghij";
        let c = !crc16(data);
        let mut v = data.to_vec();
        v.extend_from_slice(&c.to_le_bytes());
        assert_eq!(crc16(&v), CRC_OK_RESIDUAL);
        assert_eq!(check_response(&v, 20).unwrap(), data.to_vec());
        v[3] ^= 1;
        assert!(check_response(&v, 20).is_err());
    }

    #[test]
    fn frame_layout() {
        let pad = pad_challenge(&[0xAB; 32]).unwrap();
        let reps = frame_reports(OtpCommand::ChalHmac2, &pad).unwrap();
        assert_eq!(reps.len(), 10);
        assert_eq!(reps[0][7], 0x80);
        assert_eq!(reps[9][7], 0x89);
        assert_eq!(reps[9][1], SLOT_CHAL_HMAC2);
        for r in &reps {
            assert!(validate_readonly_hid_report(r).is_ok());
        }
        let reps = frame_reports(OtpCommand::DeviceSerial, &[]).unwrap();
        assert!(reps.len() < 10);
        assert_eq!(reps.last().unwrap()[7], 0x89);
        for r in &reps {
            assert!(validate_readonly_hid_report(r).is_ok());
        }
    }

    #[test]
    fn seed_ending_in_pad_byte_matches_device() {
        // A 32-byte seed ending in 0x20: the device strips it too (variable
        // mode). Mock reproduces that; KeePassXC sends the same frame.
        let mut seed = [0x11u8; 32];
        seed[31] = 0x20;
        let k = MockYubiKey::new(&hex::decode(SECRET).unwrap(), true);
        let a = k.respond(&seed).unwrap();
        // In variable mode the device strips the seed's own trailing 0x20 as
        // well, so the 31-byte prefix (padded with 0x21) yields the same HMAC.
        // This is device behaviour; KeePassXC inherits it identically, so we
        // must NOT "fix" it or files would stop interoperating.
        let b = k.respond(&seed[..31]).unwrap();
        assert_eq!(a.expose(), b.expose());
    }

    /// Builds the response reports a key sends for `data` (+CRC), seq 0..n,
    /// then the terminating seq-0 pending report.
    fn fake_response(data: &[u8]) -> Vec<[u8; 8]> {
        let c = !crc16(data);
        let mut v = data.to_vec();
        v.extend_from_slice(&c.to_le_bytes());
        while v.len() % 7 != 0 {
            v.push(0);
        }
        let mut out = Vec::new();
        for (i, ch) in v.chunks(7).enumerate() {
            let mut r = [0u8; 8];
            r[..7].copy_from_slice(ch);
            r[7] = RESP_PENDING_FLAG | i as u8;
            out.push(r);
        }
        out.push([0, 0, 0, 0, 0, 0, 0, RESP_PENDING_FLAG]);
        out
    }

    fn run(reps: &[[u8; 8]], expect: usize) -> Result<Vec<u8>> {
        let mut it = reps[1..].iter().copied();
        assemble_response(&reps[0], || it.next().ok_or_else(|| Error::Hardware("eof".into())), expect)
    }

    #[test]
    fn assemble_ok_and_crc() {
        let data: Vec<u8> = (1..=20).collect();
        let reps = fake_response(&data);
        assert_eq!(reps.len(), 5); // 22 bytes -> 28 (multiple of 7) = 4 data reports + terminator
        assert_eq!(run(&reps, 20).unwrap(), data);
        let mut bad = reps.clone();
        bad[1][2] ^= 1;
        assert!(run(&bad, 20).unwrap_err().to_string().contains("CRC"));
    }

    #[test]
    fn assemble_rejects_out_of_sequence_and_interrupt() {
        let data = [7u8; 20];
        let mut reps = fake_response(&data);
        reps[2][7] = RESP_PENDING_FLAG | 5; // seq jump
        assert!(run(&reps, 20).unwrap_err().to_string().contains("sequence"));
        let mut reps = fake_response(&data);
        reps[2][7] = 0; // pending flag dropped: key removed / reset by another app
        assert!(run(&reps, 20).unwrap_err().to_string().contains("interrupted"));
        let mut reps = fake_response(&data);
        reps[0][7] = RESP_PENDING_FLAG | 1; // first report must be seq 0
        assert!(run(&reps, 20).is_err());
        // serial: 4 bytes + CRC = 6 -> one report
        let reps = fake_response(&[0, 0x70, 0x76, 0x11]);
        assert_eq!(u32::from_be_bytes(run(&reps, 4).unwrap().try_into().unwrap()), 0x00707611);
        // wrong expected size
        let reps = fake_response(&data);
        assert!(run(&reps, 4).is_err());
    }

    #[test]
    fn idle_key_is_rejected_fast_but_not_during_write_wait() {
        let mut s = WaitState::default();
        // waiting for RESP_PENDING: processing (non-zero, no pending) continues
        assert_eq!(classify_status(0x05, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Rejected);
        // a single idle read between non-idle ones does not reject
        let mut s = WaitState::default();
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x03, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x40, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Done);
        // write-flag wait: idle is simply "done"
        let mut s = WaitState::default();
        assert_eq!(classify_status(0x00, false, SLOT_WRITE_FLAG, false, false, &mut s), WaitStep::Done);
        assert_eq!(classify_status(0x81, false, SLOT_WRITE_FLAG, false, false, &mut s), WaitStep::Continue);
    }

    #[test]
    fn touch_wait_states() {
        // probe (may_block = false): touch slot -> WouldBlock
        let mut s = WaitState::default();
        assert_eq!(classify_status(0x2f, true, RESP_PENDING_FLAG, false, true, &mut s), WaitStep::WouldBlock);
        // real unlock: prompt once, keep waiting, then answer
        let mut s = WaitState::default();
        assert_eq!(classify_status(0x2f, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::TouchStarted);
        assert_eq!(classify_status(0x2e, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x40, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Done);
        let mut s = WaitState::default();
        classify_status(0x21, true, RESP_PENDING_FLAG, true, true, &mut s);
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s), WaitStep::TouchTimedOut);
    }

    #[test]
    fn apdu_status_words() {
        let mut ok = vec![0u8; 20];
        ok.extend_from_slice(&[0x90, 0x00]);
        assert_eq!(classify_apdu(&ok), ApduClass::Ok);
        assert_eq!(classify_apdu(&[0x90, 0x00]), ApduClass::NotHmac); // success, wrong length
        assert_eq!(classify_apdu(&[0x69, 0x85]), ApduClass::WouldBlock);
        assert_eq!(classify_apdu(&[0x6A, 0x82]), ApduClass::NotFound);
        assert_eq!(classify_apdu(&[0x6D, 0x00]), ApduClass::NotFound);
        assert_eq!(classify_apdu(&[0x6E, 0x00]), ApduClass::NotFound);
        assert_eq!(classify_apdu(&[0x6A, 0x80]), ApduClass::NotHmac);
        assert_eq!(classify_apdu(&[0x90]), ApduClass::NotHmac);
    }

    fn iface(pid: u16, usage_page: u16, usage: u16, interface: i32) -> HidIface {
        HidIface { vid: YUBICO_VID, pid, usage_page, usage, interface }
    }

    #[test]
    fn interface_selection_per_platform() {
        let list = [
            iface(0x0407, 0x01, 0x06, 0),   // 0: YubiKey 5 keyboard (OTP)
            iface(0x0407, 0xF1D0, 0x01, 1), // 1: same key, FIDO
            iface(0x0401, 0x01, 0x06, 0),   // 2: OTP-only key (FIDO off): keyboard only
            HidIface { vid: 0x046d, pid: 0xc52b, usage_page: 0x01, usage: 0x06, interface: 0 }, // 3: Logitech keyboard
            iface(0x0407, 0x01, 0x02, 2),   // 4: some other collection of the YubiKey
        ];
        // Linux: keyboard interfaces of key models only.
        assert_eq!(select_ifaces(&list, false), vec![0, 2]);
        // macOS: FIDO first; the 5's keyboard interface is never opened (it
        // would hit Input Monitoring); the OTP-only key falls back to keyboard.
        assert_eq!(select_ifaces(&list, true), vec![1, 2]);
        // Two identical keys: both FIDO interfaces, no keyboard interface.
        let two = [
            iface(0x0407, 0x01, 0x06, 0),
            iface(0x0407, 0xF1D0, 1, 1),
            iface(0x0407, 0x01, 0x06, 0),
            iface(0x0407, 0xF1D0, 1, 1),
        ];
        assert_eq!(select_ifaces(&two, true), vec![1, 3]);
        // Linux hidraw reporting usage 0: interface 0 counts as keyboard.
        assert_eq!(select_ifaces(&[iface(0x0407, 0, 0, 0), iface(0x0407, 0, 0, 1)], false), vec![0]);
        // OnlyKey on macOS: FIDO first, keyboard kept as fallback.
        let ok = [
            HidIface { vid: ONLYKEY_VID, pid: ONLYKEY_PID, usage_page: 0x01, usage: 0x06, interface: 0 },
            HidIface { vid: ONLYKEY_VID, pid: ONLYKEY_PID, usage_page: 0xF1D0, usage: 0x01, interface: 1 },
        ];
        assert_eq!(select_ifaces(&ok, true), vec![1, 0]);
    }

    #[test]
    fn pcsc_reader_filter_skips_yubikey_usb_readers() {
        assert!(!is_external_pcsc_reader("Yubico YubiKey OTP+FIDO+CCID"));
        assert!(!is_external_pcsc_reader("YUBIKEY 5C NFC"));
        assert!(is_external_pcsc_reader("ACS ACR122U PICC Interface"));
        assert!(is_external_pcsc_reader("Identiv uTrust 3700 F CL Reader"));
    }

    #[test]
    fn status_wait_mask_rejects_write_pending_and_timeout_flags() {
        let mut s = WaitState::default();
        assert_eq!(classify_status(0xc0, false, PRE_WRITE_MASK, false, false, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x80, false, PRE_WRITE_MASK, false, false, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x40, false, PRE_WRITE_MASK, false, false, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x2f, false, PRE_WRITE_MASK, false, false, &mut s), WaitStep::Continue);
        assert_eq!(classify_status(0x00, false, PRE_WRITE_MASK, false, false, &mut s), WaitStep::Done);
    }

    #[test]
    fn open_errors_get_actionable_hints() {
        let tcc = "hidapi error: hid_open_path: failed to open IOHIDDevice from mach entry: (0xE00002E2) (iokit/common) not permitted";
        let h = open_error_hint(tcc, true);
        assert!(h.starts_with(tcc));
        assert!(
            h.contains("Input Monitoring") && h.contains("Privacy & Security") && h.contains("reopen the terminal")
        );
        let ex = "hid_open_path: failed to open IOHIDDevice from mach entry: (0xE00002C5) (iokit/common) exclusive access and device already open";
        assert!(open_error_hint(ex, true).contains("exclusively"));
        assert!(open_error_hint("hid_open_path: device mach entry not found", true).contains("F5"));
        assert!(open_error_hint("Permission denied", false).contains("udev"));
        assert!(!open_error_hint(tcc, false).contains("Input Monitoring"));
    }

    #[test]
    fn feature_read_needs_report_id_plus_8() {
        let mut b = [0u8; 9];
        b[0] = 0xAA; // report id byte must never end up in the data
        b[8] = 0x40;
        assert_eq!(parse_feature_read(&b, 9).unwrap()[7], 0x40);
        assert!(parse_feature_read(&b, 8).is_err());
        assert!(parse_feature_read(&b, 0).is_err());
    }

    #[test]
    fn classify_status_saturates_idle_reads_without_overflow() {
        let mut s = WaitState::default();
        for _ in 0..300 {
            let _ = classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s);
        }
        assert_eq!(s.idle_reads, u8::MAX);
        let mut s2 = WaitState { blocking: true, idle_reads: u8::MAX };
        assert_eq!(classify_status(0x00, true, RESP_PENDING_FLAG, true, true, &mut s2), WaitStep::TouchTimedOut);
        assert_eq!(s2.idle_reads, u8::MAX);
    }

    #[test]
    fn select_ifaces_tiered_preserves_keyboard_fallback_on_macos() {
        let list = [
            iface(0x0407, 0x01, 0x06, 0),
            iface(0x0407, 0xF1D0, 0x01, 1),
            iface(0x0401, 0x01, 0x06, 0),
        ];
        assert_eq!(select_ifaces_tiered(&list, true), (vec![1, 2], vec![0]));
        assert_eq!(select_ifaces_tiered(&list, false), (vec![0, 2], vec![]));
    }

    #[test]
    fn parse_select_status_decodes_version_and_touch_level() {
        assert_eq!(
            parse_select_status(&[0x05, 0x08, 0x00, 0x03, 0x07, 0x04, 0x90, 0x00]),
            Some((5, 8, 0, 0x0407))
        );
        assert_eq!(parse_select_status(&[0x05, 0x08, 0x00, 0x03, 0x07, 0x04, 0x6A, 0x82]), None);
        assert_eq!(parse_select_status(&[0x05, 0x08, 0x00, 0x90, 0x00]), None);
    }

    #[test]
    fn no_hmac_slot_note_reports_detected_key_and_slot_states() {
        let msg = no_hmac_slot_note("YubiKey OTP+FIDO+CCID", 12345678, "USB", SlotProbe::NonHmac, SlotProbe::Empty);
        assert!(msg.contains("YubiKey OTP+FIDO+CCID [12345678] detected (USB)"));
        assert!(msg.contains("Slot 1: non-HMAC, Slot 2: empty"));
        assert!(msg.contains("ykman otp info"));
    }

    #[test]
    fn key_slot_label_distinguishes_usb_ccid_and_nfc() {
        let base = KeySlot {
            serial: 12345678,
            slot: 2,
            name: "YubiKey 5".into(),
            transport: Transport::Usb,
            touch: Some(true),
            path: String::new(),
        };
        assert_eq!(base.label(), "YubiKey 5 [12345678] - Slot 2, Press (USB)");
        let ccid = KeySlot {
            transport: Transport::Pcsc { reader: "Yubico YubiKey OTP+FIDO+CCID".into() },
            touch: None,
            ..base.clone()
        };
        assert_eq!(ccid.label(), "YubiKey 5 [12345678] - Slot 2, ? (CCID)");
        let nfc = KeySlot {
            transport: Transport::Pcsc { reader: "ACS ACR122U PICC Interface".into() },
            touch: Some(false),
            ..base
        };
        assert_eq!(nfc.label(), "YubiKey 5 [12345678] - Slot 2, Passive (NFC)");
    }

    #[test]
    fn otp_command_rejects_invalid_slots() {
        assert_eq!(OtpCommand::hmac_slot(1).unwrap(), OtpCommand::ChalHmac1);
        assert_eq!(OtpCommand::hmac_slot(2).unwrap(), OtpCommand::ChalHmac2);
        for bad in [0u8, 3, 4, 0x30, 0xff] {
            assert!(OtpCommand::hmac_slot(bad).is_err());
        }
    }

    #[test]
    fn readonly_hid_report_allowlist_blocks_all_write_and_erase_commands() {
        assert!(validate_readonly_hid_report(&[0, 0, 0, 0, 0, 0, 0, DUMMY_REPORT_WRITE]).is_ok());
        assert!(validate_readonly_hid_report(&[1, 0, 0, 0, 0, 0, 0, DUMMY_REPORT_WRITE]).is_err());
        for seq in 0u8..=8 {
            assert!(validate_readonly_hid_report(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, seq | 0x80]).is_ok());
        }
        for cmd in 0u8..=255 {
            let r = [0x20, cmd, 0x12, 0x34, 0, 0, 0, 0x89];
            let allowed = matches!(cmd, SLOT_DEVICE_SERIAL | SLOT_CHAL_HMAC1 | SLOT_CHAL_HMAC2);
            assert_eq!(validate_readonly_hid_report(&r).is_ok(), allowed, "HID cmd 0x{cmd:02x}");
        }
        assert!(validate_readonly_hid_report(&[0, SLOT_CHAL_HMAC2, 0, 0, 1, 0, 0, 0x89]).is_err());
        assert!(validate_readonly_hid_report(&[0, SLOT_CHAL_HMAC2, 0, 0, 0, 0, 0, 0x09]).is_err());
        assert!(validate_readonly_hid_report(&[0, 0, 0, 0, 0, 0, 0, 0x8a]).is_err());
    }

    #[test]
    fn readonly_apdu_allowlist_blocks_all_write_and_erase_apdus() {
        for aid in OTP_AIDS {
            let mut sel = vec![0x00, 0xA4, 0x04, 0x00, aid.len() as u8];
            sel.extend_from_slice(aid);
            assert!(validate_readonly_apdu(&sel).is_ok());
        }
        assert!(validate_readonly_apdu(&[0x00, 0x01, 0x10, 0x00, 0x06]).is_ok());
        assert!(validate_readonly_apdu(&[0x00, 0xC0, 0x00, 0x00, 0x10]).is_ok());
        for p1 in [SLOT_CHAL_HMAC1, SLOT_CHAL_HMAC2] {
            let mut apdu = vec![0x00, 0x01, p1, 0x00, 0x40];
            apdu.extend_from_slice(&[0x20; 64]);
            assert!(validate_readonly_apdu(&apdu).is_ok());
        }

        let forbidden: &[&[u8]] = &[
            &[0x00, 0x01, 0x03, 0x00, 0x00],
            &[0x00, 0x01, 0x01, 0x00, 0x00],
            &[0x00, 0x01, 0x04, 0x00, 0x00],
            &[0x00, 0x01, 0x05, 0x00, 0x00],
            &[0x00, 0x01, 0x06, 0x00, 0x00],
            &[0x00, 0x01, 0x11, 0x00, 0x00],
            &[0x00, 0x01, 0x12, 0x00, 0x00],
            &[0x00, 0x01, 0x13, 0x00, 0x00],
            &[0x00, 0x01, 0x30, 0x00, 0x00],
            &[0x00, 0x01, 0x38, 0x00, 0x06],
            &[0x80, 0x01, 0x10, 0x00, 0x06],
            &[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08],
            &[0x00, 0x01, 0x10],
        ];
        for apdu in forbidden {
            assert!(validate_readonly_apdu(apdu).is_err(), "expected APDU {apdu:02x?} to be refused");
        }
        for p1 in 0u8..=255 {
            if matches!(p1, SLOT_CHAL_HMAC1 | SLOT_CHAL_HMAC2) {
                continue;
            }
            let mut apdu = vec![0x00, 0x01, p1, 0x00, 0x40];
            apdu.extend_from_slice(&[0u8; 64]);
            assert!(validate_readonly_apdu(&apdu).is_err(), "64-byte INS=0x01 P1=0x{p1:02x} must be refused");
        }
    }

    #[test]
    fn has_usb_ccid_pid_classifies_yubikey_pids() {
        for pid in [0x0111, 0x0112, 0x0115, 0x0116, 0x0404, 0x0405, 0x0406, 0x0407] {
            assert!(has_usb_ccid_pid(pid), "0x{pid:04x}");
        }
        for pid in [0x0010, 0x0110, 0x0114, 0x0401, 0x0403, 0x0410, ONLYKEY_PID] {
            assert!(!has_usb_ccid_pid(pid), "0x{pid:04x}");
        }
    }
}
