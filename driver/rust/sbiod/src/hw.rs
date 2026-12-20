//! Device bindings of sbiod: `/dev/sep_sbio` (sep_native), spidev (spi2.0) and the gpio character device
//! (gpio0 = `39b028000.pinctrl`). ioctl numbers and struct layouts are the Linux uapi ones (`linux/spi/spidev.h`,
//! `linux/gpio.h` v2), checked against the headers with a C program on the PC (sizes 32 / 592 / 68 / 16).
//! Nothing here is used by the offline tests.
use crate::{CmdErr, RawWord, SepEvent, Sensor, Sep, StartReply};
use sep_proto::sbio_gate::{self, EvtHdr, CMD_MAX, EVT_MAX, KIND_BIO_REPLY, KIND_NOTIFY, KIND_REPLY, KIND_SPONT, OP_ENROLL_START};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

extern "C" {
    fn ioctl(fd: i32, req: u64, ...) -> i32;
}

fn ioc(fd: i32, req: u64, arg: *mut u8, what: &str) -> Result<(), String> {
    // SAFETY: `arg` points to a live buffer of the size encoded in `req` (each caller passes the uapi struct).
    let r = unsafe { ioctl(fd, req, arg) };
    if r < 0 {
        return Err(format!("{what} : {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

// --- spidev -------------------------------------------------------------------------------------------------
const SPI_IOC_MESSAGE_1: u64 = 0x4020_6b00;
const SPI_IOC_WR_MODE32: u64 = 0x4004_6b05;
const SPI_IOC_RD_MODE32: u64 = 0x8004_6b05;
const SPI_IOC_WR_BITS_PER_WORD: u64 = 0x4001_6b03;
const SPI_IOC_WR_MAX_SPEED_HZ: u64 = 0x4004_6b04;
const SPI_IOC_RD_MAX_SPEED_HZ: u64 = 0x8004_6b04;
/// SPI_MODE_1 = CPHA (mesa_transport.h `SPI_MODE_1`, DT `spi-cpha`).
const SPI_MODE_1: u32 = 1;
pub const MESA_HZ: u32 = 8_000_000;
/// Largest SPI message the run needs (patch block, up to MAX_REPLY): spidev's `bufsiz` must be at least this.
pub const NEED_BUFSIZ: usize = sbio_gate::MAX_REPLY;
const BIOSENSOR_NODE: &str = "spi@39b108000/biosensor@0";
const PINCTRL_GPIO0: &str = "39b028000.pinctrl";
pub const PWR_LINE: u32 = 196;
pub const READY_LINE: u32 = 195;

/// spidev bound to the biosensor node (driver_override = spidev). Found through sysfs, never guessed.
pub fn find_spidev() -> Result<PathBuf, String> {
    for e in fs::read_dir("/sys/bus/spi/devices").map_err(|e| format!("/sys/bus/spi/devices : {e}"))?.flatten() {
        let d = e.path();
        let node = fs::canonicalize(d.join("of_node")).unwrap_or_default();
        if !node.to_string_lossy().ends_with(BIOSENSOR_NODE) {
            continue;
        }
        let drv = fs::read_link(d.join("driver")).unwrap_or_default();
        if drv.file_name().is_none_or(|n| n != "spidev") {
            return Err(format!("{} : lié à {:?}, pas à spidev (driver_override ?)", d.display(), drv.file_name()));
        }
        let name = fs::read_dir(d.join("spidev")).map_err(|e| format!("{}/spidev : {e}", d.display()))?.flatten().next();
        return name.map(|n| Path::new("/dev").join(n.file_name())).ok_or_else(|| "spidev sans nœud".into());
    }
    Err(format!("aucun device SPI sur {BIOSENSOR_NODE} (overlay mesa_ovl chargé ?)"))
}

pub fn spidev_bufsiz() -> Result<usize, String> {
    let s = fs::read_to_string("/sys/module/spidev/parameters/bufsiz").map_err(|e| format!("bufsiz de spidev : {e}"))?;
    s.trim().parse().map_err(|e| format!("bufsiz de spidev : {e}"))
}

pub struct Spi {
    f: File,
}

impl Spi {
    pub fn open(p: &Path) -> Result<Self, String> {
        let f = OpenOptions::new().read(true).write(true).open(p).map_err(|e| format!("{} : {e}", p.display()))?;
        let fd = f.as_raw_fd();
        let mut mode = SPI_MODE_1;
        ioc(fd, SPI_IOC_WR_MODE32, (&raw mut mode).cast(), "SPI mode")?;
        let mut bits = 8u8;
        ioc(fd, SPI_IOC_WR_BITS_PER_WORD, &raw mut bits, "SPI bits")?;
        let mut hz = MESA_HZ;
        ioc(fd, SPI_IOC_WR_MAX_SPEED_HZ, (&raw mut hz).cast(), "SPI vitesse")?;
        let (mut m2, mut hz2) = (0u32, 0u32);
        ioc(fd, SPI_IOC_RD_MODE32, (&raw mut m2).cast(), "SPI mode (relu)")?;
        ioc(fd, SPI_IOC_RD_MAX_SPEED_HZ, (&raw mut hz2).cast(), "SPI vitesse (relue)")?;
        if m2 & 3 != SPI_MODE_1 || hz2 != MESA_HZ {
            return Err(format!("SPI relu : mode {m2:#x}, {hz2} Hz (mode 1, 8 MHz attendus)"));
        }
        Ok(Spi { f })
    }

    /// One SPI_IOC_MESSAGE(1): one message, one transfer (CS held over the whole transfer).
    pub fn xfer(&mut self, tx: &[u8], rx: bool) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; if rx { tx.len() } else { 0 }];
        let len = u32::try_from(tx.len()).map_err(|_| "transfert trop long")?;
        // struct spi_ioc_transfer (32 o) : tx_buf u64, rx_buf u64, len u32, speed_hz u32, delay_usecs u16,
        // bits_per_word u8, cs_change u8, tx_nbits u8, rx_nbits u8, word_delay_usecs u8, pad u8.
        let mut t = [0u8; 32];
        t[0..8].copy_from_slice(&(tx.as_ptr() as u64).to_le_bytes());
        t[8..16].copy_from_slice(&(if rx { out.as_mut_ptr() as u64 } else { 0 }).to_le_bytes());
        t[16..20].copy_from_slice(&len.to_le_bytes());
        t[20..24].copy_from_slice(&MESA_HZ.to_le_bytes());
        t[26] = 8;
        ioc(self.f.as_raw_fd(), SPI_IOC_MESSAGE_1, t.as_mut_ptr(), "SPI_IOC_MESSAGE")?;
        Ok(out)
    }
}

// --- gpio cdev v2 ---------------------------------------------------------------------------------------------
const GPIO_GET_CHIPINFO_IOCTL: u64 = 0x8044_b401;
const GPIO_V2_GET_LINE_IOCTL: u64 = 0xc250_b407;
const GPIO_V2_LINE_GET_VALUES_IOCTL: u64 = 0xc010_b40e;
const GPIO_V2_LINE_SET_VALUES_IOCTL: u64 = 0xc010_b40f;
const GPIO_V2_LINE_FLAG_INPUT: u64 = 1 << 2;
const GPIO_V2_LINE_FLAG_OUTPUT: u64 = 1 << 3;
const GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES: u32 = 2;

/// gpiochip of gpio0: the chip directly under `39b028000.pinctrl` (not its gpiolib_shared proxies), checked by label.
pub fn find_gpio0() -> Result<PathBuf, String> {
    for e in fs::read_dir("/sys/bus/gpio/devices").map_err(|e| format!("/sys/bus/gpio/devices : {e}"))?.flatten() {
        let real = fs::canonicalize(e.path()).unwrap_or_default();
        if real.parent().and_then(Path::file_name).is_some_and(|n| n == PINCTRL_GPIO0) {
            return Ok(Path::new("/dev").join(e.file_name()));
        }
    }
    Err(format!("aucun gpiochip sous {PINCTRL_GPIO0}"))
}

pub struct Line {
    fd: OwnedFd,
}

impl Line {
    /// Requests one line of `chip` (label and line count checked), as output with `initial` or as input.
    pub fn request(chip: &Path, line: u32, output: Option<bool>) -> Result<Self, String> {
        let f = File::open(chip).map_err(|e| format!("{} : {e}", chip.display()))?;
        let mut info = [0u8; 68];
        ioc(f.as_raw_fd(), GPIO_GET_CHIPINFO_IOCTL, info.as_mut_ptr(), "GPIO chipinfo")?;
        let label = String::from_utf8_lossy(&info[32..64]).trim_end_matches('\0').to_string();
        let lines = u32::from_le_bytes([info[64], info[65], info[66], info[67]]);
        if label != PINCTRL_GPIO0 || line >= lines {
            return Err(format!("{} : label {label:?}, {lines} lignes ({PINCTRL_GPIO0}, > {line} attendus)", chip.display()));
        }
        // struct gpio_v2_line_request (592 o) : offsets[64] u32 @0, consumer[32] @256, config @288 (flags u64,
        // num_attrs u32, padding, attrs[10] @+32 de 24 o : id u32, pad u32, values u64, mask u64), num_lines @560,
        // event_buffer_size @564, padding, fd @588.
        let mut r = [0u8; 592];
        r[0..4].copy_from_slice(&line.to_le_bytes());
        r[256..256 + 5].copy_from_slice(b"sbiod");
        let flags = if output.is_some() { GPIO_V2_LINE_FLAG_OUTPUT } else { GPIO_V2_LINE_FLAG_INPUT };
        r[288..296].copy_from_slice(&flags.to_le_bytes());
        if let Some(v) = output {
            r[296..300].copy_from_slice(&1u32.to_le_bytes());
            let a = 288 + 32;
            r[a..a + 4].copy_from_slice(&GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES.to_le_bytes());
            r[a + 8..a + 16].copy_from_slice(&u64::from(v).to_le_bytes());
            r[a + 16..a + 24].copy_from_slice(&1u64.to_le_bytes());
        }
        r[560..564].copy_from_slice(&1u32.to_le_bytes());
        ioc(f.as_raw_fd(), GPIO_V2_GET_LINE_IOCTL, r.as_mut_ptr(), &format!("GPIO ligne {line}"))?;
        let fd = i32::from_le_bytes([r[588], r[589], r[590], r[591]]);
        if fd < 0 {
            return Err(format!("GPIO ligne {line} : fd {fd}"));
        }
        // SAFETY: `fd` is the line file descriptor just returned by the kernel, owned by nobody else.
        Ok(Line { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    pub fn set(&self, v: bool) -> Result<(), String> {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&u64::from(v).to_le_bytes());
        b[8..16].copy_from_slice(&1u64.to_le_bytes());
        ioc(self.fd.as_raw_fd(), GPIO_V2_LINE_SET_VALUES_IOCTL, b.as_mut_ptr(), "GPIO écriture")
    }

    pub fn get(&self) -> Result<bool, String> {
        let mut b = [0u8; 16];
        b[8..16].copy_from_slice(&1u64.to_le_bytes());
        ioc(self.fd.as_raw_fd(), GPIO_V2_LINE_GET_VALUES_IOCTL, b.as_mut_ptr(), "GPIO lecture")?;
        Ok(b[0] & 1 != 0)
    }
}

/// Power sequence of mesa_transport.h: low 40 ms, high, 60 ms. Off: low, 20 ms.
pub const PWR_PRE_MS: u64 = 40;
pub const PWR_ON_MS: u64 = 60;
pub const PWR_OFF_MS: u64 = 20;

/// `pwr` = the power line held by the caller's power-off guard (borrowed: the guard still powers off in every path).
pub struct HwSensor<'a> {
    pub spi: Spi,
    pub ready: Option<Line>,
    pub pwr: &'a Line,
    t0: Instant,
}

impl<'a> HwSensor<'a> {
    pub fn new(spi: Spi, ready: Option<Line>, pwr: &'a Line) -> Self {
        HwSensor { spi, ready, pwr, t0: Instant::now() }
    }
}

impl Sensor for HwSensor<'_> {
    fn xfer(&mut self, tx: &[u8], rx: bool) -> Result<Vec<u8>, String> {
        self.spi.xfer(tx, rx)
    }
    fn power(&mut self, on: bool) -> Result<(), String> {
        self.pwr.set(on)
    }
    fn ready(&mut self) -> Option<bool> {
        self.ready.as_ref().and_then(|l| l.get().ok())
    }
    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    fn now_ms(&mut self) -> u64 {
        self.t0.elapsed().as_millis() as u64
    }
}

/// `/dev/sep_sbio`: one command record per write (the kernel blocks until the reply is complete), then events
/// are read until the reply; notifications (TAG 0x01-0x04) are logged and skipped.
/// E-ENROLL-START: during the listening a thread does the blocking reads and hands each event record over a channel
/// (`listen` waits on it with a timeout). It is started after the 0x03 answer, when no command can be in flight anymore.
pub struct SepDev<'a> {
    pub f: File,
    pub log: &'a mut dyn FnMut(&str),
    pub rx: Option<Receiver<Result<Vec<u8>, String>>>,
    /// mk27: where the HRLB record of the post-verdict 0x70 is written (must not exist yet).
    pub biolockout_out: Option<PathBuf>,
    /// mk28: HRLB records written so far by THIS run (the 2nd and later replace the file atomically).
    pub biolockout_written: u32,
    /// mk28: lockState word of the last TAG 0x01 notification for uid 0x1f5.
    pub lock501: Option<u16>,
}

fn raw(h: &EvtHdr, p: &[u8]) -> RawWord {
    RawWord { tag: h.tag, ty: h.ty, param: h.param, data: h.data, b8: p.to_vec() }
}

impl SepDev<'_> {
    fn read_evt(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        // mk30 : once the reader thread runs (`listen`), every event comes through its channel (a direct read would
        // race with the thread for the same records).
        if let Some(rx) = self.rx.as_ref() {
            return match rx.recv() {
                Ok(Ok(rec)) if rec.len() <= buf.len() => {
                    buf[..rec.len()].copy_from_slice(&rec);
                    Ok(rec.len())
                }
                Ok(Ok(rec)) => Err(format!("événement de {} o > tampon de {} o", rec.len(), buf.len())),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("fil de lecture terminé (sep_native Halted ?, voir dmesg)".into()),
            };
        }
        loop {
            match self.f.read(buf) {
                Ok(k) => return Ok(k),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read : {e} (EIO = sep_native Halted, voir dmesg)")),
            }
        }
    }
}

impl Sep for SepDev<'_> {
    fn bio_start(&mut self, payload: &[u8]) -> Result<StartReply, String> {
        let mut rec = vec![0u8; CMD_MAX];
        let n = sbio_gate::encode_cmd(OP_ENROLL_START, payload, &mut rec).map_err(|e| e.to_string())?;
        match self.f.write_all(&rec[..n]) {
            Ok(()) => {}
            // ETIMEDOUT = the kernel saw no word in 6 s and went on listening (no Halted).
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Ok(StartReply::Silence),
            Err(e) => return Err(format!("write 0x03 : {e} (EIO/EINVAL = sep_native Halted, voir dmesg)")),
        }
        let mut buf = vec![0u8; EVT_MAX];
        loop {
            let k = self.read_evt(&mut buf)?;
            let (h, p) = EvtHdr::decode(&buf[..k]).map_err(|e| format!("événement illisible : {e}"))?;
            match h.kind {
                KIND_NOTIFY => (self.log)(&format!(
                    "SEP notification TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x}",
                    h.tag, h.ty, h.param, h.data
                )),
                KIND_BIO_REPLY => return Ok(StartReply::Answer(raw(&h, p))),
                _ => return Err(format!("événement inattendu kind {} TYPE {:#04x} (réponse brute au 0x03 attendue)", h.kind, h.ty)),
            }
        }
    }

    fn listen(&mut self, ms: u64) -> Result<Option<SepEvent>, String> {
        if self.rx.is_none() {
            let mut f = self.f.try_clone().map_err(|e| format!("écoute : dup de /dev/sep_sbio : {e}"))?;
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; EVT_MAX];
                loop {
                    let r = match f.read(&mut buf) {
                        Ok(k) => Ok(buf[..k].to_vec()),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => Err(format!("read : {e} (EIO = sep_native Halted, voir dmesg)")),
                    };
                    let end = r.is_err();
                    if tx.send(r).is_err() || end {
                        return;
                    }
                }
            });
            self.rx = Some(rx);
        }
        let Some(rx) = self.rx.as_ref() else { return Ok(None) };
        let rec = match rx.recv_timeout(Duration::from_millis(ms)) {
            Ok(Ok(rec)) => rec,
            Ok(Err(e)) => return Ok(Some(SepEvent::Halted(e))),
            Err(RecvTimeoutError::Timeout) => return Ok(None),
            Err(RecvTimeoutError::Disconnected) => return Ok(Some(SepEvent::Halted("fil de lecture terminé".into()))),
        };
        let (h, p) = EvtHdr::decode(&rec).map_err(|e| format!("événement illisible : {e}"))?;
        if h.kind == KIND_NOTIFY && h.tag == 0x01 && h.data == crate::MATCH_UID {
            self.lock501 = Some(u16::from(h.param) << 8 | u16::from(h.ty));
        }
        Ok(Some(match h.kind {
            KIND_NOTIFY => SepEvent::Notify(raw(&h, p)),
            KIND_SPONT => SepEvent::Spont(raw(&h, p)),
            k => SepEvent::Halted(format!("événement inattendu kind {k} pendant l'écoute")),
        }))
    }

    fn keep_biolockout(&mut self, rec: &[u8]) -> Result<String, String> {
        let p = self.biolockout_out.as_ref().ok_or("aucun fichier de sortie (--biolockout-out absent)")?;
        if self.biolockout_written == 0 {
            // create_new: never overwrites a file this run did not write; durable before the line is logged.
            let mut f = OpenOptions::new().write(true).create_new(true).open(p).map_err(|e| format!("{} : {e}", p.display()))?;
            f.write_all(rec).and_then(|()| f.sync_all()).map_err(|e| format!("{} : {e}", p.display()))?;
        } else {
            // mk28: one 0x70 per pass. The LATEST record replaces the one this run wrote for the previous pass:
            // temp file + fsync + rename + fsync of the directory, so the file is always one complete record.
            let tmp = p.with_extension("bin.tmp");
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("{} : {e}", tmp.display()))?;
            f.write_all(rec).and_then(|()| f.sync_all()).map_err(|e| format!("{} : {e}", tmp.display()))?;
            fs::rename(&tmp, p).map_err(|e| format!("{} → {} : {e}", tmp.display(), p.display()))?;
            if let Some(d) = p.parent() {
                File::open(d).and_then(|d| d.sync_all()).map_err(|e| format!("fsync {} : {e}", d.display()))?;
            }
        }
        self.biolockout_written += 1;
        Ok(format!("{} (enregistrement n°{} de ce run{})", p.display(), self.biolockout_written, if self.biolockout_written > 1 { ", remplace le précédent" } else { "" }))
    }

    fn last_lock(&self) -> Option<u16> {
        self.lock501
    }

    fn cmd(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.cmd_x(op, payload).map_err(|e| match e {
            CmdErr::NotSent(e) | CmdErr::Fatal(e) => e,
        })
    }

    fn cmd_x(&mut self, op: u8, payload: &[u8]) -> Result<Vec<u8>, CmdErr> {
        let mut rec = vec![0u8; CMD_MAX];
        let n = sbio_gate::encode_cmd(op, payload, &mut rec).map_err(|e| CmdErr::Fatal(e.to_string()))?;
        // One write() per record (write_all would retry EAGAIN-like kinds; a short write is impossible: the kernel
        // takes the whole record or fails).
        match self.f.write(&rec[..n]) {
            Ok(k) if k == n => {}
            Ok(k) => return Err(CmdErr::Fatal(format!("write : {k} o écrits sur {n}"))),
            // mk28: EPERM = pass refused by the gate, EAGAIN = no TAG 0x03 for the 0x21. Nothing sent, no Halted.
            Err(e) if matches!(e.raw_os_error(), Some(1) | Some(11)) => {
                return Err(CmdErr::NotSent(format!("write : {e} (refus de la porte noyau, rien envoyé, pas de Halted ; voir dmesg)")))
            }
            Err(e) => return Err(CmdErr::Fatal(format!("write : {e} (EIO/EINVAL = sep_native Halted, voir dmesg)"))),
        }
        let mut buf = vec![0u8; EVT_MAX];
        loop {
            let k = self.read_evt(&mut buf).map_err(CmdErr::Fatal)?;
            let (h, p) = EvtHdr::decode(&buf[..k]).map_err(|e| CmdErr::Fatal(format!("événement illisible : {e}")))?;
            match h.kind {
                KIND_NOTIFY => {
                    if h.tag == 0x01 && h.data == crate::MATCH_UID {
                        self.lock501 = Some(u16::from(h.param) << 8 | u16::from(h.ty));
                    }
                    (self.log)(&format!(
                        "SEP notification TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x}",
                        h.tag, h.ty, h.param, h.data
                    ))
                }
                KIND_REPLY if h.ty == op => {
                    (self.log)(&format!("SEP< mot final TAG {:#04x} TYPE {:#04x} DATA {:#010x}", h.tag, h.ty, h.data));
                    return Ok(p.to_vec());
                }
                _ => return Err(CmdErr::Fatal(format!("événement inattendu kind {} TYPE {:#04x}", h.kind, h.ty))),
            }
        }
    }
}
