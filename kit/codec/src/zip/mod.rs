// SPDX-License-Identifier: MIT
//! ZIP archives, written by kernoid's own writer (PKWARE's APPNOTE 6.3.10): entries stored or deflated
//! ([`deflate`] – this crate's, RFC 1951), names in UTF-8 (bit 11), ZIP64 where sizes, offsets or the count need it.
//!
//! - An entry given whole ([`ZipWriter::add`]) has its sizes and CRC in the local header; it is stored when deflating
//!   would not make it smaller.
//! - An entry read from a stream ([`ZipWriter::add_from`]) is deflated as it is read, with a data descriptor after it
//!   (bit 3). Its size is not known beforehand, so its local header always carries the ZIP64 extra field and its
//!   descriptor 8-byte sizes (APPNOTE 4.3.9.2) – archives of any size are written without seeking.
//! - The central directory takes ZIP64 extra fields only for values that do not fit, and the archive the ZIP64 end
//!   records only when the central directory needs them – or always, with [`ZipWriter::force_zip64`].

pub mod crc32;
pub mod read;

use crate::deflate;

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
};

use jiff::{Timestamp, tz::TimeZone};

use crc32::Crc32;
use deflate::Deflater;

const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;
const END: u32 = 0x0605_4b50;
const END64: u32 = 0x0606_4b50;
const LOCATOR64: u32 = 0x0706_4b50;
const ZIP64_EXTRA: u16 = 0x0001;
const MAX32: u64 = 0xFFFF_FFFF;
const MAX16: u64 = 0xFFFF;

/// Bit 3: sizes and CRC in a data descriptor after the data. Bit 11: name in UTF-8.
const FLAG_DESCRIPTOR: u16 = 1 << 3;
const FLAG_UTF8: u16 = 1 << 11;
const STORED: u16 = 0;
const DEFLATED: u16 = 8;
/// "Version needed to extract": 2.0 for deflate, 4.5 for ZIP64. "Made by": 4.5 on Unix (3), for the permissions.
const VERSION_DEFLATE: u16 = 20;
const VERSION_ZIP64: u16 = 45;
const MADE_BY: u16 = (3 << 8) | 45;

/// A writer that counts what passes through it.
struct Counting<W> {
    inner: W,
    count: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.count += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// An entry whose bytes arrive in pieces.
struct Open {
    name: String,
    offset: u64,
    /// Where its compressed bytes begin.
    data: u64,
    crc: Crc32,
    size: u64,
    deflater: Deflater<Vec<u8>>,
}

#[derive(Debug)]
struct Central {
    name: String,
    flags: u16,
    method: u16,
    version: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    offset: u64,
}

/// A ZIP archive written to `W` entry by entry; [`finish`](ZipWriter::finish) writes the central directory.
pub struct ZipWriter<W: Write> {
    out: Counting<W>,
    /// The entry being written in pieces.
    open: Option<Open>,
    entries: Vec<Central>,
    names: BTreeSet<String>,
    time: u16,
    date: u16,
    force_zip64: bool,
}

impl<W: Write> std::fmt::Debug for ZipWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipWriter").field("entries", &self.entries.len()).finish_non_exhaustive()
    }
}

/// Date and time in MS-DOS form (UTC), as ZIP keeps them – years 1980 to 2107.
fn dos_time(at: Timestamp) -> (u16, u16) {
    let civil = TimeZone::UTC.to_datetime(at);
    let year = civil.year().clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((civil.month() as u16) << 5) | civil.day() as u16;
    let time = ((civil.hour() as u16) << 11) | ((civil.minute() as u16) << 5) | (civil.second() as u16 / 2);
    (time, date)
}

/// Whether `name` is a relative path of non-empty parts, without `.`, `..` or backslashes.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= usize::from(u16::MAX)
        && !name.starts_with('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

impl<W: Write> ZipWriter<W> {
    /// A new archive whose entries all carry the time `modified`.
    pub fn new(out: W, modified: Timestamp) -> Self {
        let (time, date) = dos_time(modified);
        ZipWriter {
            out: Counting { inner: out, count: 0 },
            open: None,
            entries: Vec::new(),
            names: BTreeSet::new(),
            time,
            date,
            force_zip64: false,
        }
    }

    /// Writes every central directory entry and the end of the archive in ZIP64 form, whatever their values.
    pub fn force_zip64(mut self) -> Self {
        self.force_zip64 = true;
        self
    }

    fn claim(&mut self, name: &str) -> io::Result<()> {
        if self.open.is_some() {
            return Err(io::Error::other("an entry is still being written"));
        }
        if !valid_name(name) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a relative path: {name:?}")));
        }
        if !self.names.insert(name.to_owned()) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("two entries named {name:?}")));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn local_header(
        &mut self,
        name: &str,
        version: u16,
        flags: u16,
        method: u16,
        crc: u32,
        sizes: (u32, u32),
        extra: &[u8],
    ) -> io::Result<()> {
        let mut header = Vec::with_capacity(30 + name.len() + extra.len());
        header.extend_from_slice(&LOCAL.to_le_bytes());
        header.extend_from_slice(&version.to_le_bytes());
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&method.to_le_bytes());
        header.extend_from_slice(&self.time.to_le_bytes());
        header.extend_from_slice(&self.date.to_le_bytes());
        header.extend_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(&sizes.0.to_le_bytes());
        header.extend_from_slice(&sizes.1.to_le_bytes());
        header.extend_from_slice(&(name.len() as u16).to_le_bytes());
        header.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        header.extend_from_slice(name.as_bytes());
        header.extend_from_slice(extra);
        self.out.write_all(&header)
    }

    /// One entry given whole: deflated, or stored if that is not larger.
    pub fn add(&mut self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.claim(name)?;
        let offset = self.out.count;
        let crc = crc32::crc32(bytes);
        let deflated = deflate::deflate(bytes);
        let (method, data) = if deflated.len() < bytes.len() { (DEFLATED, &deflated[..]) } else { (STORED, bytes) };
        let (size, compressed) = (bytes.len() as u64, data.len() as u64);
        let zip64 = size >= MAX32 || compressed >= MAX32;
        let version = if zip64 { VERSION_ZIP64 } else { VERSION_DEFLATE };
        let (sizes, extra) = if zip64 {
            let mut extra = Vec::with_capacity(20);
            extra.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
            extra.extend_from_slice(&16u16.to_le_bytes());
            extra.extend_from_slice(&size.to_le_bytes());
            extra.extend_from_slice(&compressed.to_le_bytes());
            ((MAX32 as u32, MAX32 as u32), extra)
        } else {
            ((compressed as u32, size as u32), Vec::new())
        };
        self.local_header(name, version, FLAG_UTF8, method, crc, sizes, &extra)?;
        self.out.write_all(data)?;
        self.entries.push(Central {
            name: name.to_owned(),
            flags: FLAG_UTF8,
            method,
            version,
            crc,
            compressed,
            size,
            offset,
        });
        Ok(())
    }

    /// One entry read from `reader` to its end, deflated as it is read, of any size. Returns its size.
    pub fn add_from(&mut self, name: &str, reader: &mut dyn Read) -> io::Result<u64> {
        self.add_from_with(name, reader, |_| {})
    }

    /// Like [`add_from`](Self::add_from), and shows every piece read to `seen` (to hash it, say).
    pub fn add_from_with(&mut self, name: &str, reader: &mut dyn Read, mut seen: impl FnMut(&[u8])) -> io::Result<u64> {
        self.start(name)?;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            seen(&buffer[..read]);
            self.push(&buffer[..read])?;
        }
        self.end()
    }

    /// Starts an entry whose bytes follow with [`push`](Self::push), until [`end`](Self::end) – for content that
    /// arrives in pieces. One entry at a time.
    pub fn start(&mut self, name: &str) -> io::Result<()> {
        self.claim(name)?;
        let offset = self.out.count;
        let mut extra = Vec::with_capacity(20);
        extra.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&[0u8; 16]);
        let flags = FLAG_UTF8 | FLAG_DESCRIPTOR;
        self.local_header(name, VERSION_ZIP64, flags, DEFLATED, 0, (MAX32 as u32, MAX32 as u32), &extra)?;
        self.open = Some(Open {
            name: name.to_owned(),
            offset,
            data: self.out.count,
            crc: Crc32::default(),
            size: 0,
            deflater: Deflater::new(Vec::new()),
        });
        Ok(())
    }

    /// More bytes of the entry started.
    pub fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        let open = self.open.as_mut().ok_or_else(|| io::Error::other("no entry was started"))?;
        open.crc.update(bytes);
        open.size += bytes.len() as u64;
        open.deflater.write_all(bytes)?;
        self.out.write_all(&open.deflater.take())
    }

    /// Ends the entry started; its size.
    pub fn end(&mut self) -> io::Result<u64> {
        let open = self.open.take().ok_or_else(|| io::Error::other("no entry was started"))?;
        self.out.write_all(&open.deflater.finish()?)?;
        let compressed = self.out.count - open.data;
        let crc = open.crc.value();
        let mut descriptor = Vec::with_capacity(24);
        descriptor.extend_from_slice(&DESCRIPTOR.to_le_bytes());
        descriptor.extend_from_slice(&crc.to_le_bytes());
        descriptor.extend_from_slice(&compressed.to_le_bytes());
        descriptor.extend_from_slice(&open.size.to_le_bytes());
        self.out.write_all(&descriptor)?;
        self.entries.push(Central {
            name: open.name,
            flags: FLAG_UTF8 | FLAG_DESCRIPTOR,
            method: DEFLATED,
            version: VERSION_ZIP64,
            crc,
            compressed,
            size: open.size,
            offset: open.offset,
        });
        Ok(open.size)
    }

    /// Writes the central directory and the end of the archive; gives the writer back.
    pub fn finish(mut self) -> io::Result<W> {
        if self.open.is_some() {
            return Err(io::Error::other("an entry is still being written"));
        }
        let start = self.out.count;
        let mut directory = Vec::new();
        for entry in &self.entries {
            let mut extra = Vec::new();
            let force = self.force_zip64;
            let size = if force || entry.size >= MAX32 {
                extra.extend_from_slice(&entry.size.to_le_bytes());
                MAX32 as u32
            } else {
                entry.size as u32
            };
            let compressed = if force || entry.compressed >= MAX32 {
                extra.extend_from_slice(&entry.compressed.to_le_bytes());
                MAX32 as u32
            } else {
                entry.compressed as u32
            };
            let offset = if force || entry.offset >= MAX32 {
                extra.extend_from_slice(&entry.offset.to_le_bytes());
                MAX32 as u32
            } else {
                entry.offset as u32
            };
            let extra = if extra.is_empty() {
                extra
            } else {
                let mut field = Vec::with_capacity(4 + extra.len());
                field.extend_from_slice(&ZIP64_EXTRA.to_le_bytes());
                field.extend_from_slice(&(extra.len() as u16).to_le_bytes());
                field.extend_from_slice(&extra);
                field
            };
            let version = if extra.is_empty() { entry.version } else { VERSION_ZIP64 };
            directory.extend_from_slice(&CENTRAL.to_le_bytes());
            directory.extend_from_slice(&MADE_BY.to_le_bytes());
            directory.extend_from_slice(&version.to_le_bytes());
            directory.extend_from_slice(&entry.flags.to_le_bytes());
            directory.extend_from_slice(&entry.method.to_le_bytes());
            directory.extend_from_slice(&self.time.to_le_bytes());
            directory.extend_from_slice(&self.date.to_le_bytes());
            directory.extend_from_slice(&entry.crc.to_le_bytes());
            directory.extend_from_slice(&compressed.to_le_bytes());
            directory.extend_from_slice(&size.to_le_bytes());
            directory.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            directory.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes()); // comment
            directory.extend_from_slice(&0u16.to_le_bytes()); // disk
            directory.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
            directory.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes()); // a regular file, rw-r--r--
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(entry.name.as_bytes());
            directory.extend_from_slice(&extra);
            if directory.len() >= 1 << 20 {
                self.out.write_all(&directory)?;
                directory.clear();
            }
        }
        self.out.write_all(&directory)?;
        let end = self.out.count;
        let count = self.entries.len() as u64;
        let length = end - start;
        let zip64 = self.force_zip64 || count >= MAX16 || start >= MAX32 || length >= MAX32;
        let mut tail = Vec::new();
        if zip64 {
            tail.extend_from_slice(&END64.to_le_bytes());
            tail.extend_from_slice(&44u64.to_le_bytes());
            tail.extend_from_slice(&MADE_BY.to_le_bytes());
            tail.extend_from_slice(&VERSION_ZIP64.to_le_bytes());
            tail.extend_from_slice(&0u32.to_le_bytes());
            tail.extend_from_slice(&0u32.to_le_bytes());
            tail.extend_from_slice(&count.to_le_bytes());
            tail.extend_from_slice(&count.to_le_bytes());
            tail.extend_from_slice(&length.to_le_bytes());
            tail.extend_from_slice(&start.to_le_bytes());
            tail.extend_from_slice(&LOCATOR64.to_le_bytes());
            tail.extend_from_slice(&0u32.to_le_bytes());
            tail.extend_from_slice(&end.to_le_bytes());
            tail.extend_from_slice(&1u32.to_le_bytes());
        }
        let small = |value: u64, max: u64| if zip64 { max } else { value };
        tail.extend_from_slice(&END.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&(small(count, MAX16) as u16).to_le_bytes());
        tail.extend_from_slice(&(small(count, MAX16) as u16).to_le_bytes());
        tail.extend_from_slice(&(small(length, MAX32) as u32).to_le_bytes());
        tail.extend_from_slice(&(small(start, MAX32) as u32).to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        self.out.write_all(&tail)?;
        self.out.flush()?;
        Ok(self.out.inner)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn at() -> Timestamp {
        "2026-12-19T10:20:30Z".parse().unwrap()
    }

    fn archive(force: bool) -> Vec<u8> {
        let mut zip = ZipWriter::new(Vec::new(), at());
        if force {
            zip = zip.force_zip64();
        }
        zip.add("manifest.json", b"{\"type\":\"kernoid-export\"}").unwrap();
        zip.add("identity/account.json", "{\"name\":\"Anna Müller\"}".repeat(100).as_bytes()).unwrap();
        zip.add("files/leer.txt", b"").unwrap();
        let mail = "From a@b\nSubject: Grüße\n\nHallo.\n".repeat(5000);
        zip.add_from("mail/Posteingang.mbox", &mut mail.as_bytes()).unwrap();
        zip.add_from("files/zufall.bin", &mut &[7u8, 1, 200, 3][..]).unwrap();
        zip.finish().unwrap()
    }

    #[test]
    fn names_are_checked() {
        let mut zip = ZipWriter::new(Vec::new(), at());
        for bad in ["", "/etc/passwd", "a/../b", "a//b", "a\\b", "./a"] {
            assert!(zip.add(bad, b"").is_err(), "{bad:?}");
        }
        zip.add("a", b"").unwrap();
        assert!(zip.add("a", b"").is_err());
    }

    #[test]
    fn dos_times() {
        assert_eq!(dos_time(at()), ((10 << 11) | (20 << 5) | 15, (46 << 9) | (12 << 5) | 19));
        assert_eq!(dos_time("1970-01-01T00:00:00Z".parse().unwrap()).1, (1 << 5) | 1);
    }

    fn which(program: &str) -> Option<std::path::PathBuf> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path).map(|dir| dir.join(program)).find(|candidate| candidate.is_file())
    }

    fn temporary(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kernoid-codec-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("archive.zip");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    const PYTHON_CHECK: &str = r#"
import sys, zipfile, hashlib
with zipfile.ZipFile(sys.argv[1]) as z:
    assert z.testzip() is None
    for info in z.infolist():
        data = z.read(info)
        print(info.filename, len(data), hashlib.sha256(data).hexdigest(), info.date_time)
"#;

    fn python_lists(path: &Path) -> Option<String> {
        let python = which("python3")?;
        let output = std::process::Command::new(python).args(["-I", "-c", PYTHON_CHECK]).arg(path).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        Some(String::from_utf8(output.stdout).unwrap())
    }

    fn expected_listing() -> String {
        use sha2::{Digest, Sha256};
        let mail = "From a@b\nSubject: Grüße\n\nHallo.\n".repeat(5000);
        let account = "{\"name\":\"Anna Müller\"}".repeat(100);
        let entries: [(&str, &[u8]); 5] = [
            ("manifest.json", b"{\"type\":\"kernoid-export\"}"),
            ("identity/account.json", account.as_bytes()),
            ("files/leer.txt", b""),
            ("mail/Posteingang.mbox", mail.as_bytes()),
            ("files/zufall.bin", &[7, 1, 200, 3]),
        ];
        entries
            .iter()
            .map(|(name, data)| {
                format!(
                    "{name} {} {} (2026, 12, 19, 10, 20, 30)\n",
                    data.len(),
                    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect::<String>()
                )
            })
            .collect()
    }

    #[test]
    fn python_reads_the_archives() {
        for force in [false, true] {
            let path = temporary(&format!("python-{force}"), &archive(force));
            if let Some(listing) = python_lists(&path) {
                assert_eq!(listing, expected_listing(), "force_zip64 {force}");
            }
        }
    }

    #[test]
    fn info_zip_reads_the_archives() {
        let Some(unzip) = which("unzip") else { return };
        for force in [false, true] {
            let path = temporary(&format!("unzip-{force}"), &archive(force));
            let output = std::process::Command::new(&unzip).arg("-t").arg(&path).output().unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "force_zip64 {force}: {text}");
            assert!(text.contains("No errors detected"), "{text}");
        }
    }

    /// An archive with an entry above 4 GiB: ZIP64 for real. Slow – run with `--ignored`.
    #[test]
    #[ignore]
    fn zip64_above_four_gibibytes() {
        struct Zeros(u64);
        impl Read for Zeros {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let n = (buffer.len() as u64).min(self.0) as usize;
                buffer[..n].fill(0);
                self.0 -= n as u64;
                Ok(n)
            }
        }
        let size = (1u64 << 32) + 12_345;
        let dir = std::env::temp_dir().join(format!("kernoid-codec-{}-large", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("large.zip");
        let file = io::BufWriter::new(std::fs::File::create(&path).unwrap());
        let mut zip = ZipWriter::new(file, at());
        zip.add("small.txt", b"before").unwrap();
        assert_eq!(zip.add_from("zeros.bin", &mut Zeros(size)).unwrap(), size);
        zip.add("after.txt", b"after").unwrap();
        zip.finish().unwrap();
        if let Some(python) = which("python3") {
            let check = "import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1])\nassert z.testzip() is None\nprint(z.getinfo('zeros.bin').file_size, z.read('after.txt'))";
            let output = std::process::Command::new(python).args(["-I", "-c", check]).arg(&path).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), format!("{size} b'after'"));
        }
        if let Some(unzip) = which("unzip") {
            let output = std::process::Command::new(unzip).arg("-t").arg(&path).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        }
        std::fs::remove_file(&path).unwrap();
    }
}
