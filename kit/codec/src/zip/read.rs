// SPDX-License-Identifier: MIT
//! Reading a ZIP archive whole from memory (PKWARE's APPNOTE 6.3.10), to check one – an export against its manifest
//! (kernoid-privacy's `archive::verify`). It takes what [`ZipWriter`](super::ZipWriter) writes and what is like it: entries
//! stored or deflated, ZIP64, data descriptors; no encryption, no archives in parts. Every entry's CRC-32 and size are
//! checked; an entry may not inflate to more than its central directory says.

use crate::deflate::inflate_at_most;

use super::{CENTRAL, crc32::crc32};

use super::{END, END64, LOCAL as LOCAL_HEADER, LOCATOR64};

/// One entry: its name and its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub content: Vec<u8>,
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, String> {
    let b = bytes.get(at..at + 2).ok_or("the archive is cut short")?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    let b = bytes.get(at..at + 4).ok_or("the archive is cut short")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, String> {
    let b = bytes.get(at..at + 8).ok_or("the archive is cut short")?;
    Ok(u64::from_le_bytes(b.try_into().map_err(|_| "the archive is cut short")?))
}

fn index(value: u64) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| "too large for this machine".to_string())
}

/// A place in the archive, or a length in it: never beyond its end, so that a header's fields after it can be reached
/// by adding.
fn within(archive: &[u8], value: u64) -> Result<usize, String> {
    Ok(index(value).ok().filter(|value| *value <= archive.len()).ok_or("the archive is cut short")?)
}

/// The entries of `archive`, in the order of its central directory.
pub fn entries(archive: &[u8]) -> Result<Vec<Entry>, String> {
    // The end record: 22 bytes and a comment of at most 65535.
    let lowest = archive.len().saturating_sub(22 + 65535);
    let end = (lowest..=archive.len().saturating_sub(22))
        .rev()
        .find(|&at| u32_at(archive, at) == Ok(END))
        .ok_or("no end of central directory")?;
    let mut count = u64::from(u16_at(archive, end + 10)?);
    let mut directory = u64::from(u32_at(archive, end + 16)?);
    if count == 0xFFFF || directory == 0xFFFF_FFFF {
        let locator = end.checked_sub(20).ok_or("no ZIP64 locator")?;
        if u32_at(archive, locator)? != LOCATOR64 {
            return Err("no ZIP64 locator".into());
        }
        let end64 = within(archive, u64_at(archive, locator + 8)?)?;
        if u32_at(archive, end64)? != END64 {
            return Err("no ZIP64 end of central directory".into());
        }
        count = u64_at(archive, end64 + 32)?;
        directory = u64_at(archive, end64 + 48)?;
    }
    let mut at = within(archive, directory)?;
    let mut taken = 0;
    let mut entries = Vec::new();
    for _ in 0..count {
        if u32_at(archive, at)? != CENTRAL {
            return Err("a broken central directory".into());
        }
        let flags = u16_at(archive, at + 8)?;
        let method = u16_at(archive, at + 10)?;
        let crc = u32_at(archive, at + 16)?;
        let mut compressed = u64::from(u32_at(archive, at + 20)?);
        let mut size = u64::from(u32_at(archive, at + 24)?);
        let name_length = usize::from(u16_at(archive, at + 28)?);
        let extra_length = usize::from(u16_at(archive, at + 30)?);
        let comment_length = usize::from(u16_at(archive, at + 32)?);
        let mut local = u64::from(u32_at(archive, at + 42)?);
        if flags & 1 != 0 {
            return Err("an encrypted entry".into());
        }
        let name = archive.get(at + 46..at + 46 + name_length).ok_or("the archive is cut short")?;
        let name = String::from_utf8(name.to_vec()).map_err(|_| "a name that is not UTF-8")?;
        // The ZIP64 extra field holds, in this order, the values that did not fit.
        let mut extra = at + 46 + name_length;
        let extra_end = extra + extra_length;
        while extra + 4 <= extra_end {
            let id = u16_at(archive, extra)?;
            let length = usize::from(u16_at(archive, extra + 2)?);
            if id == 1 {
                let mut field = extra + 4;
                for value in [&mut size, &mut compressed, &mut local] {
                    if *value == 0xFFFF_FFFF {
                        *value = u64_at(archive, field)?;
                        field += 8;
                    }
                }
            }
            extra += 4 + length;
        }
        let header = within(archive, local)?;
        if u32_at(archive, header)? != LOCAL_HEADER {
            return Err(format!("{name}: no local header"));
        }
        let data =
            header + 30 + usize::from(u16_at(archive, header + 26)?) + usize::from(u16_at(archive, header + 28)?);
        let compressed = within(archive, compressed)?;
        let stored = archive.get(data..data + compressed).ok_or("the archive is cut short")?;
        // Entries over the same bytes would unpack a small archive to any size.
        taken += compressed;
        if taken > archive.len() {
            return Err("entries that overlap".into());
        }
        let content = match method {
            0 => stored.to_vec(),
            8 => inflate_at_most(stored, index(size)?).map_err(|error| format!("{name}: {error}"))?,
            other => return Err(format!("{name}: compression method {other}")),
        };
        if content.len() as u64 != size {
            return Err(format!("{name}: not of the size the directory gives"));
        }
        if crc32(&content) != crc {
            return Err(format!("{name}: the CRC-32 does not match"));
        }
        entries.push(Entry { name, content });
        at = extra_end + comment_length;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::ZipWriter;

    /// Found by fuzzing: places near the largest number overflowed when something was added.
    #[test]
    fn places_beyond_the_archive_are_refused() {
        let mut end = Vec::new();
        end.extend(LOCATOR64.to_le_bytes());
        end.extend([0; 4]);
        end.extend(u64::MAX.to_le_bytes());
        end.extend([0; 4]);
        end.extend(END.to_le_bytes());
        end.extend([0xff; 18]);
        assert_eq!(entries(&end), Err("the archive is cut short".into()));
    }

    #[test]
    fn entries_over_the_same_bytes_are_refused() {
        let noise: Vec<u8> =
            (0..5000u32).map(|n| (n.wrapping_mul(n).wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let mut zip = ZipWriter::new(Vec::new(), "2026-12-19T10:20:30Z".parse().unwrap());
        zip.add("a", &noise).unwrap();
        let archive = zip.finish().unwrap();
        let end = archive.len() - 22;
        let directory = u32_at(&archive, end + 16).unwrap() as usize;
        let mut many = archive[..directory].to_vec();
        for _ in 0..20 {
            many.extend(&archive[directory..end]);
        }
        many.extend(&archive[end..]);
        let at = many.len() - 22;
        many[at + 10..at + 12].copy_from_slice(&20u16.to_le_bytes());
        assert_eq!(entries(&many), Err("entries that overlap".into()));
    }

    #[test]
    fn reads_what_the_writer_wrote() {
        for force in [false, true] {
            let mut zip = ZipWriter::new(Vec::new(), "2026-12-19T10:20:30Z".parse().unwrap());
            if force {
                zip = zip.force_zip64();
            }
            let text = "Grüße aus der Testdatei.\n".repeat(400);
            zip.add("a/eins.txt", text.as_bytes()).unwrap();
            zip.add("a/leer", b"").unwrap();
            zip.add_from("b/strom.txt", &mut text.as_bytes()).unwrap();
            let archive = zip.finish().unwrap();
            let entries = entries(&archive).unwrap();
            let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
            assert_eq!(names, ["a/eins.txt", "a/leer", "b/strom.txt"]);
            assert_eq!(entries[0].content, text.as_bytes());
            assert!(entries[1].content.is_empty());
            assert_eq!(entries[2].content, text.as_bytes());
        }
    }

    #[test]
    fn refuses_what_was_changed() {
        let mut zip = ZipWriter::new(Vec::new(), "2026-12-19T10:20:30Z".parse().unwrap());
        zip.add("a.txt", &[b'x'; 10]).unwrap();
        let mut archive = zip.finish().unwrap();
        assert!(entries(&archive[..archive.len() - 1]).is_err());
        // The stored content (not compressible to less): flip one of its bytes.
        let position = archive.iter().position(|&b| b == b'x').unwrap();
        archive[position + 3] ^= 1;
        assert!(entries(&archive).unwrap_err().contains("CRC-32"));
    }
}
