// SPDX-License-Identifier: MIT
//! The system's fonts for Chinese, Japanese and Korean, for files that name such a font without bringing it. hayro has
//! only the 14 fonts every PDF may count on; these are too large to bring along.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use hayro::hayro_interpret::font::FontData;
use hayro::hayro_interpret::hayro_cmap::CidFamily;

/// A font's file as long as somebody draws with it: they are 5 to 60 MB.
struct Held {
    path: PathBuf,
    data: Weak<Vec<u8>>,
}

static HELD: Mutex<Vec<Held>> = Mutex::new(Vec::new());

/// Larger files are not read.
const LARGEST: u64 = 100 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Script {
    Japanese,
    Simplified,
    Traditional,
    Korean,
}

/// Whether the system has the characters of a collection in a font that hayro reads. iOS has Chinese only in PingFang,
/// whose outlines are of a kind of Apple's own (`hvgl`): the Japanese font, which has many of the characters, stands in.
pub(super) fn is_complete(family: &CidFamily) -> bool {
    !(cfg!(target_os = "ios") && matches!(family, CidFamily::AdobeGB1 | CidFamily::AdobeCNS1))
}

/// The font for a character collection, with its number in the file.
pub(super) fn of_system(family: &CidFamily) -> Option<(FontData, u32)> {
    let script = match family {
        CidFamily::AdobeJapan1 => Script::Japanese,
        CidFamily::AdobeGB1 => Script::Simplified,
        CidFamily::AdobeCNS1 => Script::Traditional,
        CidFamily::AdobeKorea1 => Script::Korean,
        _ => return None,
    };
    candidates(script).into_iter().find_map(|(path, index)| Some((read(&path)? as FontData, index)))
}

fn read(path: &Path) -> Option<Arc<Vec<u8>>> {
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    held.retain(|font| font.data.strong_count() > 0);
    if let Some(data) = held.iter().find(|font| font.path == path).and_then(|font| font.data.upgrade()) {
        return Some(data);
    }
    if std::fs::metadata(path).ok()?.len() > LARGEST {
        return None;
    }
    let data = Arc::new(std::fs::read(path).ok()?);
    held.push(Held { path: path.to_owned(), data: Arc::downgrade(&data) });
    Some(data)
}

#[cfg(any(target_vendor = "apple", target_os = "android", windows))]
fn in_folder(folder: &Path, files: &[(&str, u32)]) -> Vec<(PathBuf, u32)> {
    files.iter().map(|(file, index)| (folder.join(file), *index)).collect()
}

#[cfg(target_os = "macos")]
fn candidates(script: Script) -> Vec<(PathBuf, u32)> {
    let files: &[(&str, u32)] = match script {
        Script::Japanese => &[("ヒラギノ角ゴシック W3.ttc", 0)],
        Script::Simplified => &[("Hiragino Sans GB.ttc", 0), ("STHeiti Light.ttc", 1)],
        Script::Traditional => &[("STHeiti Light.ttc", 0)],
        Script::Korean => &[("AppleSDGothicNeo.ttc", 0)],
    };
    in_folder(Path::new("/System/Library/Fonts"), files)
}

/// As in iOS 27.2: Hiragino Sans W3 and Apple SD Gothic Neo Regular.
#[cfg(target_os = "ios")]
fn candidates(script: Script) -> Vec<(PathBuf, u32)> {
    let files: &[(&str, u32)] = match script {
        Script::Korean => &[("AppleSDGothicNeo.ttc", 0)],
        _ => &[("HiraginoKakuGothic.ttc", 4)],
    };
    // An app in the simulator sees the files of the Mac, and those of its iOS in a folder.
    let root = std::env::var_os("IPHONE_SIMULATOR_ROOT").unwrap_or_default();
    in_folder(&Path::new(&root).join("System/Library/Fonts/Core"), files)
        .into_iter()
        .map(|(path, index)| (Path::new("/").join(path), index))
        .collect()
}

#[cfg(target_os = "android")]
fn candidates(script: Script) -> Vec<(PathBuf, u32)> {
    let index = match script {
        Script::Japanese => 0,
        Script::Korean => 1,
        Script::Simplified => 2,
        Script::Traditional => 3,
    };
    in_folder(Path::new("/system/fonts"), &[("NotoSansCJK-Regular.ttc", index)])
}

#[cfg(windows)]
fn candidates(script: Script) -> Vec<(PathBuf, u32)> {
    let files: &[(&str, u32)] = match script {
        Script::Japanese => &[("YuGothM.ttc", 0), ("msgothic.ttc", 0), ("meiryo.ttc", 0)],
        Script::Simplified => &[("msyh.ttc", 0), ("simsun.ttc", 0)],
        Script::Traditional => &[("msjh.ttc", 0), ("mingliu.ttc", 0)],
        Script::Korean => &[("malgun.ttf", 0), ("gulim.ttc", 0)],
    };
    let windows = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    in_folder(&windows.join("Fonts"), files)
}

/// Every distribution has its own folders; fontconfig knows them.
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android", windows)))]
fn candidates(script: Script) -> Vec<(PathBuf, u32)> {
    let (language, noto) = match script {
        Script::Japanese => ("ja", "JP"),
        Script::Simplified => ("zh-cn", "SC"),
        Script::Traditional => ("zh-tw", "TC"),
        Script::Korean => ("ko", "KR"),
    };
    let listed = std::process::Command::new("fc-list")
        .args(["-f", "%{file}|%{index}|%{family[0]}|%{style[0]}\n", &format!(":lang={language}")])
        .output();
    let listed = listed.map(|output| String::from_utf8_lossy(&output.stdout).into_owned()).unwrap_or_default();
    choose(&listed, noto)
}

/// The fonts in fc-list's answer, the best first: Noto and Source Han made for the script, in the regular style.
#[cfg(any(test, not(any(target_os = "macos", target_os = "ios", target_os = "android", windows))))]
fn choose(listed: &str, noto: &str) -> Vec<(PathBuf, u32)> {
    let mut fonts = Vec::new();
    for line in listed.lines() {
        let mut parts = line.split('|');
        let (Some(file), Some(index), Some(family), Some(style)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        // The upper half numbers the styles of a variable font.
        let index = index.parse::<u32>().unwrap_or(0) & 0xffff;
        let made_for = family.ends_with(noto) && !family.contains("Mono");
        let rank = (!made_for, !family.contains("Sans"), !matches!(style, "Regular" | "Book" | "Medium"));
        fonts.push((rank, PathBuf::from(file), index));
    }
    fonts.sort();
    fonts.dedup();
    fonts.into_iter().map(|(_, file, index)| (file, index)).take(4).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_font_made_for_the_script_comes_first() {
        let listed = "/f/unifont.otf|0|Unifont|Regular\n\
            /f/NotoSerifCJK.ttc|0|Noto Serif CJK JP|Regular\n\
            /f/NotoSansCJK.ttc|0|Noto Sans CJK JP|Bold\n\
            /f/NotoSansCJK.ttc|65539|Noto Sans CJK TC|Regular\n\
            /f/NotoSansCJK.ttc|65536|Noto Sans CJK JP|Regular\n\
            broken\n";
        assert_eq!(choose(listed, "JP")[0], (PathBuf::from("/f/NotoSansCJK.ttc"), 0));
        assert_eq!(choose(listed, "TC")[0], (PathBuf::from("/f/NotoSansCJK.ttc"), 3));
        assert!(choose("", "KR").is_empty());
    }
}
