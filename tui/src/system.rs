// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the terminal app asks of the system, in kernoid's own code: reading a password without showing it
//! (`read_hidden`: termios on Unix, the console's mode on Windows) and the user's download directory (`download_dir`).
//! The system's key store is the SDK's (`kernoid_client::keystore`), shared with kernoid's apps.
//!
//! The only unsafe code of the app is here – calls of the C interfaces of termios (libc) and of Windows (windows-sys),
//! each with what it relies on.
#![allow(unsafe_code, reason = "termios and the Windows API are C interfaces; each call says what it relies on")]

use std::path::PathBuf;

/// Asks for a password on the terminal and reads it without showing it.
pub fn read_hidden(prompt: &str) -> Result<String, String> {
    terminal::read_hidden(prompt).map_err(|error| format!("reading the password: {error}"))
}

#[cfg(unix)]
mod terminal {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;

    pub fn read_hidden(prompt: &str) -> std::io::Result<String> {
        // The terminal itself, also when the standard streams are redirected.
        let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        let fd = tty.as_raw_fd();
        // SAFETY: an all-zero termios is a valid value to be overwritten; `fd` is open for the whole function.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is an open descriptor and `settings` a valid termios to write to.
        if unsafe { libc::tcgetattr(fd, &mut settings) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let shown = settings;
        settings.c_lflag &= !libc::ECHO;
        // The newline the user types is still shown.
        settings.c_lflag |= libc::ECHONL;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        // SAFETY: as above; the settings are put back below on every path.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut line = String::new();
        let read = BufReader::new(&tty).read_line(&mut line);
        // SAFETY: as above, with the settings read at the start.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &shown) };
        read?;
        Ok(super::without_newline(line))
    }
}

#[cfg(windows)]
mod terminal {
    use std::io::Write;
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
    };

    pub fn read_hidden(prompt: &str) -> std::io::Result<String> {
        // SAFETY: asks for the process's input handle, nothing else.
        let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode = 0;
        // SAFETY: `input` is the process's input handle; `mode` is written by the call.
        if unsafe { GetConsoleMode(input, &mut mode) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        // SAFETY: as above; the mode is put back below on every path.
        if unsafe { SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut line = String::new();
        let read = std::io::stdin().read_line(&mut line);
        // SAFETY: as above, with the mode read at the start.
        unsafe { SetConsoleMode(input, mode) };
        eprintln!();
        read?;
        Ok(super::without_newline(line))
    }
}

/// A line read, without its line end.
fn without_newline(mut line: String) -> String {
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    line
}

/// The user's download directory, if the system names one.
pub fn download_dir() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)?;
    if cfg!(any(target_os = "macos", windows)) {
        // The place both systems make it in (a Downloads folder moved elsewhere on Windows is not followed).
        return Some(home.join("Downloads"));
    }
    // The XDG user directories: `XDG_DOWNLOAD_DIR` in `$XDG_CONFIG_HOME/user-dirs.dirs`.
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    let text = std::fs::read_to_string(config.join("user-dirs.dirs")).ok()?;
    user_dir(&text, "XDG_DOWNLOAD_DIR", &home)
}

/// A directory of `user-dirs.dirs`: `NAME="$HOME/…"` or `NAME="/…"`; `$HOME` alone is no download directory.
fn user_dir(text: &str, name: &str, home: &std::path::Path) -> Option<PathBuf> {
    text.lines().filter(|line| !line.trim_start().starts_with('#')).find_map(|line| {
        let value = line.trim().strip_prefix(name)?.trim_start().strip_prefix('=')?.trim();
        let value = value.strip_prefix('"')?.strip_suffix('"')?;
        if let Some(below) = value.strip_prefix("$HOME/") {
            (!below.is_empty()).then(|| home.join(below))
        } else if value.starts_with('/') {
            Some(PathBuf::from(value))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_directories() {
        let home = std::path::Path::new("/home/a");
        let text = "# written by xdg-user-dirs-update\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/Herunterladen\"\n";
        assert_eq!(user_dir(text, "XDG_DOWNLOAD_DIR", home), Some(PathBuf::from("/home/a/Herunterladen")));
        assert_eq!(
            user_dir("XDG_DOWNLOAD_DIR=\"/data/dl\"", "XDG_DOWNLOAD_DIR", home),
            Some(PathBuf::from("/data/dl"))
        );
        assert_eq!(user_dir("XDG_DOWNLOAD_DIR=\"$HOME/\"", "XDG_DOWNLOAD_DIR", home), None);
        assert_eq!(user_dir("#XDG_DOWNLOAD_DIR=\"/x\"", "XDG_DOWNLOAD_DIR", home), None);
        assert_eq!(user_dir("XDG_DOWNLOAD_DIRX=\"/x\"", "XDG_DOWNLOAD_DIR", home), None);
    }

    #[test]
    fn line_ends() {
        assert_eq!(without_newline("secret\r\n".into()), "secret");
        assert_eq!(without_newline("se cret\n".into()), "se cret");
    }
}
