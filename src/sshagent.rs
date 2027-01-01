//! Lets Git for Windows' ssh (also scp, sftp, rsync and git) use the keys in the Windows SSH agent,
//! which Bitwarden desktop or the OpenSSH service provides on a named pipe.
//!
//! Git's ssh only knows Unix sockets, and MSYS2 emulates those: the socket is a file naming a loopback
//! TCP port and a secret. The valet agent serves one and relays it to the pipe, byte for byte.
//!
//! `install` adds one `Include` to ~/.ssh/config. It is spelled /c/Users/..., which Git's ssh can open
//! and Windows' ssh, reading the same file, skips as missing; the latter reaches the pipe by itself.

use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use crate::{agent, ipc};

const PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
/// MSYS2 takes only a file with this attribute for a socket.
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
const COMMENT: &str = "# valet: Git's ssh uses the Windows SSH agent (Windows' own ssh skips this path)";

/// %USERPROFILE%\.ssh
fn dir() -> PathBuf {
    PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join(".ssh")
}

/// Hooks Git's ssh up through ~/.ssh/config. False if there is no ~/.ssh folder.
pub fn install(exe: &Path) -> Result<bool> {
    let dir = dir();
    if !dir.is_dir() {
        return Ok(false);
    }
    let escape = |p: &Path| unix_path(p).map(|p| p.replace('%', "%%"));
    let conf = format!(
        "Match exec \"\\\"{}\\\" ssh-agent\"\n    IdentityAgent \"{}\"\n",
        escape(exe)?,
        escape(&dir.join("valet.sock"))?
    );
    std::fs::write(dir.join("valet.conf"), conf).context("cannot write ~/.ssh/valet.conf")?;
    let include = format!("{COMMENT}\nInclude \"{}\"\n\n", unix_path(&dir.join("valet.conf"))?);
    // First, because ssh keeps the first value it finds, and lines after a Host belong to that host.
    edit_config(&dir, |text| include + &without_include(text))?;
    Ok(true)
}

pub fn uninstall() -> Result<()> {
    let dir = dir();
    if dir.join("valet.conf").exists() {
        edit_config(&dir, without_include)?;
        std::fs::remove_file(dir.join("valet.conf"))?;
        let _ = std::fs::remove_file(dir.join("valet.sock"));
    }
    Ok(())
}

/// Rewrites ~/.ssh/config in place, which keeps the permissions ssh insists on.
fn edit_config(dir: &Path, edit: impl FnOnce(&str) -> String) -> Result<()> {
    let path = dir.join("config");
    let old = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        r => String::from_utf8(r?).ok().context("~/.ssh/config is not UTF-8")?,
    };
    let new = edit(&old);
    if new != old {
        std::fs::write(&path, new).context("cannot write ~/.ssh/config")?;
    }
    Ok(())
}

fn without_include(config: &str) -> String {
    let Some(start) = config.find(COMMENT) else { return config.into() };
    // The comment, the Include and the blank line after it.
    let end: usize = config[start..].split_inclusive('\n').take(3).map(str::len).sum();
    format!("{}{}", &config[..start], &config[start + end..])
}

/// C:\Users\x -> /c/Users/x
fn unix_path(p: &Path) -> Result<String> {
    let p = p.to_str().context("path is not Unicode")?.replace('\\', "/");
    match p.split_once(":/") {
        Some((drive, rest)) if drive.len() == 1 => Ok(format!("/{}/{rest}", drive.to_lowercase())),
        _ => bail!("{p} is not on a drive"),
    }
}

/// Whether Git's ssh should use our socket now; starts the agent if needed. Runs on every ssh start.
/// Never opens a window: without a saved login the agent would ask for one.
pub fn ready() -> bool {
    let ping = |start| ipc::send(&json!({"op": "ping"}), start).is_ok_and(|r| r["status"] == "ok");
    std::env::var_os("SSH_AUTH_SOCK").is_none() // the user runs an agent of their own
        && std::fs::read_dir(r"\\.\pipe\").is_ok_and(|d| d.flatten().any(|f| f.path() == Path::new(PIPE)))
        && (ping(false) || agent::home().join("login.bin").exists() && ping(true))
}

/// Serves the socket, if `install` set it up. Returns once it accepts connections.
pub async fn start() -> Result<()> {
    let dir = dir();
    if !dir.join("valet.conf").exists() {
        return Ok(());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let secret: [u32; 4] = rand::random();
    let path = dir.join("valet.sock");
    let _ = std::fs::remove_file(&path);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).attributes(FILE_ATTRIBUTE_SYSTEM).open(&path)?;
    file.write_all(socket_file(listener.local_addr()?.port(), secret).as_bytes())?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((client, _)) => drop(tokio::spawn(relay(client, secret, PIPE))),
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    });
    Ok(())
}

fn socket_file(port: u16, [a, b, c, d]: [u32; 4]) -> String {
    format!("!<socket >{port} s {a:08x}-{b:08x}-{c:08x}-{d:08x}\0")
}

/// MSYS2's handshake, then the agent protocol untouched. Any local program can reach the port, so the
/// secret, readable only by this user, is what lets a client in.
async fn relay(mut client: TcpStream, secret: [u32; 4], pipe: &str) -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let secret: Vec<u8> = secret.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let mut theirs = [0; 16];
        client.read_exact(&mut theirs).await?;
        ensure!(theirs[..] == secret[..], "wrong secret");
        client.write_all(&secret).await?;
        let mut ids = [0; 12]; // pid, uid, gid: answer with our pid and the same user
        client.read_exact(&mut ids).await?;
        ids[..4].copy_from_slice(&std::process::id().to_ne_bytes());
        client.write_all(&ids).await?;
        Ok(())
    })
    .await??;
    let mut agent = loop {
        match ClientOptions::new().open(pipe) {
            Err(e) if e.raw_os_error() == Some(ipc::ERROR_PIPE_BUSY) => sleep(Duration::from_millis(50)).await,
            r => break r?,
        }
    };
    tokio::io::copy_bidirectional(&mut client, &mut agent).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ServerOptions;

    #[tokio::test]
    async fn relays_after_the_handshake() {
        let pipe: &'static str = format!(r"\\.\pipe\valet-test-{}", crate::crypto::uuid()).leak();
        let mut upstream = ServerOptions::new().create(pipe).unwrap();
        tokio::spawn(async move {
            upstream.connect().await.unwrap();
            let mut buf = [0; 5];
            upstream.read_exact(&mut buf).await.unwrap();
            upstream.write_all(&buf.map(|b| b + 1)).await.unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let secret = [1, 2, 3, 0xdead_beef];
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(relay(client, secret, pipe));
            }
        });

        let mut stranger = TcpStream::connect(address).await.unwrap();
        stranger.write_all(&[0; 28]).await.unwrap();
        assert!(!matches!(stranger.read(&mut [0; 16]).await, Ok(n) if n > 0), "let in without the secret");

        let mut client = TcpStream::connect(address).await.unwrap();
        let bytes: Vec<u8> = secret.iter().flat_map(|w| w.to_ne_bytes()).collect();
        client.write_all(&bytes).await.unwrap();
        let mut back = [0; 16];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(back[..], bytes[..]);
        client.write_all(&[7; 12]).await.unwrap();
        let mut ids = [0; 12];
        client.read_exact(&mut ids).await.unwrap();
        assert_eq!(ids[4..], [7; 8]);
        client.write_all(b"HELLO").await.unwrap();
        let mut answer = [0; 5];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"IFMMP");
    }

    #[test]
    fn config_edits() {
        let added = |old: &str| format!("{COMMENT}\nInclude \"/c/x/valet.conf\"\n\n{old}");
        for old in ["", "Host a\n  User b\n", "Host a\r\n  User b\r\n"] {
            assert_eq!(without_include(&added(old)), old);
            assert_eq!(without_include(old), old);
        }
        let moved = format!("Host a\n{}", added("Host b\n"));
        assert_eq!(without_include(&moved), "Host a\nHost b\n");
    }

    #[test]
    fn names() {
        assert_eq!(unix_path(Path::new(r"C:\Users\Jo Doe\.ssh")).unwrap(), "/c/Users/Jo Doe/.ssh");
        assert!(unix_path(Path::new(r"\\server\home\.ssh")).is_err());
        assert_eq!(socket_file(4711, [1, 2, 3, 0xabcdef01]), "!<socket >4711 s 00000001-00000002-00000003-abcdef01\0");
    }
}
