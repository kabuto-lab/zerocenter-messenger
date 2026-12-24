//! `me55-release`: the owner's tool for the signed release description that the
//! in-app update reads. Separate from `me55-tools`, because the release key is
//! separate from the bootstrap key. No network access. See `release/SIGNING.md`.

use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use ME55_messenger::network::bootstrap::MAINTAINER_PUBKEY;
use ME55_messenger::update::{
    verify_release, version_code, ReleaseFile, ReleaseManifest, DB_SCHEMA, FORMAT, MAX_FILE_BYTES,
    MAX_MANIFEST_BYTES, ME55_SOURCE_MARKER, PROFILE_FORMAT, RELEASE_PUBKEY,
};

#[derive(Parser)]
#[command(name = "me55-release", about = "Describe, sign and verify a ME55 release", version, long_version = source_id())]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// `--version` names the commit, so a copy of this tool can be told apart.
fn source_id() -> &'static str {
    std::str::from_utf8(&ME55_SOURCE_MARKER).unwrap_or("unknown source")
}

#[derive(Subcommand)]
enum Command {
    /// Create the release key. Run once, on the machine that will sign.
    Keygen {
        /// New file for the 32-byte private key, outside any git repository.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public half of a key.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
        /// Also write it as PEM, for checking signatures with OpenSSL.
        #[arg(long)]
        pem: Option<PathBuf>,
    },
    /// Write an UNSIGNED description of finished files. Reads no keys.
    Describe {
        /// Directory with the finished (already signed) packages.
        #[arg(long)]
        dir: PathBuf,
        /// `windows-x86_64=FILE`, `android=FILE`, `linux-x86_64=FILE` and so on.
        #[arg(long = "file", required = true, value_name = "PLATFORM=FILE")]
        files: Vec<String>,
        /// Certificate SHA-256 the APK can be installed over; repeat after a rotation.
        #[arg(long = "android-signer", value_name = "HEX")]
        android_signers: Vec<String>,
        /// Plain text in Russian: what changed for the user.
        #[arg(long)]
        notes: PathBuf,
        /// Git commit the packages were built from.
        #[arg(long)]
        source_id: String,
        /// How long clients trust this description, 1 to 90.
        #[arg(long, default_value_t = 60)]
        days: u32,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a description; writes FILE.sig next to it.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        r#in: PathBuf,
    },
    /// Check a description the way the program does, and the files if given.
    Verify {
        #[arg(long)]
        r#in: PathBuf,
        /// Defaults to the key compiled into this build.
        #[arg(long, value_name = "HEX")]
        pubkey: Option<String>,
        /// Directory with the files named in the description.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    match Cli::parse().command {
        Command::Keygen { out } => keygen(&out),
        Command::Pubkey { key, pem } => {
            let public = load_key(&key)?.verifying_key().to_bytes();
            if let Some(path) = pem {
                write_new(&path, pem_text(&public).as_bytes())?;
            }
            print_public(&public);
            Ok(())
        }
        Command::Describe { dir, files, android_signers, notes, source_id, days, out } => {
            let notes = String::from_utf8(read_limited(&notes, 16 * 1024)?).context("notes are not UTF-8")?;
            let notes = notes.trim_start_matches('\u{feff}').replace("\r\n", "\n").trim().to_owned();
            let body = describe(&dir, &files, &android_signers, notes, source_id, days, now)?;
            ensure!(!signature_path(&out).exists(), "a signature already exists next to {}", out.display());
            write_new(&out, &body)?;
            println!("UNSIGNED description written to {}. Next: me55-release sign", out.display());
            Ok(())
        }
        Command::Sign { key, r#in } => sign(&key, &r#in, &RELEASE_PUBKEY, now),
        Command::Verify { r#in, pubkey, dir } => {
            let pinned = match pubkey {
                Some(text) => hex::decode(text.trim())?.try_into().ok().context("public key must be 64 hex characters")?,
                None if RELEASE_PUBKEY == [0; 32] => bail!("this build has no release key yet: pass --pubkey"),
                None => RELEASE_PUBKEY,
            };
            verify(&r#in, &pinned, dir.as_deref(), now)
        }
    }
}

fn keygen(out: &Path) -> Result<()> {
    let folder = std::path::absolute(out)?;
    ensure!(!folder.ancestors().any(|parent| parent.join(".git").exists()),
        "refusing to create a private key inside a git repository");
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    write_private(out, &key.to_bytes())?;
    println!("Private key: {}\nMake two offline copies before signing anything.", out.display());
    print_public(&key.verifying_key().to_bytes());
    Ok(())
}

fn print_public(public: &[u8; 32]) {
    println!("Public key: {}", hex::encode(public));
    let bytes: Vec<_> = public.iter().map(|byte| format!("0x{byte:02x}")).collect();
    println!("For src/update/mod.rs:\npub const RELEASE_PUBKEY: [u8; 32] = [\n    {},\n];",
        bytes.chunks(8).map(|row| row.join(", ")).collect::<Vec<_>>().join(",\n    "));
}

/// SubjectPublicKeyInfo of an Ed25519 key is a fixed prefix and the key.
fn pem_text(public: &[u8; 32]) -> String {
    let der = [&hex::decode("302a300506032b6570032100").expect("constant")[..], public].concat();
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64_text(&der))
}

/// 44 bytes once per key; not worth a direct dependency.
fn base64_text(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    bytes.chunks(3).map(|chunk| {
        let word = chunk.iter().chain([&0, &0]).take(3).fold(0_u32, |word, byte| word << 8 | u32::from(*byte));
        (0..4).map(|at| if at <= chunk.len() { ALPHABET[(word >> (18 - 6 * at) & 63) as usize] as char } else { '=' })
            .collect::<String>()
    }).collect()
}

fn describe(dir: &Path, files: &[String], signers: &[String], notes: String, source_id: String, days: u32, now: i64) -> Result<Vec<u8>> {
    ensure!((1..=90).contains(&days), "lifetime must be 1 to 90 days");
    if let Some(built_from) = option_env!("ME55_SOURCE_ID") {
        // The data formats below come from this tool, so it must match the release.
        ensure!(built_from == source_id, "this tool was built from {built_from}, not from {source_id}");
    }
    let version = env!("CARGO_PKG_VERSION");
    let mut described = Vec::new();
    for item in files {
        let (platform, name) = item.split_once('=').context("--file needs PLATFORM=FILE")?;
        let (size, sha256, start) = hash(&dir.join(name))?;
        let magic: &[u8] = match platform {
            "windows-x86_64" => b"MZ",
            "android" => b"PK",
            _ => b"",
        };
        ensure!(start.starts_with(magic), "{name} is not a package for {platform}");
        let android_signers = if platform == "android" { signers.to_vec() } else { Vec::new() };
        described.push(ReleaseFile { platform: platform.into(), name: name.into(), size, sha256, android_signers });
    }
    let manifest = ReleaseManifest {
        format: FORMAT.into(),
        issued_at: now,
        expires_at: now + i64::from(days) * 24 * 3600,
        version: version.into(),
        version_code: version_code(&semver::Version::parse(version)?).context("version has no versionCode")?,
        db_schema: DB_SCHEMA,
        profile_format: PROFILE_FORMAT,
        source_id,
        notes,
        files: described,
    };
    let mut body = serde_json::to_vec_pretty(&manifest)?;
    body.push(b'\n');
    // The client's own check. It needs a signature, so a throwaway key is made
    // here and dropped; that signature is neither shown nor saved.
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    verify_release(&body, &key.sign(&body).to_bytes(), &key.verifying_key().to_bytes(), now)?;
    Ok(body)
}

fn sign(key: &Path, input: &Path, expected: &[u8; 32], now: i64) -> Result<()> {
    let key = load_key(key)?;
    let public = key.verifying_key().to_bytes();
    ensure!(public != MAINTAINER_PUBKEY, "this is the bootstrap key, releases need their own");
    if *expected == [0; 32] {
        println!("WARNING: this build has no release key yet, so clients like it accept no update.");
    } else {
        ensure!(public == *expected, "this key is not the one compiled into the program");
    }
    let body = read_limited(input, MAX_MANIFEST_BYTES)?;
    let signature = key.sign(&body).to_bytes();
    let manifest = verify_release(&body, &signature, &public, now)?;
    write_new(&signature_path(input), &signature)?;
    println!("Signed: ME55 {}, {} files, valid until {} (unix time).", manifest.version, manifest.files.len(), manifest.expires_at);
    Ok(())
}

fn verify(input: &Path, pinned: &[u8; 32], dir: Option<&Path>, now: i64) -> Result<()> {
    let body = read_limited(input, MAX_MANIFEST_BYTES)?;
    let manifest = verify_release(&body, &read_limited(&signature_path(input), 64)?, pinned, now)?;
    println!("Signature OK: ME55 {}, source {}, valid until {} (unix time).", manifest.version, manifest.source_id, manifest.expires_at);
    for file in &manifest.files {
        let Some(dir) = dir else {
            println!("not checked  {}", file.name);
            continue;
        };
        let (size, sha256, _) = hash(&dir.join(&file.name))?;
        ensure!(size == file.size && sha256 == file.sha256, "{} differs from the signed description", file.name);
        println!("OK  {}", file.name);
    }
    Ok(())
}

fn hash(path: &Path) -> Result<(u64, String, Vec<u8>)> {
    let mut file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    ensure!(file.metadata()?.len() <= MAX_FILE_BYTES, "{} is too large", path.display());
    let (mut hash, mut size, mut start, mut buffer) = (Sha256::new(), 0, Vec::new(), vec![0; 64 * 1024]);
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok((size, hex::encode(hash.finalize()), start));
        }
        if size == 0 {
            start = buffer[..read.min(4)].to_vec();
        }
        size += read as u64;
        hash.update(&buffer[..read]);
    }
}

fn signature_path(input: &Path) -> PathBuf {
    let mut name = input.as_os_str().to_owned();
    name.push(".sig");
    name.into()
}

fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?
        .take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "{} is too large", path.display());
    Ok(bytes)
}

fn load_key(path: &Path) -> Result<SigningKey> {
    let bytes: [u8; 32] = read_limited(path, 32)?.try_into().ok().context("a private key file has exactly 32 bytes")?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Never overwrites: a lost key or a replaced signature cannot be undone.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    create_new(path, std::fs::OpenOptions::new().write(true), bytes)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    create_new(path, &mut options, bytes)
}

fn create_new(path: &Path, options: &mut std::fs::OpenOptions, bytes: &[u8]) -> Result<()> {
    let mut file = options.create_new(true).open(path).with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)?;
    Ok(file.sync_all()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn describe_in(dir: &Path, files: &[&str]) -> Result<Vec<u8>> {
        let files: Vec<_> = files.iter().map(|file| file.to_string()).collect();
        let source = option_env!("ME55_SOURCE_ID").unwrap_or("0123456789012345678901234567890123456789");
        describe(dir, &files, &["ab".repeat(32)], "Первый выпуск".into(), source.into(), 60, NOW)
    }

    #[test]
    fn describe_sign_verify_with_a_temporary_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(path("a.exe"), b"MZ program").unwrap();
        std::fs::write(path("a.apk"), b"PK package").unwrap();
        std::fs::write(path("relay"), b"ELF").unwrap();
        let body = describe_in(dir.path(), &["windows-x86_64=a.exe", "android=a.apk", "linux-x86_64=relay"]).unwrap();
        assert!(describe_in(dir.path(), &["windows-x86_64=a.apk"]).is_err(), "wrong kind of file");
        assert!(describe_in(dir.path(), &["windows-x86_64=none.exe"]).is_err());
        assert!(describe_in(dir.path(), &["a.exe"]).is_err());

        let input = path("release.json");
        write_new(&input, &body).unwrap();
        assert!(write_new(&input, &body).is_err(), "must not overwrite");
        keygen(&path("key")).unwrap();
        assert!(keygen(&path("key")).is_err(), "must not replace a key");
        let public = load_key(&path("key")).unwrap().verifying_key().to_bytes();

        assert!(verify(&input, &public, None, NOW).is_err(), "not signed yet");
        assert!(sign(&path("key"), &input, &[7; 32], NOW).is_err(), "not the compiled-in key");
        assert!(sign(&path("key"), &input, &public, NOW + 61 * 24 * 3600).is_err(), "expired");
        assert!(!signature_path(&input).exists());
        sign(&path("key"), &input, &public, NOW).unwrap();
        verify(&input, &public, Some(dir.path()), NOW).unwrap();
        assert!(verify(&input, &MAINTAINER_PUBKEY, None, NOW).is_err());
        std::fs::write(path("a.apk"), b"PK packagE").unwrap();
        assert!(verify(&input, &public, None, NOW).is_ok());
        assert!(verify(&input, &public, Some(dir.path()), NOW).is_err(), "changed file");
    }

    #[test]
    fn no_private_key_inside_a_repository() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::create_dir_all(dir.path().join("deep")).unwrap();
        let key = dir.path().join("deep/key");
        assert!(keygen(&key).is_err() && !key.exists());
    }

    #[test]
    fn pem_is_what_openssl_expects() {
        // RFC 8410, section 10.1.
        let public = hex::decode("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1").unwrap();
        assert!(pem_text(&public.try_into().unwrap())
            .contains("\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"));
    }
}
