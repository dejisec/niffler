use super::*;
use crate::core::{Evidence, FileRef, ServerPath};

pub(crate) const UNENCRYPTED_ED25519_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCzPq7zfqLffKoBDe/eo04kH2XxtSmk9D7RQyf1xUqrYgAAAJgAIAxdACAM
XQAAAAtzc2gtZWQyNTUxOQAAACCzPq7zfqLffKoBDe/eo04kH2XxtSmk9D7RQyf1xUqrYg
AAAEC2BsIi0QwW2uFscKTUUXNHLsYX4FxlaSDSblbAj7WR7bM+rvN+ot98qgEN796jTiQf
ZfG1KaT0PtFDJ/XFSqtiAAAAEHVzZXJAZXhhbXBsZS5jb20BAgMEBQ==
-----END OPENSSH PRIVATE KEY-----
";

pub(crate) const ENCRYPTED_ED25519_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBKH96ujW
umB6/WnTNPjTeaAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN
796jTiQfZfG1KaT0PtFDJ/XFSqtiAAAAoFzvbvyFMhAiwBOXF0mhUUacPUCMZXivG2up2c
hEnAw1b6BLRPyWbY5cC2n9ggD4ivJ1zSts6sBgjyiXQAReyrP35myYvT/OIB/NpwZM/xIJ
N7MHSUzlkX4adBrga3f7GS4uv4ChOoxC4XsE5HsxtGsq1X8jzqLlZTmOcxkcEneYQexrUc
bQP0o+gL5aKK8cQgiIlXeDbRjqhc4+h4EF6lY=
-----END OPENSSH PRIVATE KEY-----
";

/// What a hit on the first key of `text` is labelled with and lowered to, from Black.
fn judged(text: &str) -> (Option<String>, Triage) {
    let at = ["-----BEGIN", "PuTTY-User"].map(|h| text.find(h).unwrap_or(usize::MAX));
    let at = at[0].min(at[1]);
    let at = if at == usize::MAX { 0 } else { at };
    hit(text, at..(at + 10).min(text.len()), Triage::Black)
}

fn hit(text: &str, matched: Range<usize>, triage: Triage) -> (Option<String>, Triage) {
    let mut f = Finding {
        file: FileRef::from_export_relative("h", ServerPath::from_raw_str("/srv"), b"k"),
        rule: "Keys".to_owned(),
        triage,
        matched_pattern: "p".to_owned(),
        evidence: Some(Evidence::new(text.to_owned(), Some(matched.clone()))),
        meta: None,
        found_at: chrono::Utc::now(),
    };
    enrich(&mut f, &matched, &key_blocks(text));
    let ev = f.evidence.unwrap();
    assert_eq!(ev.matched(), text.get(matched), "the highlight moves along");
    let label = ev.context.strip_suffix(text).unwrap();
    let label = (!label.is_empty()).then(|| label.trim_end().to_owned());
    (label, f.triage)
}

fn pem(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

fn putty(version: u8, encryption: &str) -> String {
    format!(
        "PuTTY-User-Key-File-{version}: ssh-rsa\nEncryption: {encryption}\nComment: bob\n\
         Public-Lines: 1\nAAAA\nPrivate-Lines: 1\nBBBB\nPrivate-MAC: 00\n"
    )
}

fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = c.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            let sextet = (n >> (18 - 6 * i)) & 63;
            out.push(if i <= c.len() {
                A[sextet as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// An OpenPGP secret key packet: `header`, version, creation time, `algo` with its public
/// numbers and the octet that says whether the secret part is encrypted.
fn pgp(header: &[u8], version: u8, algo: u8, usage: u8) -> String {
    const NUMBER: [u8; 3] = [0, 8, 1];
    let mut b = header.to_vec();
    b.extend([version, 0, 0, 0, 0]);
    if version == 3 {
        b.extend([0, 0]);
    }
    b.push(algo);
    let numbers = match algo {
        1..=3 => 2,
        16 | 20 => 3,
        17 => 4,
        _ => {
            b.extend([2, 0x2b, 0x06]);
            1
        }
    };
    b.extend(NUMBER.repeat(numbers));
    if algo == 18 {
        b.extend([3, 1, 8, 7]);
    }
    b.extend([usage, 9, 9]);
    pem(
        "PGP PRIVATE KEY BLOCK",
        &format!("Version: x\n\n{}\n=AbCd", base64(&b)),
    )
}

const NEW_PACKET: &[u8] = &[0xC5, 20];

#[test]
fn every_key_format_tells_whether_the_key_is_encrypted() {
    let rfc1421 = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nMIIE";
    let cut = |n| ENCRYPTED_ED25519_KEY[..n].to_owned();
    let indented: String = UNENCRYPTED_ED25519_KEY
        .lines()
        .map(|l| format!("    {l}\r\n"))
        .collect();
    let mut cases = vec![
        (
            UNENCRYPTED_ED25519_KEY.to_owned(),
            "OpenSSH ssh-ed25519",
            false,
        ),
        (indented, "OpenSSH ssh-ed25519", false),
        (
            format!("{}ssh-ed25519 AAAA u@h\n", cut(ENCRYPTED_ED25519_KEY.len())),
            "OpenSSH ssh-ed25519",
            true,
        ),
        (cut(160), "OpenSSH ssh-ed25519", true),
        (cut(80), "OpenSSH", true),
        (pem("PRIVATE KEY", "MIIE"), "PKCS#8", false),
        (
            pem("PRIVATE KEY", "MIIE").replace('\n', "\\n"),
            "PKCS#8",
            false,
        ),
        (pem("ENCRYPTED PRIVATE KEY", "MIIE"), "PKCS#8", true),
        (
            format!(
                "# Proc-Type: 4,ENCRYPTED\n{}",
                pem("RSA PRIVATE KEY", "MIIE")
            ),
            "PKCS#1 RSA",
            false,
        ),
        (putty(2, "none"), "PuTTY ssh-rsa", false),
        (putty(3, "aes256-cbc"), "PuTTY ssh-rsa", true),
        (
            putty(3, "aes256-cbc").replace('\n', "\r\n"),
            "PuTTY ssh-rsa",
            true,
        ),
    ];
    for (label, name) in [
        ("RSA", "PKCS#1 RSA"),
        ("EC", "PKCS#1 EC"),
        ("DSA", "PKCS#1 DSA"),
    ] {
        let label = format!("{label} PRIVATE KEY");
        cases.push((pem(&label, "MIIE"), name, false));
        cases.push((pem(&label, rfc1421), name, true));
    }
    for usage in [0, 1, 0xFE, 0xFF] {
        for algo in [1, 16, 17, 18, 19, 22] {
            cases.push((pgp(NEW_PACKET, 4, algo, usage), "PGP", usage != 0));
        }
        for header in [
            &[0xC7, 200, 0][..],
            &[0xC5, 255, 0, 0, 0, 20],
            &[0x94, 20],
            &[0x95, 0, 20],
            &[0x9E, 0, 0, 0, 20],
        ] {
            cases.push((pgp(header, 3, 1, usage), "PGP", usage != 0));
        }
    }
    for (text, format, encrypted) in cases {
        let (state, triage) = if encrypted {
            ("encrypted", Triage::Red)
        } else {
            ("unencrypted", Triage::Black)
        };
        let label = format!("[{format} private key, {state}]");
        assert_eq!(judged(&text), (Some(label), triage), "{text}");
    }
}

#[test]
fn a_finding_is_lowered_only_when_every_key_in_the_file_is_encrypted() {
    let encrypted = pem("ENCRYPTED PRIVATE KEY", "MIIE");
    let plain = pem("PRIVATE KEY", "MIIE");
    let unknown = pem("OPENSSH PRIVATE KEY", "AAAA");
    use Triage::{Black, Red, Yellow};
    for (text, label, triage) in [
        (
            format!("{encrypted}{encrypted}"),
            "2 private keys, 0 unencrypted",
            Red,
        ),
        (
            format!("{encrypted}{plain}"),
            "2 private keys, 1 unencrypted",
            Black,
        ),
        (
            format!("{encrypted}{unknown}"),
            "2 private keys, 0 unencrypted, 1 unknown",
            Black,
        ),
        (
            format!("{}{plain}", putty(2, "aes")),
            "2 private keys, 1 unencrypted",
            Black,
        ),
        (plain.repeat(40), "16 private keys, 16 unencrypted", Black),
    ] {
        assert_eq!(judged(&text), (Some(format!("[{label}]")), triage));
    }
    assert_eq!(hit(&encrypted, 0..10, Yellow).1, Yellow, "never raised");

    let public = [
        pem("CERTIFICATE", "MIID"),
        pem("PUBLIC KEY", "MIIB"),
        pem("PGP PUBLIC KEY BLOCK", "mQEN"),
        "-----BEGINPRIVATE KEY-----\n-----BEGIN PRIVATE KEY\nPuTTY-User-Key-File-: x\n".into(),
    ]
    .concat();
    let v6 = pgp(NEW_PACKET, 6, 1, 0);
    let public_packet = pgp(&[0xC6, 20], 4, 1, 0);
    for text in [
        &*public,
        &unknown,
        &v6,
        &public_packet,
        "",
        "PuTTY-User-Key-File-3",
    ] {
        assert_eq!(judged(text), (None, Black), "{text}");
    }
    let text = format!("password=x\n{encrypted}");
    assert_eq!(
        hit(&text, 0..10, Black),
        (None, Black),
        "a hit beside the key"
    );
}

#[test]
fn damaged_and_hostile_keys_never_panic() {
    let seeds = [
        UNENCRYPTED_ED25519_KEY.to_owned(),
        ENCRYPTED_ED25519_KEY.to_owned(),
        pem("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\n\nMIIE"),
        putty(3, "none"),
        pgp(NEW_PACKET, 4, 18, 0xFE),
        pgp(&[0x95, 0, 20], 3, 17, 0),
    ];
    let mut rng = fastrand::Rng::with_seed(0x6b65_7973);
    for case in 0..6000 {
        let mut raw = if case % 2 == 0 {
            seeds[rng.usize(..seeds.len())].clone().into_bytes()
        } else {
            let mut bin = b"openssh-key-v1\0".to_vec();
            if rng.bool() {
                bin = vec![
                    rng.choice([0xC5, 0xC7, 0x95, 0x9D, 0x96]).unwrap(),
                    rng.u8(..),
                ];
            }
            for _ in 0..rng.usize(..12) {
                match rng.u8(..3) {
                    0 => bin.extend(rng.u32(..300).to_be_bytes()),
                    1 => bin.extend(u32::MAX.to_be_bytes()),
                    _ => bin.extend((0..rng.usize(..40)).map(|_| rng.u8(..))),
                }
            }
            let ssh = bin.starts_with(b"openssh");
            let label = if ssh {
                "OPENSSH PRIVATE KEY"
            } else {
                "PGP PRIVATE KEY BLOCK"
            };
            pem(label, &base64(&bin)).into_bytes()
        };
        for _ in 0..rng.usize(..6) {
            let at = rng.usize(..=raw.len());
            match rng.u8(..3) {
                0 => raw.truncate(at),
                1 => raw.insert(at, rng.u8(..)),
                _ => drop(raw.drain(at..(at + 3).min(raw.len()))),
            }
        }
        let text = String::from_utf8_lossy(&raw);
        let (_, triage) = hit(&text, 0..text.len(), Triage::Black);
        assert!(triage >= Triage::Red, "case {case}: {text}");
    }
}
