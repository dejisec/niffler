use std::mem::discriminant;

use super::*;
use crate::core::{ServerPath, Triage};
use crate::scanner::keys::tests::{ENCRYPTED_ED25519_KEY, UNENCRYPTED_ED25519_KEY};
use crate::scanner::testing::rules;

struct Body(Vec<u8>);

const UNREAD: &str = "must not be read";

impl ContentFetcher for Body {
    async fn fetch(&mut self, _: u64) -> Result<Fetched, FetchError> {
        assert_ne!(self.0, UNREAD.as_bytes());
        Ok(Fetched {
            bytes: self.0.clone(),
            truncated: false,
        })
    }
}

async fn scan(rules: &Arc<RuleSet>, path: &str, body: &str, cancel: bool) -> FileOutcome {
    let limits = CoreLimits::from_config(&ScannerConfig::default());
    let file = FileRef::new(
        "h",
        ServerPath::from_raw_str("/srv"),
        ServerPath::from_raw_str(path),
    );
    let attrs = NfsAttrs {
        file_type: NfsFileType::Regular,
        size: body.len() as u64,
        mode: 0o644,
        ..NfsAttrs::default()
    };
    let token = CancellationToken::new();
    if cancel {
        token.cancel();
    }
    ScanCore::new(Arc::clone(rules), limits)
        .scan(file, &attrs, &mut Body(body.into()), &token)
        .await
}

fn names_only() -> Arc<RuleSet> {
    let rule = |name: &str, ext: &str, rest: &str| {
        format!(
            r#"
[[rules]]
name = "{name}"
scope = "FileEnumeration"
match_location = "FileExtension"
match_type = "Exact"
patterns = ["{ext}"]
{rest}
"#
        )
    };
    let env = "action = \"Snaffle\"\ntriage = \"Red\"";
    rules(
        &[
            rule("Iso", "iso", "action = \"Discard\""),
            rule("Env", "env", env),
            rule(
                "EnvUnread",
                "env",
                &format!("{env}\nreport = \"IfUnscanned\""),
            ),
        ]
        .concat(),
    )
}

#[tokio::test]
async fn a_file_shows_the_match_a_rule_accepted_and_is_not_read_when_its_name_decides() {
    let rules = rules(
        r#"
[[rules]]
name = "Creds"
scope = "ContentsEnumeration"
match_location = "FileContentAsString"
match_type = "Regex"
patterns = ['password\s*=\s*(?P<secret>\S+)', 'db_password=(?P<secret>\S+)']
action = "Snaffle"
triage = "Red"
skip_comments = true
exclude_values = ['(?i)changeme']
context_bytes = 13

[[rules]]
name = "Magic"
scope = "ContentsEnumeration"
match_location = "FileContentAsBytes"
match_type = "Regex"
patterns = ['MAGIC\d']
action = "Snaffle"
triage = "Red"
context_bytes = 2
"#,
    );
    let body = "# password = changeme\ndb_password=Hunter2xyz\nnext line, too far\n";
    let out = scan(&rules, "/srv/app.ini", body, false).await;
    let [f] = &out.findings[..] else {
        panic!("{:?}", out.findings);
    };
    assert_eq!(
        f.evidence.as_ref().unwrap().parts(),
        ("d = changeme\ndb_password=", "Hunter2xyz", "\nnext line, t")
    );
    assert_eq!(f.matched_pattern, r"db_password=(?P<secret>\S+)");
    assert_eq!((f.triage, f.file.relative()), (Triage::Red, "app.ini"));

    let out = scan(&rules, "/srv/app.ini", body, true).await;
    assert!(matches!(out.status, FileStatus::Cancelled), "{out:?}");
    assert!(out.findings.is_empty(), "nothing is claimed after a cancel");

    let out = scan(&rules, "/srv/blob", "\0\0ab MAGIC7 cd\0", false).await;
    let [f] = &out.findings[..] else {
        panic!("{:?}", out.findings);
    };
    assert_eq!(f.evidence.as_ref().unwrap().parts(), ("b ", "MAGIC7", " c"));

    let rules = names_only();
    for (path, status, want) in [
        ("/srv/a.iso", FileStatus::Discarded, &[][..]),
        ("/srv/a.env", FileStatus::NameOnly, &["Env", "EnvUnread"]),
    ] {
        let out = scan(&rules, path, UNREAD, false).await;
        let mut got: Vec<_> = out.findings.iter().map(|f| f.rule.as_str()).collect();
        got.sort_unstable();
        assert_eq!(got, want, "{path}");
        assert_eq!(discriminant(&out.status), discriminant(&status), "{path}");
    }
}

#[tokio::test]
async fn a_private_key_is_reported_with_its_protection_and_encrypted_ones_as_less_severe() {
    let rules = Arc::new(RuleSet::embedded().unwrap());
    let both = format!("{ENCRYPTED_ED25519_KEY}{UNENCRYPTED_ED25519_KEY}");
    for (body, triage, label) in [
        (
            UNENCRYPTED_ED25519_KEY,
            Triage::Black,
            "[OpenSSH ssh-ed25519 private key, unencrypted]",
        ),
        (
            ENCRYPTED_ED25519_KEY,
            Triage::Red,
            "[OpenSSH ssh-ed25519 private key, encrypted]",
        ),
        (&both, Triage::Black, "[2 private keys, 1 unencrypted]"),
    ] {
        let out = scan(&rules, "/srv/app/deploy.txt", body, false).await;
        let [f] = &out.findings[..] else {
            panic!("{label}: {:?}", out.findings);
        };
        assert_eq!((f.rule.as_str(), f.triage), ("CryptoPrivateKeys", triage));
        let context = &f.evidence.as_ref().unwrap().context;
        assert_eq!(context.lines().next(), Some(label));
    }
}
